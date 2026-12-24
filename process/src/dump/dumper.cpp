#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

#include "core/log.h"
#include "core/utils.h"
#include "dump/dumper.h"
#include "pe/import_directory.h"
#include "pe/util.h"

namespace nexus::dump
{
	namespace
	{
		volatile LONG g_stop = 0;

		struct section_span
		{
			std::string   name;
			std::uint32_t virtual_address;
			std::uint32_t virtual_size;
			std::uint32_t pointer_to_raw_data;
			std::uint32_t size_of_raw_data;
			std::uint32_t characteristics;
			bool          is_basereloc;
		};

		auto parse_headers ( const std::uint8_t* buffer, std::size_t size, std::vector< section_span >& sections ) -> bool
		{
			sections.clear ( );

			if ( size < sizeof ( IMAGE_DOS_HEADER ) + sizeof ( IMAGE_NT_HEADERS ) )
				return false;

			auto* dos = reinterpret_cast< const IMAGE_DOS_HEADER* > ( buffer );

			if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
				return false;

			const auto offset = static_cast< std::size_t > ( dos->e_lfanew );

			if ( offset + sizeof ( IMAGE_NT_HEADERS ) > size )
				return false;

			auto* nt = reinterpret_cast< const IMAGE_NT_HEADERS* > ( buffer + offset );

			if ( nt->Signature != IMAGE_NT_SIGNATURE )
				return false;

			const auto* table = IMAGE_FIRST_SECTION ( nt );

			const auto table_offset = offset + static_cast< std::size_t > ( reinterpret_cast< const std::uint8_t* > ( table ) - buffer );
			const auto table_size = static_cast< std::size_t > ( nt->FileHeader.NumberOfSections ) * sizeof ( IMAGE_SECTION_HEADER );

			if ( table_offset + table_size > size )
				return false;

			const auto basereloc = nt->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_BASERELOC ];

			sections.reserve ( nt->FileHeader.NumberOfSections );

			for ( std::uint16_t index = 0; index < nt->FileHeader.NumberOfSections; ++index )
			{
				const auto length = strnlen ( reinterpret_cast< const char* > ( table[ index ].Name ), IMAGE_SIZEOF_SHORT_NAME );

				section_span span{ };

				span.name.assign ( reinterpret_cast< const char* > ( table[ index ].Name ), length );
				span.virtual_address = table[ index ].VirtualAddress;
				span.virtual_size = table[ index ].Misc.VirtualSize ? table[ index ].Misc.VirtualSize : table[ index ].SizeOfRawData;
				span.pointer_to_raw_data = table[ index ].PointerToRawData;
				span.size_of_raw_data = table[ index ].SizeOfRawData;
				span.characteristics = table[ index ].Characteristics;
				span.is_basereloc = basereloc.VirtualAddress != 0 &&
					table[ index ].VirtualAddress == basereloc.VirtualAddress &&
					table[ index ].Misc.VirtualSize >= basereloc.Size;

				sections.push_back ( span );
			}

			return true;
		}

		auto is_ignored ( const std::vector< section_span >& sections, std::uint32_t offset, std::uint32_t size,
			const std::vector< std::string >& ignore ) -> bool
		{
			if ( ignore.empty ( ) )
				return false;

			const auto end = offset + size;

			for ( const auto& section : sections )
			{
				if ( section.virtual_size == 0 )
					continue;

				if ( offset >= section.virtual_address + section.virtual_size || end <= section.virtual_address )
					continue;

				for ( const auto& name : ignore )
				{
					if ( g_utils->iequals ( name, section.name ) )
						return true;
				}
			}

			return false;
		}

		auto compare_pages ( const std::vector< std::uint8_t >& lhs, const std::vector< std::uint8_t >& rhs ) -> double
		{
			const auto pages = std::min ( lhs.size ( ), rhs.size ( ) ) / PD_PAGE_SIZE;

			if ( pages == 0 )
				return 1.0;

			std::size_t matching = 0;

			for ( std::size_t page = 0; page < pages; ++page )
			{
				const auto offset = page * PD_PAGE_SIZE;

				if ( std::memcmp ( lhs.data ( ) + offset, rhs.data ( ) + offset, PD_PAGE_SIZE ) == 0 )
					++matching;
			}

			return static_cast< double > ( matching ) / static_cast< double > ( pages );
		}

		auto percentage ( double ratio ) -> unsigned
		{
			return static_cast< unsigned > ( ratio * 100.0 + 0.5 );
		}

		auto device_to_win32_path ( const std::string& value ) -> std::wstring
		{
			if ( value.rfind ( "\\Device\\", 0 ) != 0 )
				return { };

			const auto needed = MultiByteToWideChar ( CP_ACP, 0, value.c_str ( ), -1, nullptr, 0 );

			if ( needed <= 0 )
				return { };

			std::wstring path ( static_cast< std::size_t > ( needed - 1 ), L'\0' );

			MultiByteToWideChar ( CP_ACP, 0, value.c_str ( ), -1, path.data ( ), needed - 1 );

			wchar_t target[ 512 ];

			for ( wchar_t drive = L'C'; drive <= L'Z'; ++drive )
			{
				const std::wstring dos_name = std::wstring ( 1, drive ) + L":";

				const auto length = QueryDosDeviceW ( dos_name.c_str ( ), target, 512 );

				if ( length == 0 )
					continue;

				const std::wstring device ( target, length );

				if ( device.empty ( ) || path.rfind ( device, 0 ) != 0 )
					continue;

				return dos_name + path.substr ( device.length ( ) );
			}

			return { };
		}

		auto read_disk_module ( const module_info& module ) -> std::vector< std::uint8_t >
		{
			const auto path = device_to_win32_path ( module.path );

			if ( path.empty ( ) )
				return { };

			return g_utils->read_file ( path );
		}

		auto resolve_runtime_functions ( pe::image& img ) -> std::uint32_t
		{
			const auto directory = img.directory ( pe::directory_entry::exception );

			if ( directory.VirtualAddress == 0 || directory.Size < sizeof ( IMAGE_RUNTIME_FUNCTION_ENTRY ) )
				return 0;

			const auto count = directory.Size / sizeof ( IMAGE_RUNTIME_FUNCTION_ENTRY );

			std::uint32_t invalid = 0;

			for ( std::uint32_t index = 0; index < count; ++index )
			{
				const auto rva = directory.VirtualAddress +
					static_cast< std::uint32_t > ( index * sizeof ( IMAGE_RUNTIME_FUNCTION_ENTRY ) );

				auto* entry = img.at< IMAGE_RUNTIME_FUNCTION_ENTRY > ( rva );

				if ( !entry )
					break;

				const auto begin_ok = entry->BeginAddress != 0 && img.at< std::uint8_t > ( entry->BeginAddress );
				const auto end_ok = entry->EndAddress != 0 && img.at< std::uint8_t > ( entry->EndAddress );
				const auto unwind_ok = entry->UnwindInfoAddress != 0 && img.at< std::uint8_t > ( entry->UnwindInfoAddress );

				if ( begin_ok && end_ok && unwind_ok )
					continue;

				if ( unwind_ok && ( *img.at< std::uint8_t > ( entry->UnwindInfoAddress ) & 0x07 ) == 0x01 )
					continue;

				std::memset ( entry, 0, sizeof ( IMAGE_RUNTIME_FUNCTION_ENTRY ) );

				++invalid;
			}

			return invalid;
		}
	}

	auto request_stop ( ) -> void
	{
		InterlockedExchange ( &g_stop, 1 );
	}

	auto stop_requested ( ) -> bool
	{
		return InterlockedCompareExchange ( &g_stop, 0, 0 ) != 0;
	}

	auto dumper::wide ( const std::string& value ) -> std::wstring
	{
		if ( value.empty ( ) )
			return { };

		const auto needed = MultiByteToWideChar ( CP_ACP, 0, value.c_str ( ), -1, nullptr, 0 );

		if ( needed <= 1 )
			return { };

		std::wstring result ( static_cast< std::size_t > ( needed - 1 ), L'\0' );

		MultiByteToWideChar ( CP_ACP, 0, value.c_str ( ), -1, result.data ( ), needed - 1 );

		return result;
	}

	auto dumper::run ( ) -> bool
	{
		constexpr std::uint32_t PD_STAGES = 4;

		if ( this->m_options.process_id == 0 )
		{
			g_logger->error ( "no target, pass -p <pid>" );
			return false;
		}

		if ( !g_utils->create_directory ( this->wide ( this->m_options.output_directory ) ) )
		{
			g_logger->error ( "cannot create the output directory \"%s\"", this->m_options.output_directory.c_str ( ) );
			return false;
		}

		const auto run_stages = this->m_options.wait ? PD_STAGES : PD_STAGES - 1;

		g_logger->stage ( 1, run_stages, "opening pid %u over the kernel transport", this->m_options.process_id );

		if ( !this->m_reader.setup ( this->m_options.process_id, this->m_options.fault_in ) )
		{
			this->m_reader.teardown ( );

			return false;
		}

		const auto& modules = this->m_reader.modules ( );

		g_logger->info_tag ( "image", "main image is %s", modules.front ( ).path.c_str ( ) );

		std::vector< const module_info* > targets;

		for ( const auto& module : modules )
		{
			if ( this->m_options.module_name.empty ( ) )
			{
				targets.push_back ( &modules.front ( ) );
				break;
			}

			if ( g_utils->iequals ( g_utils->file_name ( module.path ), this->m_options.module_name ) )
			{
				targets.push_back ( &module );

				if ( !this->m_options.dump_all )
					break;
			}
		}

		if ( targets.empty ( ) )
		{
			g_logger->error ( "\"%s\" is not loaded in pid %u", this->m_options.module_name.c_str ( ), this->m_options.process_id );

			this->m_reader.teardown ( );

			return false;
		}

		g_logger->stage ( 2, run_stages, "preparing the target" );

		auto suspended = false;

		if ( this->m_options.suspend )
		{
			suspended = this->m_reader.suspend ( );

			if ( suspended )
				g_logger->info_tag ( "dumper", "pid %u suspended", this->m_options.process_id );
			else
				g_logger->warning_tag ( "dumper", "pid %u could not be suspended", this->m_options.process_id );
		}

		if ( this->m_options.unprotect )
		{
			std::uint32_t done = 0;

			for ( const auto& module : modules )
			{
				if ( this->m_reader.unprotect ( module.base, module.size ) )
					++done;
			}

			g_logger->info_tag ( "dumper", "protection dropped on %u of %u modules",
				done, static_cast< unsigned > ( modules.size ( ) ) );
		}

		g_logger->stage ( 3, run_stages, "dumping %u module(s)", static_cast< unsigned > ( targets.size ( ) ) );

		auto success = true;

		for ( const auto* target : targets )
		{
			if ( !this->dump_module ( *target ) )
				success = false;
		}

		if ( this->m_options.regions )
			this->dump_extra_regions ( );

		if ( suspended )
		{
			this->m_reader.resume ( );

			g_logger->info_tag ( "dumper", "pid %u resumed", this->m_options.process_id );
		}

		if ( this->m_options.wait )
		{
			std::uint32_t rounds = 0;

			g_logger->stage ( 4, run_stages, "watching the target, ctrl+c stops the loop" );

			while ( !stop_requested ( ) )
			{
				Sleep ( 1000 );

				if ( stop_requested ( ) )
					break;

				++rounds;

				for ( const auto* target : targets )
					this->dump_module ( *target );
			}

			g_logger->info_tag ( "dumper", "stopped after %u rounds", rounds );
		}

		this->m_reader.teardown ( );

		return success;
	}
	auto dumper::dump_module ( const module_info& module ) -> bool
	{
		constexpr std::uint32_t PD_STAGES = 6;

		const auto stages = this->m_options.minidump ? PD_STAGES : PD_STAGES - 1;

		const auto file = g_utils->file_name ( module.path );
		const auto pretty = file.empty ( ) ? std::string ( "module" ) : file;

		g_logger->blank ( );
		g_logger->stage ( 1, stages, "reading %s from 0x%llX (%u bytes)",
			pretty.c_str ( ), static_cast< unsigned long long > ( module.base ), module.size );

		if ( module.size < PD_PAGE_SIZE || module.size > 0x40000000 )
		{
			g_logger->error ( "%s reports an unusable size of %u bytes", pretty.c_str ( ), module.size );
			return false;
		}

		std::vector< std::uint8_t > buffer ( module.size, 0 );

		if ( !this->read_module ( module, buffer ) )
		{
			g_logger->error ( "%s could not be read at all", pretty.c_str ( ) );
			return false;
		}

		if ( this->m_options.stability )
		{
			g_logger->stage ( 2, stages, "comparing up to %u passes of %u pages", this->m_options.passes, module.size / PD_PAGE_SIZE );

			const auto ratio = this->verify_stability ( module, buffer );

			if ( ratio >= this->m_options.factor )
			{
				g_logger->success_tag ( "image", "%s is stable, %u%% of the pages matched", pretty.c_str ( ), percentage ( ratio ) );
			}
			else
			{
				g_logger->warning_tag ( "image", "%s is still moving, %u%% matched, raise -P or lower -f", pretty.c_str ( ), percentage ( ratio ) );
			}
		}

		g_logger->stage ( 3, stages, "reading page protections" );

		this->report_protection ( module, buffer.size ( ) );

		pe::image img;

		if ( !img.reset ( std::move ( buffer ) ) )
		{
			g_logger->error ( "%s does not hold a valid image header", pretty.c_str ( ) );
			return false;
		}

		if ( this->m_options.rebase )
		{
			img.set_image_base ( module.base );

			g_logger->info_tag ( "image", "image base set to 0x%llX", static_cast< unsigned long long > ( module.base ) );
		}

		g_logger->stage ( 4, stages, "rebuilding the import table" );

		this->rebuild_imports ( img );

		const auto invalid = resolve_runtime_functions ( img );

		if ( invalid )
			g_logger->info_tag ( "pdata", "zeroed %u invalid runtime function entr%s", invalid, invalid == 1 ? "y" : "ies" );

		g_logger->stage ( 5, stages, "saving the dump" );

		if ( !this->write_output ( img, this->wide ( pretty ) ) )
			return false;

		if ( this->m_options.minidump )
		{
			g_logger->stage ( 6, stages, "writing the minidump" );

			this->write_dump_file ( module, img );
		}

		return true;
	}

	auto dumper::read_module ( const module_info& module, std::vector< std::uint8_t >& buffer ) -> bool
	{
		const auto first = std::min<std::size_t> ( buffer.size ( ), PD_PAGE_SIZE );

		if ( !this->m_reader.read ( module.base, buffer.data ( ), first ) )
			return false;

		std::vector< section_span > sections;

		parse_headers ( buffer.data ( ), first, sections );

		if ( first >= sizeof ( IMAGE_DOS_HEADER ) )
		{
			const auto* dos = reinterpret_cast< const IMAGE_DOS_HEADER* > ( buffer.data ( ) );

			if ( dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
				static_cast< std::size_t > ( dos->e_lfanew ) + sizeof ( IMAGE_NT_HEADERS ) <= first )
			{
				const auto* nt = reinterpret_cast< const IMAGE_NT_HEADERS* > ( buffer.data ( ) + dos->e_lfanew );

				if ( nt->Signature == IMAGE_NT_SIGNATURE )
				{
					const auto image_size = static_cast< std::size_t > ( nt->OptionalHeader.SizeOfImage );

					if ( image_size > buffer.size ( ) && image_size <= 0x40000000 )
					{
						g_logger->info_tag ( "reader", "loader size %zu bytes is short, reading full image of %zu bytes from the header", buffer.size ( ), image_size );

						buffer.resize ( image_size, 0 );
					}
				}
			}
		}

		for ( const auto& section : sections )
		{
			if ( !( section.characteristics & IMAGE_SCN_CNT_CODE ) )
				continue;

			if ( is_ignored ( sections, section.virtual_address, section.virtual_size, this->m_options.ignore_sections ) )
				continue;

			const auto begin = std::min<std::size_t> ( std::max<std::size_t> ( first, section.virtual_address ), buffer.size ( ) );
			const auto end = std::min<std::size_t> ( static_cast< std::size_t > ( section.virtual_address ) + section.virtual_size, buffer.size ( ) );

			if ( begin < end )
				std::memset ( buffer.data ( ) + begin, 0x90, end - begin );
		}

		std::vector< std::uint32_t > failed_pages;

		std::uint32_t failures = 0;
		std::uint32_t skipped = 0;
		std::uint32_t pages = 0;

		for ( std::size_t offset = first; offset < buffer.size ( ); offset += PD_PAGE_SIZE )
		{
			const auto chunk = static_cast< std::uint32_t > ( std::min<std::size_t> ( PD_PAGE_SIZE, buffer.size ( ) - offset ) );

			if ( stop_requested ( ) )
				break;

			++pages;

			if ( is_ignored ( sections, static_cast< std::uint32_t > ( offset ), chunk, this->m_options.ignore_sections ) )
			{
				++skipped;
				continue;
			}

			if ( !this->m_reader.read ( module.base + offset, buffer.data ( ) + offset, chunk ) )
			{
				++failures;
				failed_pages.push_back ( static_cast< std::uint32_t > ( offset ) );
			}
		}

		auto backfilled = std::uint32_t{ 0 };

		if ( !failed_pages.empty ( ) )
		{
			const auto disk_image = read_disk_module ( module );

			if ( !disk_image.empty ( ) )
			{
				for ( const auto offset : failed_pages )
				{
					if ( stop_requested ( ) )
						break;

					for ( const auto& section : sections )
					{
						if ( !section.is_basereloc || section.characteristics & IMAGE_SCN_CNT_CODE )
							continue;

						if ( section.virtual_size == 0 )
							continue;

						if ( offset < section.virtual_address || offset >= section.virtual_address + section.virtual_size )
							continue;

						const auto delta = offset - section.virtual_address;

						if ( section.size_of_raw_data == 0 || delta >= section.size_of_raw_data )
							continue;

						const auto file_offset = static_cast< std::size_t > ( section.pointer_to_raw_data ) + delta;
						const auto copy_size = std::min<std::size_t> ( PD_PAGE_SIZE, buffer.size ( ) - offset );

						if ( file_offset + copy_size > disk_image.size ( ) )
							continue;

						std::memcpy ( buffer.data ( ) + offset, disk_image.data ( ) + file_offset, copy_size );

						++backfilled;
						break;
					}
				}
			}
		}

		if ( failures )
		{
			if ( backfilled )
				g_logger->warning_tag ( "pages", "%u of %u pages could not be read, back-filled %u from disk",
					failures, pages, backfilled );
			else
				g_logger->warning_tag ( "pages", "%u of %u pages could not be read", failures, pages );
		}
		else if ( skipped )
			g_logger->info_tag ( "pages", "%u pages were left out on request", skipped );

		this->m_total_pages = pages + 1;
		this->m_capturable_pages = ( pages + 1 ) - skipped;
		this->m_captured_pages = this->m_capturable_pages - failures;

		return pages == 0 || failures < pages;
	}

	auto dumper::verify_stability ( const module_info& module, std::vector< std::uint8_t >& buffer ) -> double
	{
		std::vector< std::uint8_t > scratch;

		auto ratio = 1.0;

		for ( std::uint32_t pass = 1; pass < this->m_options.passes; ++pass )
		{
			if ( this->m_options.delay )
				Sleep ( this->m_options.delay );

			if ( stop_requested ( ) )
				break;

			scratch.assign ( buffer.size ( ), 0 );

			if ( !this->read_module ( module, scratch ) )
			{
				g_logger->warning_tag ( "pages", "pass %u failed, keeping the previous pass", pass + 1 );
				break;
			}

			ratio = compare_pages ( buffer, scratch );

			g_logger->info_tag ( "pages", "pass %u matched %u%% of the pages", pass + 1, percentage ( ratio ) );

			buffer.swap ( scratch );

			if ( ratio >= this->m_options.factor )
				break;
		}

		return ratio;
	}

	auto dumper::report_protection ( const module_info& module, std::size_t size ) -> void
	{
		( void ) module;
		( void ) size;

		if ( this->m_capturable_pages == 0 )
			return;

		const auto percent = static_cast< unsigned > ( ( static_cast< double > ( this->m_captured_pages ) / this->m_capturable_pages ) * 100.0 + 0.5 );
		const auto missed = this->m_capturable_pages - this->m_captured_pages;

		g_logger->info_tag ( "pages", "%u pages, %u captured from live memory, %u missed, %u skipped",
			this->m_total_pages, this->m_captured_pages, missed, this->m_total_pages - this->m_capturable_pages );
		g_logger->info_tag ( "pages", "%u%% of the readable pages were captured", percent );
	}

	auto dumper::collect_exports ( const std::vector< pe::image_ref >& loaded ) -> pe::export_map
	{
		pe::export_map exports;

		std::vector< std::uint8_t > probe ( PD_PAGE_SIZE );

		for ( const auto& item : loaded )
		{
			if ( !item.base )
				continue;

			if ( !this->m_reader.read ( item.base, probe.data ( ), probe.size ( ) ) )
				continue;

			const auto* dos = reinterpret_cast< const IMAGE_DOS_HEADER* > ( probe.data ( ) );

			if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
				continue;

			const auto lfanew = static_cast< std::uint32_t > ( dos->e_lfanew );

			if ( lfanew + sizeof ( IMAGE_NT_HEADERS ) > probe.size ( ) )
				continue;

			const auto* nt = reinterpret_cast< const IMAGE_NT_HEADERS* > ( probe.data ( ) + lfanew );

			if ( nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR_MAGIC )
				continue;

			const auto directory = nt->OptionalHeader.DataDirectory[ IMAGE_DIRECTORY_ENTRY_EXPORT ];

			if ( directory.VirtualAddress == 0 || directory.Size < sizeof ( IMAGE_EXPORT_DIRECTORY ) )
				continue;

			const auto va = static_cast< std::uint32_t > ( directory.VirtualAddress );
			const auto blob_size = std::min<std::uint32_t> ( directory.Size, 0x400000 );

			std::vector< std::uint8_t > blob ( blob_size );

			if ( !this->m_reader.read ( item.base + va, blob.data ( ), blob.size ( ) ) )
				continue;

			const auto* table = reinterpret_cast< const IMAGE_EXPORT_DIRECTORY* > ( blob.data ( ) );

			const auto functions = table->NumberOfFunctions;
			const auto names = table->NumberOfNames;

			if ( functions == 0 || functions > 0x10000 || names > 0x10000 )
				continue;

			const auto npos = std::numeric_limits< std::size_t >::max ( );

			const auto in_blob = [ & ] ( std::uint32_t rva, std::size_t need ) -> std::size_t
			{
				if ( rva < va )
					return npos;

				const auto offset = static_cast< std::size_t > ( rva - va );

				if ( offset > blob.size ( ) || need > blob.size ( ) - offset )
					return npos;

				return offset;
			};

			const auto functions_offset = in_blob ( table->AddressOfFunctions, static_cast< std::size_t > ( functions ) * 4 );
			const auto names_offset = in_blob ( table->AddressOfNames, static_cast< std::size_t > ( names ) * 4 );
			const auto ordinals_offset = in_blob ( table->AddressOfNameOrdinals, static_cast< std::size_t > ( names ) * 2 );

			if ( functions_offset == npos || names_offset == npos || ordinals_offset == npos )
				continue;

			std::vector< std::string > name_by_slot ( functions );

			for ( std::uint32_t index = 0; index < names; ++index )
			{
				const auto name_rva = *reinterpret_cast< const std::uint32_t* > ( blob.data ( ) + names_offset + ( index * 4 ) );
				const auto slot = *reinterpret_cast< const std::uint16_t* > ( blob.data ( ) + ordinals_offset + ( index * 2 ) );

				if ( slot >= functions )
					continue;

				const auto name_offset = in_blob ( name_rva, 1 );

				if ( name_offset == npos )
					continue;

				const auto* start = reinterpret_cast< const char* > ( blob.data ( ) + name_offset );
				const auto length = strnlen ( start, blob.size ( ) - name_offset );

				if ( length == 0 || length >= 4096 )
					continue;

				if ( name_by_slot[ slot ].empty ( ) )
					name_by_slot[ slot ].assign ( start, length );
			}

			const auto forwarders_end = static_cast< std::uint64_t > ( va ) + directory.Size;

			for ( std::uint32_t index = 0; index < functions; ++index )
			{
				const auto function_rva = *reinterpret_cast< const std::uint32_t* > ( blob.data ( ) + functions_offset + ( index * 4 ) );

				if ( function_rva == 0 || function_rva >= item.size )
					continue;

				if ( function_rva >= va && static_cast< std::uint64_t > ( function_rva ) < forwarders_end )
					continue;

				pe::export_ref resolved{ };

				resolved.module_name = item.name;
				resolved.export_name = name_by_slot[ index ];
				resolved.ordinal = static_cast< std::uint16_t > ( table->Base + index );

				exports[ item.base + function_rva ] = std::move ( resolved );
			}
		}

		g_logger->info_tag ( "imports", "mapped %u exported routines across the loaded modules", static_cast< unsigned > ( exports.size ( ) ) );

		return exports;
	}

	auto dumper::rebuild_imports ( pe::image& img ) -> void
	{
		std::vector< pe::image_ref > loaded;

		for ( const auto& item : this->m_reader.modules ( ) )
		{
			pe::image_ref reference{ };

			reference.path = this->wide ( item.path );
			reference.name = g_utils->file_name ( item.path );
			reference.base = item.base;
			reference.size = item.size;

			loaded.push_back ( reference );
		}

		pe::import_directory imports;

		if ( !imports.rebuild ( &img, loaded, this->collect_exports ( loaded ) ) )
			g_logger->warning_tag ( "imports", "no import table to rebuild, the dump keeps the original headers" );
	}

	auto dumper::write_output ( pe::image& img, const std::wstring& name ) -> bool
	{
		std::vector< std::uint8_t > output;

		const std::vector< std::uint8_t >* payload = nullptr;

		if ( this->m_options.flat )
		{
			img.recompute_checksum ( );

			payload = &img.bytes ( );
		}
		else if ( img.to_file_layout ( output ) )
		{
			payload = &output;
		}
		else
		{
			g_logger->warning_tag ( "dumper", "file layout conversion failed, writing the mapped image instead" );

			img.recompute_checksum ( );

			payload = &img.bytes ( );
		}

		const auto path = this->wide ( this->m_options.output_directory ) + L"\\" + name;

		if ( !g_utils->write_file ( path, *payload ) )
			return false;

		g_logger->success_tag ( "dumper", "dumped %u bytes to \"%ls\"", static_cast< unsigned > ( payload->size ( ) ), path.c_str ( ) );

		return true;
	}

	auto dumper::write_dump_file ( const module_info& module, pe::image& img ) -> bool
	{
		std::vector< minidump_module > modules;

		for ( const auto& item : this->m_reader.modules ( ) )
			modules.push_back ( { item.path, item.base, item.size } );

		const auto path = this->wide ( this->m_options.output_directory ) + L"\\" +
			this->wide ( g_utils->file_name ( module.path ) ) + L".dmp";

		return write_minidump ( path, modules, img.bytes ( ) );
	}

	auto dumper::dump_extra_regions ( ) -> void
	{
		const auto regions = this->m_reader.regions ( );

		if ( regions.empty ( ) )
		{
			g_logger->warning_tag ( "regions", "no committed regions enumerated" );
			return;
		}

		const auto& modules = this->m_reader.modules ( );

		auto overlaps_module = [ & ] ( std::uint64_t base, std::uint64_t size ) -> bool
		{
			const auto end = base + size;

			for ( const auto& m : modules )
			{
				const auto mb = static_cast< std::uint64_t > ( m.base );
				const auto me = mb + m.size;

				if ( base < me && mb < end )
					return true;
			}

			return false;
		};

		const auto dir = this->wide ( this->m_options.output_directory ) + L"\\regions";
		g_utils->create_directory ( dir );

		std::uint32_t total = 0;
		std::uint32_t saved = 0;
		std::uint32_t failed = 0;
		std::uint64_t saved_bytes = 0;

		for ( const auto& r : regions )
		{
			++total;

			if ( stop_requested ( ) )
				break;

			if ( r.size < this->m_options.regions_min_size || r.size > this->m_options.regions_max_size )
				continue;

			if ( overlaps_module ( r.base, r.size ) )
				continue;

			if ( ( r.protect & 0xFF ) == PAGE_NOACCESS || ( r.protect & PAGE_GUARD ) )
				continue;

			std::vector< std::uint8_t > buffer ( static_cast< std::size_t > ( r.size ), 0 );

			std::uint64_t read_bytes = 0;
			const auto page = static_cast< std::uint64_t > ( PD_PAGE_SIZE );

			for ( std::uint64_t offset = 0; offset < r.size; offset += page )
			{
				const auto chunk = static_cast< std::size_t > ( std::min<std::uint64_t> ( page, r.size - offset ) );

				if ( this->m_reader.read ( static_cast< std::uintptr_t > ( r.base + offset ), buffer.data ( ) + offset, chunk ) )
					read_bytes += chunk;
			}

			if ( read_bytes == 0 )
			{
				++failed;
				continue;
			}

			wchar_t name[ 64 ]{ };
			const wchar_t* tag = r.type == MEM_IMAGE ? L"image" : ( r.type == MEM_MAPPED ? L"mapped" : L"private" );
			swprintf_s ( name, L"%016llX_%llu_%s_%08X.bin", static_cast< unsigned long long > ( r.base ), static_cast< unsigned long long > ( r.size ), tag, r.protect );

			const auto path = dir + L"\\" + name;

			if ( g_utils->write_file ( path, buffer ) )
			{
				++saved;
				saved_bytes += read_bytes;
			}
			else
			{
				++failed;
			}
		}

		g_logger->info_tag ( "regions", "enumerated %u, saved %u (%llu bytes), failed %u, filtered %u",
			total, saved, static_cast< unsigned long long > ( saved_bytes ), failed, total - saved - failed );
	}
}
