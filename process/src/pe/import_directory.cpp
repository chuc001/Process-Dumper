#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <cstring>
#include <unordered_map>
#include <unordered_set>

#include "core/log.h"
#include "core/utils.h"
#include "pe/image.h"
#include "pe/import_directory.h"
#include "pe/module.h"
#include "pe/util.h"

namespace nexus::pe
{
	namespace
	{
		constexpr std::uint64_t PD_ORDINAL_FLAG = 0x8000000000000000ULL;

		struct import_block
		{
			std::string                        name;
			std::vector< std::shared_ptr< import_entry > > entries;
		};

		auto write_blob ( image* img, std::uint32_t& cursor, const void* data, std::size_t size ) -> std::uint32_t
		{
			const auto rva = cursor;

			std::memcpy ( img->data ( ) + cursor, data, size );

			cursor += static_cast< std::uint32_t > ( size );

			return rva;
		}

		auto write_string ( image* img, std::uint32_t& cursor, const std::string& value ) -> std::uint32_t
		{
			const auto rva = cursor;

			std::memcpy ( img->data ( ) + cursor, value.c_str ( ), value.size ( ) + 1 );

			cursor += static_cast< std::uint32_t > ( align<std::size_t> ( value.size ( ) + 1, 2 ) );

			return rva;
		}
	}

	auto import_directory::refresh ( image* img ) -> bool
	{
		this->m_imports.clear ( );
		this->m_module_names.clear ( );

		if ( !img )
			return false;

		const auto directory = img->directory ( directory_entry::imports );

		if ( directory.VirtualAddress == 0 || directory.Size < sizeof ( IMAGE_IMPORT_DESCRIPTOR ) )
			return false;

		for ( std::uint32_t index = 0; index < 512; ++index )
		{
			const auto* descriptor = img->at< IMAGE_IMPORT_DESCRIPTOR > (
				directory.VirtualAddress + ( index * sizeof ( IMAGE_IMPORT_DESCRIPTOR ) ) );

			if ( !descriptor )
				break;

			if ( descriptor->Name == 0 && descriptor->FirstThunk == 0 && descriptor->OriginalFirstThunk == 0 )
				break;

			const auto module_name = img->read_string ( descriptor->Name );

			if ( module_name.empty ( ) )
				break;

			const auto lookup_rva = descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;

			if ( lookup_rva == 0 || descriptor->FirstThunk == 0 )
				continue;

			for ( std::uint32_t slot = 0; slot < 16384; ++slot )
			{
				std::uint64_t thunk = 0;

				if ( !img->read<std::uint64_t> ( lookup_rva + ( slot * sizeof ( std::uint64_t ) ), thunk ) )
					break;

				if ( thunk == 0 )
					break;

				auto entry = std::make_shared< import_entry > ( );

				entry->module_name = module_name;
				entry->iat_rva = descriptor->FirstThunk + ( slot * sizeof ( std::uint64_t ) );

				if ( thunk & PD_ORDINAL_FLAG )
				{
					entry->by_ordinal = true;
					entry->ordinal = static_cast< std::uint16_t > ( thunk & 0xFFFF );
				}
				else
				{
					entry->name_rva = static_cast< std::uint32_t > ( thunk );
					entry->import_name = img->read_string ( entry->name_rva + sizeof ( WORD ) );

					if ( entry->import_name.empty ( ) )
						continue;
				}

				this->m_imports.push_back ( entry );
			}

			this->m_module_names.push_back ( module_name );
		}

		return !this->m_imports.empty ( );
	}

	auto import_directory::discover ( image* img, const export_map& exports ) -> bool
	{
		if ( !img || exports.empty ( ) )
			return false;

		const auto size = img->size ( );

		if ( size <= sizeof ( std::uint64_t ) )
			return false;

		auto* data = img->data ( );

		std::vector< const IMAGE_SECTION_HEADER* > sections;

		const auto headers = img->sections ( );

		for ( std::uint16_t index = 0; index < headers.count ( ); ++index )
		{
			const auto* section = headers.at ( index );

			if ( !section || section->Misc.VirtualSize == 0 )
				continue;

			sections.push_back ( section );
		}

		if ( sections.empty ( ) )
			return false;

		std::vector< const IMAGE_SECTION_HEADER* > preferred;

		const auto pick = [ & ] ( const char* name ) -> bool
		{
			const auto length = std::strlen ( name );

			for ( const auto* section : sections )
			{
				const auto label = strnlen ( reinterpret_cast< const char* > ( section->Name ), IMAGE_SIZEOF_SHORT_NAME );

				if ( label != length || std::memcmp ( section->Name, name, length ) != 0 )
					continue;

				preferred.push_back ( section );
			}

			return !preferred.empty ( );
		};

		if ( !pick ( ".rdata" ) && !pick ( ".idata" ) )
		{
			for ( const auto* section : sections )
			{
				if ( !( section->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA ) )
					continue;

				if ( section->Characteristics & ( IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE ) )
					continue;

				preferred.push_back ( section );
			}
		}

		if ( preferred.empty ( ) )
			return false;

		std::unordered_set< std::string > seen;

		for ( const auto* section : preferred )
		{
			const auto begin = static_cast< std::uint64_t > ( section->VirtualAddress );
			const auto end = std::min<std::uint64_t> ( begin + section->Misc.VirtualSize, size );

			if ( end - begin < sizeof ( std::uint64_t ) )
				continue;

			for ( std::uint64_t rva = begin; rva + sizeof ( std::uint64_t ) <= end; ++rva )
			{
				const auto value = *reinterpret_cast< const std::uint64_t* > ( data + rva );

				if ( !value )
					continue;

				const auto found = exports.find ( value );

				if ( found == exports.end ( ) )
					continue;

				const auto& resolved = found->second;

				const auto key = resolved.module_name + "\x01" + resolved.export_name;

				if ( !seen.insert ( key ).second )
					continue;

				auto entry = std::make_shared< import_entry > ( );

				entry->module_name = resolved.module_name;
				entry->import_name = resolved.export_name;
				entry->ordinal = resolved.ordinal;
				entry->by_ordinal = resolved.export_name.empty ( );
				entry->resolved_address = value;

				this->m_imports.push_back ( entry );
			}
		}

		if ( this->m_imports.empty ( ) )
			return false;

		std::unordered_set< std::string > modules;

		for ( const auto& entry : this->m_imports )
			modules.insert ( entry->module_name );

		this->m_module_names.assign ( modules.begin ( ), modules.end ( ) );

		g_logger->info_tag ( "imports", "recovered %u import%s across %u module%s from the export map", static_cast< unsigned > ( this->m_imports.size ( ) ), this->m_imports.size ( ) == 1 ? "" : "s", static_cast< unsigned > ( modules.size ( ) ), modules.size ( ) == 1 ? "" : "s" );

		return true;
	}

	auto import_directory::rebuild ( image* img, const std::vector< image_ref >& loaded, const export_map& exports ) -> bool
	{
		if ( !img )
			return false;

		if ( !this->refresh ( img ) && !this->discover ( img, exports ) )
			return false;

		std::vector< import_block > blocks;
		std::unordered_map< std::string, std::size_t > index_of;

		for ( const auto& entry : this->m_imports )
		{
			const auto existing = index_of.find ( entry->module_name );

			if ( existing != index_of.end ( ) )
			{
				blocks[ existing->second ].entries.push_back ( entry );
				continue;
			}

			index_of[ entry->module_name ] = blocks.size ( );

			blocks.push_back ( { entry->module_name, { } } );
			blocks.back ( ).entries.push_back ( entry );
		}

		const auto descriptors_size = static_cast< std::uint32_t> ( ( blocks.size ( ) + 1 ) * sizeof ( IMAGE_IMPORT_DESCRIPTOR ) );

		std::uint32_t needed = descriptors_size;

		for ( const auto& block : blocks )
		{
			needed += static_cast< std::uint32_t > ( align<std::size_t> ( block.name.size ( ) + 1, 2 ) );

			for ( const auto& entry : block.entries )
			{
				if ( entry->by_ordinal )
					continue;

				needed += static_cast< std::uint32_t > ( sizeof ( WORD ) + align<std::size_t> ( entry->import_name.size ( ) + 1, 2 ) );
			}

			needed += static_cast< std::uint32_t > ( ( block.entries.size ( ) + 1 ) * sizeof ( std::uint64_t ) * 2 );
		}

		needed = align<std::uint32_t> ( needed, img->section_alignment ( ) );

		const auto section_rva = align<std::uint32_t> ( img->last_section_end ( ), img->section_alignment ( ) );
		const auto section_end = static_cast< std::uint32_t > ( section_rva ) + needed;

		if ( img->size ( ) < section_end )
		{
			g_logger->info_tag ( "imports", "image buffer was %u bytes, extending it to %u for the new section", static_cast< unsigned > ( img->size ( ) ), static_cast< unsigned > ( section_end ) );

			img->grow ( section_end - static_cast< std::uint32_t > ( img->size ( ) ) );
		}

		if ( !img->append_section ( "pdimp", section_rva, needed ) )
		{
			g_logger->error_tag ( "imports", "no room in the header for an extra section" );
			return false;
		}

		auto cursor = section_rva + descriptors_size;

		std::size_t resolved = 0;
		std::size_t unresolved = 0;

		std::vector< std::pair< std::uint64_t, std::uint32_t > > iat_entries;

		for ( std::size_t block_index = 0; block_index < blocks.size ( ); ++block_index )
		{
			auto& block = blocks[ block_index ];

			const auto name_rva = write_string ( img, cursor, block.name );

			for ( auto& entry : block.entries )
			{
				if ( entry->by_ordinal )
					continue;

				const auto hint_rva = cursor;

				const WORD hint = 0;

				write_blob ( img, cursor, &hint, sizeof ( hint ) );

				write_string ( img, cursor, entry->import_name );

				entry->name_rva = hint_rva;
			}

			const auto ilt_rva = cursor;

			for ( const auto& entry : block.entries )
			{
				const auto thunk = entry->by_ordinal ? ( PD_ORDINAL_FLAG | entry->ordinal ) : static_cast< std::uint64_t > ( entry->name_rva );

				write_blob ( img, cursor, &thunk, sizeof ( thunk ) );
			}

			const std::uint64_t terminator = 0;

			write_blob ( img, cursor, &terminator, sizeof ( terminator ) );

			const auto iat_rva = cursor;

			for ( auto& entry : block.entries )
			{
				const auto slot_rva = cursor;

				std::uint64_t address = entry->resolved_address;

				if ( !address && entry->iat_rva )
				{
					std::uint64_t live = 0;

					if ( img->read<std::uint64_t> ( entry->iat_rva, live ) && live )
					{
						for ( const auto& item : loaded )
						{
							if ( item.base && live >= item.base && live < item.base + item.size )
							{
								address = live;
								break;
							}
						}
					}
				}

				if ( !address )
				{
					const auto reference = std::find_if ( loaded.begin ( ), loaded.end ( ), [&] ( const image_ref& item ) { return g_utils->iequals ( item.name, block.name ); } );

					if ( reference != loaded.end ( ) && reference->base )
					{
						auto* cached = cache ( reference->path );

						if ( cached )
						{
							const auto rva = entry->by_ordinal ? cached->find_export_ordinal ( entry->ordinal ) : cached->find_export ( entry->import_name );
							if ( rva )
								address = reference->base + rva;
						}
					}
				}

				if ( address )
				{
					++resolved;
				}
				else
				{
					++unresolved;

					address = entry->by_ordinal ? ( PD_ORDINAL_FLAG | entry->ordinal ) : entry->name_rva;
				}

				if ( address >= 0x00007FF000000000ULL && address <= 0x00007FFFFFFFFFFFULL )
					iat_entries.push_back ( { address, slot_rva } );

				write_blob ( img, cursor, &address, sizeof ( address ) );
			}

			write_blob ( img, cursor, &terminator, sizeof ( terminator ) );

			auto* descriptor = img->at< IMAGE_IMPORT_DESCRIPTOR > (
				section_rva + static_cast< std::uint32_t > ( block_index * sizeof ( IMAGE_IMPORT_DESCRIPTOR ) ) );

			if ( descriptor )
			{
				descriptor->OriginalFirstThunk = ilt_rva;
				descriptor->TimeDateStamp = 0;
				descriptor->ForwarderChain = 0xFFFFFFFF;
				descriptor->Name = name_rva;
				descriptor->FirstThunk = iat_rva;
			}
		}

		img->write< IMAGE_IMPORT_DESCRIPTOR > ( section_rva + static_cast< std::uint32_t > ( blocks.size ( ) * sizeof ( IMAGE_IMPORT_DESCRIPTOR ) ), IMAGE_IMPORT_DESCRIPTOR{ } );
		img->set_directory ( directory_entry::imports, section_rva, cursor - section_rva );

		std::unordered_map< std::uint64_t, std::uint32_t > iat_map;

		for ( const auto& [ address, slot_rva ] : iat_entries )
			iat_map[ address ] = slot_rva;

		const struct
		{
			const std::uint8_t opcode[ 3 ];
			std::uint32_t length;
			std::uint32_t displace;
		} patterns[ 2 ] = {
			{ { 0xFF, 0x15, 0x00 }, 6, 2 },
			{ { 0x48, 0xFF, 0x25 }, 7, 3 },
		};

		auto* data = img->data ( );
		const auto size = img->size ( );

		std::uint32_t patched = 0;

		for ( std::size_t index = 0; index + 2 < size; ++index )
		{
			for ( const auto& pattern : patterns )
			{
				if ( index + pattern.length > size )
					continue;

				if ( std::memcmp ( data + index, pattern.opcode, ( pattern.length == 6 ? 2 : 3 ) ) != 0 )
					continue;

				const auto next_instruction = index + pattern.length;

				const auto target = static_cast< std::int64_t > ( next_instruction ) + *reinterpret_cast< const std::int32_t* > ( data + index + pattern.displace );
				if ( target < 0 )
					break;

				const auto target_rva = static_cast< std::uint32_t > ( target );
				if ( static_cast< std::size_t > ( target_rva ) + sizeof ( std::uint64_t ) > size )
					break;

				const auto export_address = *reinterpret_cast< const std::uint64_t* > ( data + target_rva );
				if ( export_address < 0x00007FF000000000ULL || export_address > 0x00007FFFFFFFFFFFULL )
					break;

				const auto found = iat_map.find ( export_address );

				if ( found == iat_map.end ( ) )
					break;

				*reinterpret_cast< std::int32_t* > ( data + index + pattern.displace ) = static_cast< std::int32_t > ( found->second ) - static_cast< std::int32_t > ( next_instruction );

				++patched;
				break;
			}
		}

		if ( patched )
			g_logger->info_tag ( "imports", "patched %u cross-references to the rebuilt iat", patched );

		g_logger->success_tag ( "imports", "rebuilt %u modules, %u imports (%u resolved, %u left as names)", static_cast< unsigned > ( blocks.size ( ) ), static_cast< unsigned > ( this->m_imports.size ( ) ), static_cast< unsigned > ( resolved ), static_cast< unsigned > ( unresolved ) );

		return true;
	}

	auto import_directory::count ( ) const -> std::size_t
	{
		return this->m_imports.size ( );
	}

	auto import_directory::all ( ) const -> const std::list< import_directory::entry_ptr >&
	{
		return this->m_imports;
	}

	auto import_directory::modules ( ) const -> const std::vector< std::string >&
	{
		return this->m_module_names;
	}
}
