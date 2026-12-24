#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <map>
#include <memory>

#include "core/log.h"
#include "core/utils.h"
#include "pe/module.h"
#include "pe/util.h"

namespace nexus::pe
{
	namespace
	{
		auto wide_to_ascii ( const std::wstring& value ) -> std::string
		{
			if ( value.empty ( ) )
				return { };

			const auto needed = WideCharToMultiByte ( CP_ACP, 0, value.c_str ( ), -1, nullptr, 0, nullptr, nullptr );

			if ( needed <= 1 )
				return { };

			std::string result ( static_cast< std::size_t > ( needed - 1 ), '\0' );

			WideCharToMultiByte ( CP_ACP, 0, value.c_str ( ), -1, result.data ( ), needed - 1, nullptr, nullptr );

			return result;
		}

		auto base_name ( const std::wstring& path ) -> std::wstring
		{
			const auto split = path.find_last_of ( L"\\/");

			return ( split == std::wstring::npos ) ? path : path.substr ( split + 1 );
		}

		auto rva_to_offset ( PIMAGE_NT_HEADERS nt, std::uint32_t rva ) -> std::uint32_t
		{
			auto section = IMAGE_FIRST_SECTION ( nt );

			for ( std::uint16_t index = 0; index < nt->FileHeader.NumberOfSections; ++index, ++section )
			{
				const auto span = std::max<std::uint32_t> ( section->Misc.VirtualSize, section->SizeOfRawData );

				if ( rva < section->VirtualAddress || rva >= section->VirtualAddress + span )
					continue;

				const auto delta = rva - section->VirtualAddress;

				if ( delta >= section->SizeOfRawData )
					return 0;

				return section->PointerToRawData + delta;
			}

			return 0;
		}

		auto read_string ( const std::vector< std::uint8_t >& file, std::uint32_t offset ) -> std::string
		{
			if ( offset == 0 || offset >= file.size ( ) )
				return { };

			const auto* start = reinterpret_cast< const char* > ( file.data ( ) + offset );

			return std::string ( start, strnlen ( start, 512 ) );
		}
	}

	auto module::load ( const std::wstring& path ) -> bool
	{
		this->m_path = path;
		this->m_name = wide_to_ascii ( base_name ( path ) );

		this->m_file = g_utils->read_file ( path );

		if ( this->m_file.size ( ) < sizeof ( IMAGE_DOS_HEADER ) )
			return false;

		auto* dos = reinterpret_cast< IMAGE_DOS_HEADER* > ( this->m_file.data ( ) );

		if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
			static_cast< std::size_t > ( dos->e_lfanew ) + sizeof ( IMAGE_NT_HEADERS ) > this->m_file.size ( ) )
			return false;

		auto* nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( this->m_file.data ( ) + dos->e_lfanew );

		if ( nt->Signature != IMAGE_NT_SIGNATURE )
			return false;

		const auto& directory = nt->OptionalHeader.DataDirectory[ static_cast< std::size_t > ( directory_entry::exports ) ];

		if ( directory.VirtualAddress == 0 || directory.Size == 0 )
			return true;

		const auto directory_offset = rva_to_offset ( nt, directory.VirtualAddress );

		if ( directory_offset == 0 || directory_offset + sizeof ( IMAGE_EXPORT_DIRECTORY ) > this->m_file.size ( ) )
			return false;

		auto* exports = reinterpret_cast< IMAGE_EXPORT_DIRECTORY* > ( this->m_file.data ( ) + directory_offset );

		if ( exports->NumberOfNames == 0 || exports->NumberOfFunctions == 0 )
			return true;

		const auto names_offset = rva_to_offset ( nt, exports->AddressOfNames );
		const auto ordinals_offset = rva_to_offset ( nt, exports->AddressOfNameOrdinals );
		const auto functions_offset = rva_to_offset ( nt, exports->AddressOfFunctions );

		if ( names_offset == 0 || ordinals_offset == 0 || functions_offset == 0 )
			return false;

		const auto forwarder_end = static_cast< std::uint32_t > ( directory.VirtualAddress + directory.Size );

		this->m_entries.reserve ( exports->NumberOfNames );

		for ( std::uint32_t index = 0; index < exports->NumberOfNames; ++index )
		{
			if ( names_offset + ( ( index + 1 ) * sizeof ( std::uint32_t ) ) > this->m_file.size ( ) ||
				ordinals_offset + ( ( index + 1 ) * sizeof ( std::uint16_t ) ) > this->m_file.size ( ) )
				break;

			const auto name_rva = *reinterpret_cast< const std::uint32_t* > ( this->m_file.data ( ) + names_offset + ( index * sizeof ( std::uint32_t ) ) );
			const auto ordinal = *reinterpret_cast< const std::uint16_t* > ( this->m_file.data ( ) + ordinals_offset + ( index * sizeof ( std::uint16_t ) ) );

			if ( ordinal >= exports->NumberOfFunctions )
				continue;

			const auto function_rva = *reinterpret_cast< const std::uint32_t* > ( this->m_file.data ( ) + functions_offset + ( ordinal * sizeof ( std::uint32_t ) ) );

			const auto name = read_string ( this->m_file, rva_to_offset ( nt, name_rva ) );

			if ( name.empty ( ) || function_rva == 0 )
				continue;

			export_entry entry{ };
			entry.name = name;
			entry.rva = function_rva;
			entry.ordinal = static_cast< std::uint16_t > ( exports->Base + ordinal );

			this->m_entries.push_back ( entry );

			if ( function_rva >= static_cast< std::uint32_t > ( directory.VirtualAddress ) && function_rva < forwarder_end )
				continue;

			this->m_by_name[ name ] = function_rva;
			this->m_by_ordinal[ entry.ordinal ] = function_rva;
		}

		return true;
	}

	auto module::name ( ) -> const std::string&
	{
		return this->m_name;
	}

	auto module::exports ( ) -> const std::unordered_map< std::string, std::uint32_t >&
	{
		return this->m_by_name;
	}

	auto module::find_export ( const std::string& name ) -> std::uint32_t
	{
		const auto entry = this->m_by_name.find ( name );

		return ( entry == this->m_by_name.end ( ) ) ? 0 : entry->second;
	}

	auto module::find_export_ordinal ( std::uint16_t ordinal ) -> std::uint32_t
	{
		const auto entry = this->m_by_ordinal.find ( ordinal );

		return ( entry == this->m_by_ordinal.end ( ) ) ? 0 : entry->second;
	}

	auto module::all_exports ( ) -> const std::vector< export_entry >&
	{
		return this->m_entries;
	}

	namespace
	{
		std::map< std::wstring, std::unique_ptr< module > >* g_module_cache = nullptr;
	}

	auto cache ( const std::wstring& path ) -> module*
	{
		if ( !g_module_cache )
			g_module_cache = new std::map< std::wstring, std::unique_ptr< module > > ( );

		auto key = path;

		std::transform ( key.begin ( ), key.end ( ), key.begin ( ),
			[] ( wchar_t c ) { return towlower ( c ); } );

		const auto existing = g_module_cache->find ( key );

		if ( existing != g_module_cache->end ( ) )
			return existing->second.get ( );

		auto instance = std::unique_ptr< module > ( new module ( ) );

		if ( !instance->load ( path ) )
			return nullptr;

		auto* result = instance.get ( );

		( *g_module_cache )[ key ] = std::move ( instance );

		return result;
	}

	auto clear_cache ( ) -> void
	{
		delete g_module_cache;

		g_module_cache = nullptr;
	}
}
