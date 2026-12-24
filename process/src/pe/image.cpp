#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstring>

#include "pe/image.h"
#include "pe/util.h"

namespace nexus::pe
{
	auto update_checksum ( std::vector< std::uint8_t >& buffer ) -> std::uint32_t
	{
		if ( buffer.size ( ) < sizeof ( IMAGE_DOS_HEADER ) )
			return 0;

		auto* dos = reinterpret_cast< IMAGE_DOS_HEADER* > ( buffer.data ( ) );

		if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
			return 0;

		const auto offset = static_cast< std::size_t > ( dos->e_lfanew );

		if ( offset + sizeof ( IMAGE_NT_HEADERS ) > buffer.size ( ) )
			return 0;

		auto* nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( buffer.data ( ) + offset );

		if ( nt->Signature != IMAGE_NT_SIGNATURE )
			return 0;

		nt->OptionalHeader.CheckSum = 0;

		const auto* words = reinterpret_cast< const std::uint16_t* > ( buffer.data ( ) );
		const auto word_count = buffer.size ( ) / sizeof ( std::uint16_t );

		std::uint32_t sum = 0;

		for ( std::size_t index = 0; index < word_count; ++index )
		{
			sum += words[ index ];
			sum = ( sum & 0xFFFF ) + ( sum >> 16 );
		}

		if ( buffer.size ( ) & 1 )
		{
			sum += buffer.back ( );
			sum = ( sum & 0xFFFF ) + ( sum >> 16 );
		}

		sum = ( sum & 0xFFFF ) + ( sum >> 16 );
		sum += static_cast< std::uint32_t > ( buffer.size ( ) );

		nt->OptionalHeader.CheckSum = sum;

		return sum;
	}

	auto image::reset ( std::vector< std::uint8_t > data ) -> bool
	{
		this->m_data = std::move ( data );

		if ( !this->valid ( ) )
		{
			this->m_data.clear ( );
			return false;
		}

		return true;
	}

	auto image::release ( ) -> void
	{
		this->m_data.clear ( );
		this->m_data.shrink_to_fit ( );
	}

	auto image::data ( ) -> std::uint8_t*
	{
		return this->m_data.data ( );
	}

	auto image::bytes ( ) -> std::vector< std::uint8_t >&
	{
		return this->m_data;
	}

	auto image::size ( ) -> std::size_t
	{
		return this->m_data.size ( );
	}

	auto image::valid ( ) -> bool
	{
		if ( this->m_data.size ( ) < sizeof ( IMAGE_DOS_HEADER ) + sizeof ( IMAGE_NT_HEADERS ) )
			return false;

		auto* dos = reinterpret_cast< IMAGE_DOS_HEADER* > ( this->m_data.data ( ) );

		if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
			return false;

		const auto offset = static_cast< std::size_t > ( dos->e_lfanew );

		if ( offset + sizeof ( IMAGE_NT_HEADERS ) > this->m_data.size ( ) )
			return false;

		auto* nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( this->m_data.data ( ) + offset );

		if ( nt->Signature != IMAGE_NT_SIGNATURE )
			return false;

		if ( nt->FileHeader.NumberOfSections == 0 || nt->FileHeader.NumberOfSections > 96 )
			return false;

		const auto table = reinterpret_cast< const std::uint8_t* > ( IMAGE_FIRST_SECTION ( nt ) );

		if ( table + ( nt->FileHeader.NumberOfSections * sizeof ( IMAGE_SECTION_HEADER ) ) > this->m_data.data ( ) + this->m_data.size ( ) )
			return false;

		return true;
	}

	auto image::headers ( ) -> PIMAGE_NT_HEADERS
	{
		if ( this->m_data.empty ( ) )
			return nullptr;

		auto* dos = reinterpret_cast< IMAGE_DOS_HEADER* > ( this->m_data.data ( ) );

		if ( dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 )
			return nullptr;

		const auto offset = static_cast< std::size_t > ( dos->e_lfanew );

		if ( offset + sizeof ( IMAGE_NT_HEADERS ) > this->m_data.size ( ) )
			return nullptr;

		auto* nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( this->m_data.data ( ) + offset );

		return nt->Signature == IMAGE_NT_SIGNATURE ? nt : nullptr;
	}

	auto image::sections ( ) -> section_headers
	{
		return section_headers ( this->headers ( ) );
	}

	auto image::entry_point ( ) -> std::uint32_t
	{
		auto* nt = this->headers ( );

		return nt ? nt->OptionalHeader.AddressOfEntryPoint : 0;
	}

	auto image::set_entry_point ( std::uint32_t value ) -> void
	{
		if ( auto* nt = this->headers ( ) )
			nt->OptionalHeader.AddressOfEntryPoint = value;
	}

	auto image::image_base ( ) -> std::uint64_t
	{
		auto* nt = this->headers ( );

		return nt ? nt->OptionalHeader.ImageBase : 0;
	}

	auto image::set_image_base ( std::uint64_t value ) -> void
	{
		if ( auto* nt = this->headers ( ) )
			nt->OptionalHeader.ImageBase = value;
	}

	auto image::size_of_image ( ) -> std::uint32_t
	{
		auto* nt = this->headers ( );

		return nt ? nt->OptionalHeader.SizeOfImage : 0;
	}

	auto image::section_alignment ( ) -> std::uint32_t
	{
		auto* nt = this->headers ( );

		return nt ? nt->OptionalHeader.SectionAlignment : 0;
	}

	auto image::file_alignment ( ) -> std::uint32_t
	{
		auto* nt = this->headers ( );

		return nt ? nt->OptionalHeader.FileAlignment : 0;
	}

	auto image::directory ( directory_entry entry ) -> IMAGE_DATA_DIRECTORY
	{
		auto* nt = this->headers ( );

		if ( !nt || static_cast< std::size_t > ( entry ) >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES )
			return { };

		return nt->OptionalHeader.DataDirectory[ static_cast< std::size_t > ( entry ) ];
	}

	auto image::set_directory ( directory_entry entry, DWORD rva, DWORD size ) -> void
	{
		auto* nt = this->headers ( );

		if ( !nt )
			return;

		if ( static_cast< std::size_t > ( entry ) < IMAGE_NUMBEROF_DIRECTORY_ENTRIES )
		{
			nt->OptionalHeader.DataDirectory[ static_cast< std::size_t > ( entry ) ].VirtualAddress = rva;
			nt->OptionalHeader.DataDirectory[ static_cast< std::size_t > ( entry ) ].Size = size;
		}
	}

	auto image::read_string ( std::uint32_t rva, std::size_t limit ) -> std::string
	{
		if ( rva == 0 || rva >= this->m_data.size ( ) )
			return { };

		std::string result;
		result.reserve ( 64 );

		for ( std::size_t index = 0; index < limit; ++index )
		{
			const auto offset = static_cast< std::size_t > ( rva ) + index;

			if ( offset >= this->m_data.size ( ) )
				break;

			const auto character = static_cast< char > ( this->m_data[ offset ] );

			if ( character == '\0' )
				break;

			result.push_back ( character );
		}

		return result;
	}

	auto image::last_section_end ( ) -> std::uint32_t
	{
		auto* nt = this->headers ( );

		if ( !nt )
			return 0;

		const auto headers = this->sections ( );

		std::uint32_t end = nt->OptionalHeader.SizeOfHeaders;

		for ( std::uint16_t index = 0; index < headers.count ( ); ++index )
		{
			const auto section = headers.at ( index );
			const auto span = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;

			if ( section->VirtualAddress + span > end )
				end = section->VirtualAddress + span;
		}

		return end;
	}

	auto image::grow ( std::uint32_t size ) -> std::uint32_t
	{
		const auto old_size = static_cast< std::uint32_t > ( this->m_data.size ( ) );

		if ( size == 0 )
			return old_size;

		const auto alignment = this->section_alignment ( );

		this->m_data.resize ( align<std::uint32_t> ( old_size + size, alignment ? alignment : 0x1000 ), 0 );

		if ( auto* nt = this->headers ( ) )
			nt->OptionalHeader.SizeOfImage = static_cast< ULONG > ( this->m_data.size ( ) );

		return old_size;
	}

	auto image::remove_section ( const char* name ) -> void
	{
		if ( !this->headers ( ) )
			return;

		this->sections ( ).remove ( name );
	}

	auto image::append_section ( const char* name, std::uint32_t virtual_address, std::uint32_t virtual_size ) -> bool
	{
		auto* nt = this->headers ( );

		if ( !nt )
			return false;

		const auto headers = this->sections ( );
		const auto* slot = headers.at ( headers.count ( ) );

		if ( reinterpret_cast< const std::uint8_t* > ( slot ) + sizeof ( IMAGE_SECTION_HEADER ) >
			this->m_data.data ( ) + this->m_data.size ( ) )
			return false;

		IMAGE_SECTION_HEADER header{ };

		strncpy_s ( reinterpret_cast< char* > ( header.Name ), IMAGE_SIZEOF_SHORT_NAME, name, _TRUNCATE );

		header.VirtualAddress = virtual_address;
		header.Misc.VirtualSize = virtual_size;
		header.SizeOfRawData = align<std::uint32_t> ( virtual_size, this->file_alignment ( ) );
		header.PointerToRawData = 0;
		header.Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

		headers.append ( header );

		return true;
	}

	auto image::to_file_layout ( std::vector< std::uint8_t >& output ) -> bool
	{
		auto* nt = this->headers ( );

		if ( !nt )
			return false;

		const auto file_alignment = this->file_alignment ( );
		const auto section_alignment = this->section_alignment ( );

		if ( file_alignment == 0 || section_alignment == 0 )
			return false;

		auto* dos = reinterpret_cast< IMAGE_DOS_HEADER* > ( this->m_data.data ( ) );

		const auto source_headers = this->sections ( );

		const auto header_size = static_cast< std::size_t > (
			reinterpret_cast< const std::uint8_t* > ( IMAGE_FIRST_SECTION ( nt ) ) - reinterpret_cast< const std::uint8_t* > ( nt ) ) +
			static_cast< std::size_t > ( dos->e_lfanew ) +
			static_cast< std::size_t > ( source_headers.count ( ) ) * sizeof ( IMAGE_SECTION_HEADER );

		if ( header_size > this->m_data.size ( ) )
			return false;

		const auto headers_size = align<std::uint32_t> ( static_cast< std::uint32_t > ( header_size ), file_alignment );

		output.assign ( headers_size, 0 );
		std::memcpy ( output.data ( ), this->m_data.data ( ), header_size );

		auto raw_offset = headers_size;

		for ( std::uint16_t index = 0; index < source_headers.count ( ); ++index )
		{
			const auto source = source_headers.at ( index );

			const auto virtual_size = source->Misc.VirtualSize ? source->Misc.VirtualSize : source->SizeOfRawData;

			auto raw_size = std::max<std::uint32_t> ( source->SizeOfRawData, virtual_size );

			raw_size = align<std::uint32_t> ( raw_size, file_alignment );

			auto* out_nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( output.data ( ) + dos->e_lfanew );

			auto* target = IMAGE_FIRST_SECTION ( out_nt ) + index;

			if ( raw_size == 0 || source->VirtualAddress == 0 )
			{
				target->Misc.VirtualSize = virtual_size;
				target->SizeOfRawData = 0;
				target->PointerToRawData = 0;

				continue;
			}

			output.resize ( raw_offset + raw_size, 0 );

			out_nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( output.data ( ) + dos->e_lfanew );
			target = IMAGE_FIRST_SECTION ( out_nt ) + index;

			if ( source->VirtualAddress < this->m_data.size ( ) )
			{
				const auto available = this->m_data.size ( ) - source->VirtualAddress;

				std::memcpy ( output.data ( ) + raw_offset, this->m_data.data ( ) + source->VirtualAddress,
					std::min<std::size_t> ( raw_size, available ) );
			}

			target->Misc.VirtualSize = virtual_size;
			target->SizeOfRawData = raw_size;
			target->PointerToRawData = raw_offset;

			raw_offset += raw_size;
		}

		auto* last_nt = reinterpret_cast< IMAGE_NT_HEADERS* > ( output.data ( ) + dos->e_lfanew );

		last_nt->OptionalHeader.SizeOfHeaders = headers_size;
		last_nt->OptionalHeader.SizeOfImage = align<std::uint32_t> ( this->last_section_end ( ), section_alignment );

		update_checksum ( output );

		return true;
	}

	auto image::recompute_checksum ( ) -> void
	{
		update_checksum ( this->m_data );
	}
}
