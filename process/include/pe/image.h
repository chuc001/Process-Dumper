#pragma once

#include <Windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "pe/section_headers.h"
#include "pe/util.h"

namespace nexus::pe
{
	auto update_checksum ( std::vector< std::uint8_t >& buffer ) -> std::uint32_t;

	class image
	{
	public:
		image ( ) = default;

		auto reset ( std::vector< std::uint8_t > data ) -> bool;
		auto release ( ) -> void;

		auto data ( ) -> std::uint8_t*;
		auto bytes ( ) -> std::vector< std::uint8_t >&;
		auto size ( ) -> std::size_t;
		auto valid ( ) -> bool;

		auto headers ( ) -> PIMAGE_NT_HEADERS;
		auto sections ( ) -> section_headers;

		auto entry_point ( ) -> std::uint32_t;
		auto set_entry_point ( std::uint32_t value ) -> void;

		auto image_base ( ) -> std::uint64_t;
		auto set_image_base ( std::uint64_t value ) -> void;
		auto size_of_image ( ) -> std::uint32_t;
		auto section_alignment ( ) -> std::uint32_t;
		auto file_alignment ( ) -> std::uint32_t;

		auto directory ( directory_entry entry ) -> IMAGE_DATA_DIRECTORY;
		auto set_directory ( directory_entry entry, DWORD rva, DWORD size ) -> void;

		template < typename T >
		auto at ( std::uint32_t rva ) -> T*
		{
			if ( rva == 0 || static_cast< std::size_t > ( rva ) + sizeof ( T ) > this->m_data.size ( ) )
				return nullptr;

			return reinterpret_cast< T* > ( this->m_data.data ( ) + rva );
		}

		template < typename T >
		auto read ( std::uint32_t rva, T& out ) -> bool
		{
			const auto* source = this->at< T > ( rva );

			if ( !source )
				return false;

			out = *source;

			return true;
		}

		template < typename T >
		auto write ( std::uint32_t rva, T value ) -> bool
		{
			auto* destination = this->at< T > ( rva );

			if ( !destination )
				return false;

			*destination = value;

			return true;
		}

		auto read_string ( std::uint32_t rva, std::size_t limit = 512 ) -> std::string;
		auto grow ( std::uint32_t size ) -> std::uint32_t;
		auto last_section_end ( ) -> std::uint32_t;

		auto remove_section ( const char* name ) -> void;
		auto append_section ( const char* name, std::uint32_t virtual_address, std::uint32_t virtual_size ) -> bool;

		auto to_file_layout ( std::vector< std::uint8_t >& output ) -> bool;
		auto recompute_checksum ( ) -> void;

	private:
		std::vector< std::uint8_t > m_data;
	};
}
