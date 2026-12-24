#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstring>

#include "pe/section_headers.h"
#include "pe/util.h"

namespace nexus::pe
{
	section_headers::section_headers ( PIMAGE_NT_HEADERS headers ) noexcept : m_headers ( headers )
	{
		this->realign ( );
	}

	auto section_headers::realign ( ) const noexcept -> void
	{
		const auto section_alignment = this->m_headers->OptionalHeader.SectionAlignment;
		const auto file_alignment = this->m_headers->OptionalHeader.FileAlignment;

		for ( std::uint16_t index = 0; index < this->count ( ); ++index )
		{
			auto section = this->at ( index );

			section->VirtualAddress = ( section->VirtualAddress / section_alignment ) * section_alignment;
			section->SizeOfRawData = ( section->SizeOfRawData / file_alignment ) * file_alignment;
		}
	}

	auto section_headers::count ( ) const -> std::uint16_t
	{
		return this->m_headers->FileHeader.NumberOfSections;
	}

	auto section_headers::at ( std::uint16_t index ) const -> PIMAGE_SECTION_HEADER
	{
		return IMAGE_FIRST_SECTION ( this->m_headers ) + index;
	}

	auto section_headers::append ( const IMAGE_SECTION_HEADER& header ) const -> void
	{
		const auto* first = reinterpret_cast< const std::uint8_t* > ( &header );
		std::uint8_t* last = reinterpret_cast< std::uint8_t* > ( this->at ( this->count ( ) ) );

		std::copy ( first, first + sizeof ( IMAGE_SECTION_HEADER ), last );

		++this->m_headers->FileHeader.NumberOfSections;
	}

	auto section_headers::remove ( const char* name ) const -> void
	{
		for ( std::uint16_t index = 0; index < this->count ( ); ++index )
		{
			const auto section = this->at ( index );

			if ( std::strncmp ( reinterpret_cast< const char* > ( section->Name ), name, IMAGE_SIZEOF_SHORT_NAME ) == 0 )
			{
				this->remove ( index );
				return;
			}
		}
	}

	auto section_headers::remove ( std::uint16_t index ) const -> void
	{
		const auto total = this->count ( );

		if ( index >= total )
			return;

		std::uint8_t* const base = reinterpret_cast< std::uint8_t* > ( this->at ( 0 ) );
		std::uint8_t* const target = base + ( index * sizeof ( IMAGE_SECTION_HEADER ) );
		std::uint8_t* const last = base + ( ( total - 1 ) * sizeof ( IMAGE_SECTION_HEADER ) );

		std::copy ( target + sizeof ( IMAGE_SECTION_HEADER ), last + sizeof ( IMAGE_SECTION_HEADER ), target );
		std::memset ( last, 0, sizeof ( IMAGE_SECTION_HEADER ) );

		--this->m_headers->FileHeader.NumberOfSections;
	}
}
