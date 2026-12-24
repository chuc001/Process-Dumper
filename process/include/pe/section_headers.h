#pragma once

#include <Windows.h>

#include <cstdint>

namespace nexus::pe
{
	class image;

	class section_headers
	{
		friend class image;

		PIMAGE_NT_HEADERS m_headers{ nullptr };

		explicit section_headers ( PIMAGE_NT_HEADERS headers ) noexcept;
		auto realign ( ) const noexcept -> void;

	public:
		auto count ( ) const -> std::uint16_t;
		auto at ( std::uint16_t index ) const -> PIMAGE_SECTION_HEADER;
		auto append ( const IMAGE_SECTION_HEADER& header ) const -> void;
		auto remove ( const char* name ) const -> void;
		auto remove ( std::uint16_t index ) const -> void;
	};
}
