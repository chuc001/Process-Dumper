#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace nexus::pe
{
	struct export_entry
	{
		std::string    name;
		std::uint32_t  rva{ 0 };
		std::uint16_t  ordinal{ 0 };
	};

	class module
	{
	public:
		auto load ( const std::wstring& path ) -> bool;
		auto name ( ) -> const std::string&;

		auto exports ( ) -> const std::unordered_map< std::string, std::uint32_t >&;
		auto find_export ( const std::string& name ) -> std::uint32_t;
		auto find_export_ordinal ( std::uint16_t ordinal ) -> std::uint32_t;
		auto all_exports ( ) -> const std::vector< export_entry >&;

	private:
		std::wstring                                     m_path;
		std::string                                      m_name;
		std::vector< std::uint8_t >                      m_file;
		std::unordered_map< std::string, std::uint32_t > m_by_name;
		std::map< std::uint16_t, std::uint32_t >         m_by_ordinal;
		std::vector< export_entry >                      m_entries;
	};

	auto cache ( const std::wstring& path ) -> module*;
	auto clear_cache ( ) -> void;
}
