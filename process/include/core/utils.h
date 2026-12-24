#pragma once

#include <Windows.h>

#include <cstdint>
#include <string>
#include <vector>

namespace nexus
{
	class utils
	{
	public:
		utils ( ) = default;

		auto create_directory ( const std::wstring& path ) -> bool;

		auto read_file ( const std::wstring& path ) -> std::vector< std::uint8_t >;
		auto write_file ( const std::wstring& path, const std::vector< std::uint8_t >& buffer ) -> bool;

		static auto file_name ( const std::string& path ) -> std::string;
		static auto to_lower ( std::string value ) -> std::string;
		static auto iequals ( const std::string& lhs, const std::string& rhs ) -> bool;
	};

	inline const auto g_utils = new utils ( );
}
