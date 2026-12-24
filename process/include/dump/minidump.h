#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace nexus::dump
{
	struct minidump_module
	{
		std::string    name;
		std::uintptr_t base{ 0 };
		std::uint32_t  size{ 0 };
	};

	auto write_minidump ( const std::wstring& path, const std::vector< minidump_module >& modules, const std::vector< std::uint8_t >& image ) -> bool;
}
