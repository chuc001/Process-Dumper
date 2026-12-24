#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace nexus::dump
{
	struct options
	{
		std::uint32_t process_id{ 0 };
		std::string   module_name;
		std::string   output_directory{ "." };

		std::uint32_t passes{ 2 };
		double        factor{ 0.95 };
		std::uint32_t delay{ 0 };

		bool rebase{ false };
		bool suspend{ false };
		bool unprotect{ false };
		bool minidump{ false };
		bool flat{ false };
		bool stability{ true };
		bool wait{ false };
		bool fault_in{ false };
		bool dump_all{ false };
		bool regions{ false };
		std::uint64_t regions_min_size{ 4096 };
		std::uint64_t regions_max_size{ 256ULL * 1024 * 1024 };
		bool verbose{ false };
		bool help{ false };

		std::vector< std::string > ignore_sections;

		auto parse ( int argc, char** argv ) -> bool;
		auto print_usage ( const char* title ) -> void;
	};
}
