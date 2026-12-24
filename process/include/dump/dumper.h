#pragma once

#include <string>
#include <vector>

#include "dump/minidump.h"
#include "dump/options.h"
#include "driver/driver.h"
#include "memory/reader.h"
#include "pe/image.h"
#include "pe/import_directory.h"

namespace nexus::dump
{
	auto request_stop ( ) -> void;
	auto stop_requested ( ) -> bool;

	class dumper
	{
	public:
		explicit dumper ( options& value ) noexcept : m_options ( value ) { }

		auto run ( ) -> bool;

	private:
		auto dump_module ( const module_info& module ) -> bool;
		auto read_module ( const module_info& module, std::vector< std::uint8_t >& buffer ) -> bool;
		auto verify_stability ( const module_info& module, std::vector< std::uint8_t >& buffer ) -> double;
		auto report_protection ( const module_info& module, std::size_t size ) -> void;
		auto dump_extra_regions ( ) -> void;
		auto rebuild_imports ( pe::image& img ) -> void;
		auto collect_exports ( const std::vector< pe::image_ref >& loaded ) -> pe::export_map;
		auto write_output ( pe::image& img, const std::wstring& name ) -> bool;
		auto write_dump_file ( const module_info& module, pe::image& img ) -> bool;
		auto wide ( const std::string& value ) -> std::wstring;

		options           m_options;
		memory::reader    m_reader{ };
		std::uint32_t     m_captured_pages = 0;
		std::uint32_t     m_capturable_pages = 0;
		std::uint32_t     m_total_pages = 0;
	};
}
