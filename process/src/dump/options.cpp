#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstdlib>
#include <string>

#include "core/log.h"
#include "core/utils.h"
#include "dump/options.h"

namespace nexus::dump
{
	namespace
	{
		auto split_list ( const std::string& value ) -> std::vector< std::string >
		{
			std::vector< std::string > result;
			std::string current;

			for ( const auto character : value )
			{
				if ( character == ',' || character == ';' )
				{
					if ( !current.empty ( ) )
						result.push_back ( current );

					current.clear ( );
					continue;
				}

				current.push_back ( character );
			}

			if ( !current.empty ( ) )
				result.push_back ( current );

			return result;
		}
	}

	auto options::parse ( int argc, char** argv ) -> bool
	{
		bool failed = false;

		for ( int index = 1; index < argc; ++index )
		{
			const std::string argument = argv[ index ];

			auto value = [ & ] ( ) -> std::string
			{
				if ( index + 1 >= argc )
				{
					g_logger->error ( "options: \"%s\" needs a value", argument.c_str ( ) );
					failed = true;

					return { };
				}

				return argv[ ++index ];
			};

			auto unsigned_value = [ & ] ( ) -> std::uint32_t
			{
				const auto text = value ( );

				if ( text.empty ( ) )
					return 0;

				return static_cast< std::uint32_t > ( std::strtoul ( text.c_str ( ), nullptr, 0 ) );
			};

			if ( argument == "-p" || argument == "--process" )
			{
				this->process_id = unsigned_value ( );
			}
			else if ( argument == "-m" || argument == "--module" )
			{
				this->module_name = value ( );
			}
			else if ( argument == "-o" || argument == "--output" )
			{
				this->output_directory = value ( );
			}
			else if ( argument == "-i" || argument == "--ignore-sections" )
			{
				for ( auto& section : split_list ( value ( ) ) )
					this->ignore_sections.push_back ( g_utils->to_lower ( section ) );
			}
			else if ( argument == "-P" || argument == "--passes" )
			{
				this->passes = std::max<std::uint32_t> ( 1, unsigned_value ( ) );
			}
			else if ( argument == "-f" || argument == "--factor" )
			{
				const auto text = value ( );

				if ( !text.empty ( ) )
					this->factor = std::atof ( text.c_str ( ) );
			}
			else if ( argument == "-d" || argument == "--delay" )
			{
				this->delay = unsigned_value ( );
			}
			else if ( argument == "-r" || argument == "--rebase" )
			{
				this->rebase = true;
			}
			else if ( argument == "-n" || argument == "--no-stability" )
			{
				this->stability = false;
			}
			else if ( argument == "--suspend" )
			{
				this->suspend = true;
			}
			else if ( argument == "--unprotect" )
			{
				this->unprotect = true;
			}
			else if ( argument == "--minidump" )
			{
				this->minidump = true;
			}
			else if ( argument == "--flat" )
			{
				this->flat = true;
			}
			else if ( argument == "--wait" )
			{
				this->wait = true;
			}
			else if ( argument == "--fault-in" )
			{
				this->fault_in = true;
			}
			else if ( argument == "--all" )
			{
				this->dump_all = true;
			}
			else if ( argument == "--regions" )
			{
				this->regions = true;
			}
			else if ( argument == "--regions-min" )
			{
				this->regions_min_size = std::strtoull ( value ( ).c_str ( ), nullptr, 0 );
			}
			else if ( argument == "--regions-max" )
			{
				this->regions_max_size = std::strtoull ( value ( ).c_str ( ), nullptr, 0 );
			}
			else if ( argument == "-v" || argument == "--verbose" )
			{
				this->verbose = true;
			}
			else if ( argument == "-h" || argument == "--help" || argument == "/?" )
			{
				this->help = true;
			}
			else
			{
				g_logger->error ( "options: unknown argument \"%s\"", argument.c_str ( ) );
				failed = true;
			}
		}

		return !failed;
	}

	auto options::print_usage ( const char* title ) -> void
	{
		g_logger->blank ( );
		g_logger->print ( "%s", title );

		g_logger->blank ( );
		g_logger->print ( "usage: process-dumper -p <pid> [-m <module>] [-o <directory>] [options]" );

		g_logger->blank ( );
		g_logger->print ( "  -p, --process <pid>          target process, required" );
		g_logger->print ( "  -m, --module <name>         module to dump, the main image by default" );
		g_logger->print ( "  -o, --output <directory>     where to write, the working directory by default" );
		g_logger->print ( "  -P, --passes <count>         read passes before saving, 2 by default" );
		g_logger->print ( "  -f, --factor <0..1>         page match ratio that ends the passes, 0.95 by default" );
		g_logger->print ( "  -d, --delay <ms>            pause between passes" );
		g_logger->print ( "  -i, --ignore-sections <a,b> sections left out while reading" );
		g_logger->print ( "  -r, --rebase                write the image base the module was mapped at" );
		g_logger->print ( "  -n, --no-stability           a single pass, no page comparison" );
		g_logger->print ( "      --suspend               suspend the process while it is read" );
		g_logger->print ( "      --unprotect             drop page protection on the module range" );
		g_logger->print ( "      --minidump              also write a minidump of the module" );
		g_logger->print ( "      --flat                  keep the mapped layout instead of a file layout" );
		g_logger->print ( "      --all                   dump every module that matches -m" );
		g_logger->print ( "      --regions               after the module, also dump committed memory regions outside every loaded module" );
		g_logger->print ( "      --regions-min <bytes>   minimum region size, 4096 by default" );
		g_logger->print ( "      --regions-max <bytes>   maximum region size, 256 MiB by default" );
		g_logger->print ( "      --wait                  keep dumping until this window is closed" );
		g_logger->print ( "      --fault-in              touch every page so the target decrypts it" );
		g_logger->print ( "  -v, --verbose               trace level logging" );
		g_logger->print ( "  -h, --help                  this text" );

		g_logger->blank ( );
	}
}
