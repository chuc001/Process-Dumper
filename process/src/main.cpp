#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include "core/exception.h"
#include "core/log.h"
#include "core/utils.h"
#include "driver/driver.h"
#include "dump/dumper.h"
#include "dump/options.h"
#include "pe/module.h"

namespace
{
	auto WINAPI console_handler ( DWORD type ) -> BOOL
	{
		switch ( type )
		{
			case CTRL_C_EVENT:
			case CTRL_BREAK_EVENT:
			case CTRL_CLOSE_EVENT:
			case CTRL_LOGOFF_EVENT:
			case CTRL_SHUTDOWN_EVENT:
				nexus::dump::request_stop ( );
				return TRUE;

			default:
				return FALSE;
		}
	}
}

auto main ( int argc, char** argv ) -> int
{
	using namespace nexus;

	log_settings settings{ };

	dump::options options{ };

	if ( !options.parse ( argc, argv ) || options.help )
	{
		options.print_usage ( "process-dumper, usermode side of ProcessDumperDrv.sys" );

		return options.help ? 0 : 1;
	}

	settings.min_level = options.verbose ? level::trace : level::info;

	g_logger->configure ( settings );
	g_logger->setup ( "process-dumper" );

	g_exception->configure ( { true, false, "process-dumper.crash.dmp" } );
	g_exception->setup ( );

	SetConsoleCtrlHandler ( console_handler, TRUE );

	dump::dumper instance ( options );

	const auto success = instance.run ( );

	SetConsoleCtrlHandler ( console_handler, FALSE );

	pe::clear_cache ( );

	g_exception->shutdown ( );

	g_logger->blank ( );

	if ( g_logger->error_count ( ) )
		g_logger->error_tag ( "run", "finished with %u error(s) and %u warning(s)", g_logger->error_count ( ), g_logger->warning_count ( ) );
	else
		g_logger->success_tag ( "run", "finished with %u warning(s)", g_logger->warning_count ( ) );

	g_logger->shutdown ( );

	return success && g_logger->error_count ( ) == 0 ? 0 : 1;
}
