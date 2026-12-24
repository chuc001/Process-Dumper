#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <dbghelp.h>
#include <cstdint>
#include <cstdio>

#include "core/exception.h"
#include "core/log.h"

#pragma comment ( lib, "dbghelp.lib" )

namespace nexus
{
	namespace
	{
		exception_config s_config{ };
		LPTOP_LEVEL_EXCEPTION_FILTER s_previous_filter{ nullptr };

		auto exception_name ( std::uint32_t code ) -> const char*
		{
			switch ( code )
			{
				case EXCEPTION_ACCESS_VIOLATION:      return "ACCESS_VIOLATION";
				case EXCEPTION_ARRAY_BOUNDS_EXCEEDED: return "ARRAY_BOUNDS_EXCEEDED";
				case EXCEPTION_BREAKPOINT:            return "BREAKPOINT";
				case EXCEPTION_DATATYPE_MISALIGNMENT: return "DATATYPE_MISALIGNMENT";
				case EXCEPTION_FLT_DIVIDE_BY_ZERO:    return "FLT_DIVIDE_BY_ZERO";
				case EXCEPTION_FLT_INVALID_OPERATION: return "FLT_INVALID_OPERATION";
				case EXCEPTION_ILLEGAL_INSTRUCTION:   return "ILLEGAL_INSTRUCTION";
				case EXCEPTION_INT_DIVIDE_BY_ZERO:    return "INT_DIVIDE_BY_ZERO";
				case EXCEPTION_INT_OVERFLOW:          return "INT_OVERFLOW";
				case EXCEPTION_PRIV_INSTRUCTION:      return "PRIV_INSTRUCTION";
				case EXCEPTION_STACK_OVERFLOW:        return "STACK_OVERFLOW";
				case EXCEPTION_IN_PAGE_ERROR:         return "IN_PAGE_ERROR";
				default:                              return "UNKNOWN_EXCEPTION";
			}
		}

		auto module_offset ( void* address, char* module_name, std::size_t module_name_size ) -> std::uintptr_t
		{
			HMODULE module_handle = nullptr;

			if ( !GetModuleHandleExA ( GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, reinterpret_cast< LPCSTR > ( address ), &module_handle ) )
				return 0;

			module_name[ 0 ] = '\0';

			if ( !GetModuleFileNameA ( module_handle, module_name, static_cast< DWORD > ( module_name_size ) ) )
				return 0;

			return reinterpret_cast< std::uintptr_t > ( address ) - reinterpret_cast< std::uintptr_t > ( module_handle );
		}

		auto write_dump ( EXCEPTION_POINTERS* exception_pointers ) -> void
		{
			const auto file = CreateFileA ( s_config.dump_path, GENERIC_WRITE, 0, nullptr,
				CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr );

			if ( file == INVALID_HANDLE_VALUE )
				return;

			MINIDUMP_EXCEPTION_INFORMATION information{ };

			information.ThreadId = GetCurrentThreadId ( );
			information.ClientPointers = TRUE;
			information.ExceptionPointers = exception_pointers;

			MiniDumpWriteDump ( GetCurrentProcess ( ), GetCurrentProcessId ( ), file, static_cast< MINIDUMP_TYPE > ( MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithUnloadedModules ), &information, nullptr, nullptr );

			CloseHandle ( file );
		}
	}

	auto exception::configure ( const exception_config& value ) -> void
	{
		s_config = value;
	}

	auto exception::setup ( ) -> void
	{
		s_previous_filter = SetUnhandledExceptionFilter ( &exception::handle );
	}

	auto exception::shutdown ( ) -> void
	{
		if ( s_previous_filter )
		{
			SetUnhandledExceptionFilter ( s_previous_filter );

			s_previous_filter = nullptr;
		}
	}

	auto exception::handle ( EXCEPTION_POINTERS* exception_pointers ) -> LONG
	{
		if ( exception_pointers && exception_pointers->ExceptionRecord )
		{
			const auto record = exception_pointers->ExceptionRecord;
			const auto address = record->ExceptionAddress;
			const auto code = record->ExceptionCode;

			char module_name[ MAX_PATH ]{ };
			const auto offset = module_offset ( address, module_name, sizeof ( module_name ) );

			if ( offset )
				g_logger->error ( "crash: %s at %p + 0x%llX (%s)", exception_name ( code ), address, ( unsigned long long ) offset, module_name );
			else
				g_logger->error ( "crash: %s at %p (%s)", exception_name ( code ), address, module_name );
		}

		if ( s_config.write_dump )
		{
			write_dump ( exception_pointers );

			if ( GetLastError ( ) != ERROR_SUCCESS )
				g_logger->error ( "crash: WriteMiniDump failed (0x%08X)", GetLastError ( ) );
			else
				g_logger->error ( "crash: dump written to %s", s_config.dump_path );
		}

		if ( s_config.show_dialog )
			MessageBoxA ( nullptr, "The dumper hit an unhandled exception.\nSee the log and the dump for details.", "process-dumper", MB_ICONERROR | MB_OK );

		return EXCEPTION_EXECUTE_HANDLER;
	}
}
