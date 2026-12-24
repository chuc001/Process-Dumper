#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>

#include "core/log.h"

namespace nexus
{
	namespace
	{
		thread_local const char* s_current_component{ nullptr };

		constexpr auto level_name ( level value ) -> const char*
		{
			switch ( value )
			{
				case level::trace:   return "DBG";
				case level::stage:   return "STEP";
				case level::success: return "OK";
				case level::warning: return "WARN";
				case level::error:   return "ERR";
				default:             return "INFO";
			}
		}

		constexpr auto level_color ( level value ) -> const char*
		{
			switch ( value )
			{
				case level::trace:   return "\x1b[38;2;125;135;165m";
				case level::stage:   return "\x1b[38;2;125;215;255m";
				case level::success: return "\x1b[38;2;115;195;255m";
				case level::warning: return "\x1b[38;2;185;150;255m";
				case level::error:   return "\x1b[38;2;255;115;170m";
				default:             return "\x1b[38;2;170;125;255m";
			}
		}

		constexpr auto time_color ( ) -> const char* { return "\x1b[38;2;105;115;150m"; }
		constexpr auto reset_color ( ) -> const char* { return "\x1b[0m"; }
		constexpr auto message_color ( ) -> const char* { return "\x1b[38;2;224;235;255m"; }

		auto trim_line_end ( char* text ) -> void
		{
			std::size_t end = std::strlen ( text );

			while ( end > 0 && ( text[ end - 1 ] == '\n' || text[ end - 1 ] == '\r' || text[ end - 1 ] == ' ' ) )
				--end;

			text[ end ] = '\0';
		}

		auto append_timestamp ( char* out, std::size_t out_size ) -> void
		{
			const auto now = std::chrono::system_clock::now ( );
			const auto t = std::chrono::system_clock::to_time_t ( now );

			tm local_tm{ };
			localtime_s ( &local_tm, &t );
			std::snprintf ( out, out_size, "%02d:%02d:%02d", local_tm.tm_hour, local_tm.tm_min, local_tm.tm_sec );
		}
	}

	auto logger::should_write ( level severity ) const -> bool
	{
		return static_cast< int > ( severity ) >= static_cast< int > ( this->m_settings.min_level );
	}

	auto logger::emit ( level severity, const char* component, const char* message ) -> void
	{
		char trimmed[ 2048 ]{ };
		std::snprintf ( trimmed, sizeof ( trimmed ), "%s", message );
		trim_line_end ( trimmed );

		const char* tag = ( component && component[ 0 ] ) ? component : s_current_component;

		char time_stamp[ 16 ]{ };
		append_timestamp ( time_stamp, sizeof ( time_stamp ) );

		{
			std::lock_guard< std::mutex > guard ( this->m_output_mutex );

			if ( this->m_file )
			{
				std::fprintf ( this->m_file, "%s  %-4s  [%s]  %s\n", time_stamp, level_name ( severity ), tag ? tag : "app", trimmed );
				std::fflush ( this->m_file );
			}

			const char* resolved_tag = tag ? tag : "app";

			constexpr const char* tag_color = "\x1b[38;2;140;160;210m";
			constexpr const char* bracket_color = "\x1b[38;2;80;90;120m";

			std::printf ( "%s%s%s  %s%-4s%s  %s[%s%-7s%s]%s  %s%s%s\n",
				time_color ( ), time_stamp, reset_color ( ),
				level_color ( severity ), level_name ( severity ), reset_color ( ),
				bracket_color, tag_color, resolved_tag, bracket_color, reset_color ( ),
				message_color ( ), trimmed, reset_color ( ) );

			if ( severity == level::warning )
				this->m_warning_total += 1;
			else if ( severity == level::error )
				this->m_error_total += 1;

			std::fflush ( stdout );
		}
	}

	auto logger::configure ( const log_settings& value ) -> void
	{
		this->m_settings = value;
	}

	auto logger::setup ( const char* title ) -> void
	{
		SetConsoleTitleA ( title );
		SetConsoleOutputCP ( CP_UTF8 );

		const auto std_handle = GetStdHandle ( STD_OUTPUT_HANDLE );
		if ( std_handle != INVALID_HANDLE_VALUE )
		{
			DWORD mode = 0;
			if ( GetConsoleMode ( std_handle, &mode ) )
			{
				mode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
				SetConsoleMode ( std_handle, mode );
			}

			CONSOLE_FONT_INFOEX font_info{ };
			font_info.cbSize = sizeof ( font_info );
			if ( GetCurrentConsoleFontEx ( std_handle, FALSE, &font_info ) )
			{
				font_info.nFont = 0;
				font_info.dwFontSize.X = 0;
				font_info.dwFontSize.Y = 18;
				font_info.FontFamily = FF_DONTCARE;
				font_info.FontWeight = FW_NORMAL;

				const wchar_t* preferred[] = { L"Cascadia Mono", L"Cascadia Code", L"JetBrains Mono", L"Consolas", L"Lucida Console" };

				for ( const auto* name : preferred )
				{
					wcscpy_s ( font_info.FaceName, name );
					if ( SetCurrentConsoleFontEx ( std_handle, FALSE, &font_info ) )
						break;
				}
			}
		}

		std::printf ( "\x1b[38;2;115;195;255m" );
		std::printf ( "    ____                                ____                                 \n" );
		std::printf ( "   / __ \\_________  ________  __________/ __ \\__  ______ ___  ____  ___  _____\n" );
		std::printf ( "  / /_/ / ___/ __ \\/ ___/ _ \\/ ___/ ___/ / / / / / / __ `__ \\/ __ \\/ _ \\/ ___/\n" );
		std::printf ( " / ____/ /  / /_/ / /__/  __(__  |__  ) /_/ / /_/ / / / / / / /_/ /  __/ /    \n" );
		std::printf ( "/_/   /_/   \\____/\\___/\\___/____/____/_____/\\__,_/_/ /_/ /_/ .___/\\___/_/     \n" );
		std::printf ( "                                                          /_/                 \n" );
		std::printf ( "\x1b[38;2;140;160;210m          usermode  |  PdMemSvc kernel transport  |  pe / imports / regions\n" );
		std::printf ( "\x1b[38;2;80;90;120m--------------------------------------------------------------------------------\x1b[0m\n\n" );
		std::fflush ( stdout );

		if ( this->m_settings.log_file && !this->m_file )
			fopen_s ( &this->m_file, this->m_settings.file_path, "a" );
	}

	auto logger::shutdown ( ) -> void
	{
		std::lock_guard< std::mutex > guard ( this->m_output_mutex );

		if ( this->m_file )
		{
			std::fflush ( this->m_file );
			std::fclose ( this->m_file );
			this->m_file = nullptr;
		}
	}

	auto logger::warning_count ( ) -> std::uint32_t
	{
		return this->m_warning_total;
	}

	auto logger::error_count ( ) -> std::uint32_t
	{
		return this->m_error_total;
	}

	auto logger::blank ( ) -> void
	{
		std::lock_guard< std::mutex > guard ( this->m_output_mutex );

		std::printf ( "\n" );
		std::fflush ( stdout );

		if ( this->m_file )
		{
			std::fprintf ( this->m_file, "\n" );
			std::fflush ( this->m_file );
		}
	}
}
