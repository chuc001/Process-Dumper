#pragma once

#include <Windows.h>

#include <cstdint>
#include <cstdio>
#include <mutex>

namespace nexus
{
	enum class level : std::uint8_t
	{
		trace = 0,
		stage,
		info,
		success,
		warning,
		error
	};

	struct log_settings
	{
		bool        log_file{ true };
		level       min_level{ level::stage };
		const char* file_path{ "process-dumper.log" };
	};

	class logger
	{
	public:
		logger ( ) = default;

		auto configure ( const log_settings& value ) -> void;
		auto setup ( const char* title ) -> void;
		auto shutdown ( ) -> void;

		auto warning_count ( ) -> std::uint32_t;
		auto error_count ( ) -> std::uint32_t;

		auto blank ( ) -> void;

		template < typename... Args >
		auto write ( level severity, const char* component, const char* format, Args... args ) -> void
		{
			if ( !this->should_write ( severity ) )
				return;

			char message[ 2048 ]{ };
			std::snprintf ( message, sizeof ( message ), format, args... );

			this->emit ( severity, component, message );
		}

		template < typename... Args >
		auto print ( const char* format, Args... args ) -> void
		{
			this->write ( level::info, nullptr, format, args... );
		}

		template < typename... Args >
		auto trace ( const char* format, Args... args ) -> void
		{
			this->write ( level::trace, nullptr, format, args... );
		}

		template < typename... Args >
		auto info ( const char* format, Args... args ) -> void
		{
			this->write ( level::info, nullptr, format, args... );
		}

		template < typename... Args >
		auto info_tag ( const char* component, const char* format, Args... args ) -> void
		{
			this->write ( level::info, component, format, args... );
		}

		template < typename... Args >
		auto success_tag ( const char* component, const char* format, Args... args ) -> void
		{
			this->write ( level::success, component, format, args... );
		}

		template < typename... Args >
		auto warning_tag ( const char* component, const char* format, Args... args ) -> void
		{
			this->write ( level::warning, component, format, args... );
		}

		template < typename... Args >
		auto error_tag ( const char* component, const char* format, Args... args ) -> void
		{
			this->write ( level::error, component, format, args... );
		}

		template < typename... Args >
		auto stage ( std::uint32_t current, std::uint32_t total, const char* format, Args... args ) -> void
		{
			char message[ 2048 ]{ };
			std::snprintf ( message, sizeof ( message ), format, args... );

			this->write ( level::stage, "run", "%02u/%02u  %s", current, total, message );
		}

		template < typename... Args >
		auto success ( const char* format, Args... args ) -> void
		{
			this->write ( level::success, nullptr, format, args... );
		}

		template < typename... Args >
		auto warning ( const char* format, Args... args ) -> void
		{
			this->write ( level::warning, nullptr, format, args... );
		}

		template < typename... Args >
		auto error ( const char* format, Args... args ) -> void
		{
			this->write ( level::error, nullptr, format, args... );
		}

	private:
		auto should_write ( level severity ) const -> bool;
		auto emit ( level severity, const char* component, const char* message ) -> void;

		log_settings  m_settings{ };
		FILE*         m_file{ nullptr };
		std::mutex    m_output_mutex;
		std::uint32_t m_warning_total{ 0 };
		std::uint32_t m_error_total{ 0 };
	};

	inline const auto g_logger = new logger ( );
}
