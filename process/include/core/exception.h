#pragma once

#include <Windows.h>

namespace nexus
{
	struct exception_config
	{
		bool        write_dump{ true };
		bool        show_dialog{ true };
		const char* dump_path{ "process-dumper.dmp" };
	};

	class exception
	{
	public:
		exception ( ) = default;

		auto configure ( const exception_config& value ) -> void;
		auto setup ( ) -> void;
		auto shutdown ( ) -> void;

		static auto handle ( EXCEPTION_POINTERS* exception_pointers ) -> LONG;
	};

	inline const auto g_exception = new exception ( );
}
