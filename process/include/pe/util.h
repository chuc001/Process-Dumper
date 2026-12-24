#pragma once

#include <cstdint>

namespace nexus::pe
{
	constexpr std::uint32_t PAGE_SIZE = 0x1000;

	enum class directory_entry : std::uint16_t
	{
		exports = 0,
		imports = 1,
		resource = 2,
		exception = 3,
		security = 4,
		base_relocation = 5,
		debug = 6,
		architecture = 7,
		global_ptr = 8,
		tls = 9,
		load_config = 10,
		bound_import = 11,
		iat = 12,
		delay_import = 13,
		com_descriptor = 14,
		reserved = 15
	};

	template < typename T >
	constexpr auto align ( T value, std::uint32_t alignment ) -> T
	{
		return ( value + alignment - 1 ) & ~static_cast< T > ( alignment - 1 );
	}
}
