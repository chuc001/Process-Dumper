#pragma once

#include <cstdint>
#include <vector>

#include "driver/driver.h"

namespace nexus::memory
{
	class reader
	{
	public:
		reader ( ) = default;

		auto setup ( std::uint32_t process_id, bool fault_in ) -> bool;
		auto teardown ( ) -> void;

		auto read ( std::uintptr_t address, void* buffer, std::size_t size ) -> bool;
		auto unprotect ( std::uintptr_t address, std::size_t size ) -> bool;
		auto protection ( std::uintptr_t address, std::size_t size, std::uint8_t* protections ) -> bool;

		auto modules ( ) -> const std::vector< module_info >&;
		auto regions ( ) -> std::vector< region_info >;
		auto suspend ( ) -> bool;
		auto resume ( ) -> bool;

	private:
		std::uint32_t              m_process_id{ 0 };
		bool                       m_fault_in{ false };
		std::vector< module_info > m_modules{ };
	};
}
