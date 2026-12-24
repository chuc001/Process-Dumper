#pragma once

#include <Windows.h>

#include <cstdint>
#include <string>
#include <vector>

#include "shared/definitions.h"

struct module_info
{
	std::string    path;
	std::uintptr_t base{ 0 };
	std::uint32_t  size{ 0 };
	std::uint32_t  protection{ 0 };
};

struct region_info
{
	std::uint64_t base{ 0 };
	std::uint64_t size{ 0 };
	std::uint32_t protect{ 0 };
	std::uint32_t type{ 0 };
	std::uint32_t state{ 0 };
};

struct enum_diagnostics
{
	std::uint64_t peb{ 0 };
	std::uint64_t ldr{ 0 };
	std::uint64_t head{ 0 };
	std::uint64_t first{ 0 };
	std::uint64_t main_base{ 0 };
	std::uint32_t probe{ 0 };
	std::uint32_t visited{ 0 };
	std::uint32_t valid{ 0 };
	std::uint32_t source{ 0 };
	std::uint32_t main_flags{ 0 };
	std::string   image_path;
};

namespace nexus
{
	class driver
	{
	public:
		driver ( ) = default;
		~driver ( );

		driver ( const driver& ) = delete;
		auto operator= ( const driver& ) -> driver& = delete;

		auto setup ( ) -> bool;
		auto is_valid ( ) const -> bool;
		auto unload ( ) -> void;

		auto read_memory ( std::uint32_t process_id, std::uintptr_t address, void* buffer, std::size_t size, std::uint32_t flags = PD_FLAG_NONE ) -> bool;
		auto query_protection ( std::uint32_t process_id, std::uintptr_t address, std::size_t size, std::uint8_t* protections ) -> bool;
		auto protect_memory ( std::uint32_t process_id, std::uintptr_t address, std::size_t size, std::uint32_t protection, bool restore, std::uint64_t* old_protection ) -> bool;

		auto enumerate_modules ( std::uint32_t process_id, std::uint32_t* status = nullptr, enum_diagnostics* diagnostics = nullptr ) -> std::vector< module_info >;
		auto enumerate_regions ( std::uint32_t process_id ) -> std::vector< region_info >;

		auto suspend_process ( std::uint32_t process_id ) -> bool;
		auto resume_process ( std::uint32_t process_id ) -> bool;

	private:
		auto device_control ( std::uint32_t io_control_code, const void* input, std::uint32_t input_size, void* output, std::uint32_t output_size ) -> bool;

		HANDLE  m_device{ INVALID_HANDLE_VALUE };
	};

	inline const auto g_driver = new driver ( );
}
