#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>

#include "core/log.h"
#include "core/utils.h"
#include "driver/driver.h"
#include "memory/reader.h"

namespace nexus::memory
{
	auto reader::setup ( std::uint32_t process_id, bool fault_in ) -> bool
	{
		this->m_process_id = process_id;
		this->m_fault_in = fault_in;

		if ( !g_driver->setup ( ) )
		{
			g_logger->error_tag ( "reader", "kernel transport is not available" );
			return false;
		}

		g_logger->info_tag ( "reader", "pid %u", process_id );

		auto status = std::uint32_t { 0 };

		enum_diagnostics diagnostics{ };

		this->m_modules = g_driver->enumerate_modules ( process_id, &status, &diagnostics );

		const auto code = static_cast< NTSTATUS > ( status );

		if ( code == STATUS_INVALID_PROCESS )
		{
			g_logger->error_tag ( "reader", "pid %u does not exist or cannot be opened", process_id );
			return false;
		}

		if ( !diagnostics.image_path.empty ( ) )
			g_logger->info_tag ( "reader", "process is %s", diagnostics.image_path.c_str ( ) );
		else
			g_logger->warning_tag ( "reader", "process image name is unknown" );

		if ( this->m_modules.empty ( ) )
		{
			g_logger->trace ( " peb 0x%llX ldr 0x%llX head 0x%llX first 0x%llX", ( unsigned long long ) diagnostics.peb, ( unsigned long long ) diagnostics.ldr, ( unsigned long long ) diagnostics.head, ( unsigned long long ) diagnostics.first );
			g_logger->trace ( " probe %u, visited %u, valid %u, source %u", diagnostics.probe, diagnostics.visited, diagnostics.valid, diagnostics.source );

			if ( code == STATUS_ACCESS_DENIED )
			{
				g_logger->error_tag ( "reader", "pid %u has no readable loader data and no mapped images", process_id );
				return false;
			}

			g_logger->error_tag ( "reader", "pid %u reported no modules, status 0x%08X", process_id, status );
			return false;
		}

		g_logger->info_tag ( "reader", "pid %u over the kernel transport, %u modules from the %s", process_id, static_cast< unsigned > ( this->m_modules.size ( ) ), diagnostics.source == PD_SOURCE_VAD ? "vad scan" : "peb loader list" );

		if ( this->m_modules.size ( ) > 1 )
		{
			g_logger->info_tag ( "reader", "main module base 0x%llX, flags 0x%08X", ( unsigned long long ) diagnostics.main_base, diagnostics.main_flags );

			if ( !diagnostics.image_path.empty ( ) )
			{
				const auto wanted = nexus::utils::file_name ( diagnostics.image_path );

				for ( std::size_t index = 1; index < this->m_modules.size ( ); ++index )
				{
					if ( !nexus::utils::iequals (
							nexus::utils::file_name ( this->m_modules[ index ].path ), wanted ) )
						continue;

					std::swap ( this->m_modules[ 0 ], this->m_modules[ index ] );

					break;
				}
			}
		}

		return true;
	}

	auto reader::teardown ( ) -> void
	{
		g_driver->unload ( );

		this->m_modules.clear ( );
	}

	auto reader::read ( std::uintptr_t address, void* buffer, std::size_t size ) -> bool
	{
		auto flags = PD_FLAG_FORCE_UNPROTECT;

		if ( this->m_fault_in )
			flags |= PD_FLAG_FAULT_IN;

		return g_driver->read_memory ( this->m_process_id, address, buffer, size, flags );
	}

	auto reader::unprotect ( std::uintptr_t address, std::size_t size ) -> bool
	{
		std::uint64_t previous = 0;

		return g_driver->protect_memory ( this->m_process_id, address, size, PAGE_READONLY, false, &previous );
	}

	auto reader::protection ( std::uintptr_t address, std::size_t size, std::uint8_t* protections ) -> bool
	{
		if ( size == 0 || ( size & ( PD_PAGE_SIZE - 1 ) ) )
			return false;

		auto copied = std::size_t { 0 };

		while ( copied < size )
		{
			const auto chunk = std::min<std::size_t> ( size - copied, PD_MAX_PROTECTION_QUERY );

			if ( !g_driver->query_protection ( this->m_process_id, address + copied, chunk, protections + ( copied / PD_PAGE_SIZE ) ) )
				return false;

			copied += chunk;
		}

		return true;
	}

	auto reader::modules ( ) -> const std::vector< module_info >&
	{
		return this->m_modules;
	}

	auto reader::regions ( ) -> std::vector< region_info >
	{
		return g_driver->enumerate_regions ( this->m_process_id );
	}

	auto reader::suspend ( ) -> bool
	{
		return g_driver->suspend_process ( this->m_process_id );
	}

	auto reader::resume ( ) -> bool
	{
		return g_driver->resume_process ( this->m_process_id );
	}
}
