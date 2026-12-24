#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

#include "core/log.h"
#include "core/utils.h"
#include "driver/driver.h"

namespace nexus
{
	driver::~driver ( )
	{
		this->unload ( );
	}

	auto driver::is_valid ( ) const -> bool
	{
		return this->m_device != INVALID_HANDLE_VALUE;
	}

	auto driver::setup ( ) -> bool
	{
		if ( this->is_valid ( ) )
			return true;

		this->m_device = CreateFileW ( PD_USER_DEVICE_NAME, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr );

		if ( this->m_device == INVALID_HANDLE_VALUE )
		{
			g_logger->warning_tag ( "driver", "CreateFile failed (0x%08X)", GetLastError ( ) );
			return false;
		}

		g_logger->success_tag ( "driver", "connected" );

		return true;
	}

	auto driver::unload ( ) -> void
	{
		if ( this->m_device == INVALID_HANDLE_VALUE )
			return;

		CloseHandle ( this->m_device );
		this->m_device = INVALID_HANDLE_VALUE;
	}

	auto driver::device_control ( std::uint32_t io_control_code, const void* input, std::uint32_t input_size, void* output, std::uint32_t output_size ) -> bool
	{
		if ( this->m_device == INVALID_HANDLE_VALUE )
			return false;

		DWORD bytes = 0;
		return DeviceIoControl ( this->m_device, io_control_code, const_cast< void* > ( input ), input_size, output, output_size, &bytes, nullptr ) != FALSE;
	}

	auto driver::read_memory ( std::uint32_t process_id, std::uintptr_t address, void* buffer, std::size_t size, std::uint32_t flags ) -> bool
	{
		auto copied = std::size_t { 0 };

		while ( copied < size )
		{
			const auto chunk = static_cast< std::uint32_t > ( std::min<size_t> ( size - copied, PD_MAX_READ_SIZE ) );

			std::vector< std::uint8_t > input ( sizeof ( PD_MEMORY_REQUEST ) + chunk, 0 );
			auto* request = reinterpret_cast< PD_MEMORY_REQUEST* > ( input.data ( ) );

			request->process_id = process_id;
			request->address = address + copied;
			request->size = chunk;
			request->flags = flags;

			std::vector< std::uint8_t > output ( sizeof ( PD_MEMORY_RESPONSE ) + chunk, 0 );

			if ( !this->device_control ( IOCTL_PD_READ_MEMORY, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
				return false;

			const auto* response = reinterpret_cast< PD_MEMORY_RESPONSE* > ( output.data ( ) );

			if ( response->bytes_processed == 0 )
				return false;

			std::memcpy ( static_cast< std::uint8_t* > ( buffer ) + copied, response->data, response->bytes_processed );
			copied += response->bytes_processed;

			if ( response->bytes_processed < chunk )
				break;
		}

		return copied == size;
	}

	auto driver::query_protection ( std::uint32_t process_id, std::uintptr_t address, std::size_t size, std::uint8_t* protections ) -> bool
	{
		if ( size == 0 || ( size & ( PD_PAGE_SIZE - 1 ) ) || size > PD_MAX_PROTECTION_QUERY )
			return false;

		const auto page_count = static_cast< std::uint32_t > ( size / PD_PAGE_SIZE );

		std::vector< std::uint8_t > input ( sizeof ( PD_PROTECTION_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_PROTECTION_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;
		request->address = address;
		request->size = static_cast< ULONG > ( size );

		std::vector< std::uint8_t > output ( sizeof ( PD_PROTECTION_RESPONSE ) + page_count, 0 );

		if ( !this->device_control ( IOCTL_PD_QUERY_PROTECTION, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
			return false;

		const auto* response = reinterpret_cast< PD_PROTECTION_RESPONSE* > ( output.data ( ) );

		if ( response->status != STATUS_SUCCESS )
			return false;

		std::memcpy ( protections, response->protections, page_count );

		return true;
	}

	auto driver::protect_memory ( std::uint32_t process_id, std::uintptr_t address, std::size_t size, std::uint32_t protection, bool restore, std::uint64_t* old_protection ) -> bool
	{
		std::vector< std::uint8_t > input ( sizeof ( PD_PROTECT_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_PROTECT_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;
		request->address = address;
		request->size = static_cast< ULONG > ( size );
		request->protection = protection;
		request->restore = restore ? 1 : 0;

		std::vector< std::uint8_t > output ( sizeof ( PD_PROTECT_RESPONSE ), 0 );

		if ( !this->device_control ( IOCTL_PD_PROTECT_MEMORY, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
			return false;

		const auto* response = reinterpret_cast< PD_PROTECT_RESPONSE* > ( output.data ( ) );

		if ( response->status != STATUS_SUCCESS )
			return false;

		if ( old_protection )
			*old_protection = response->old_protection;

		return true;
	}

	auto driver::enumerate_modules ( std::uint32_t process_id, std::uint32_t* status, enum_diagnostics* diagnostics ) -> std::vector< module_info >
	{
		std::vector< module_info > modules;

		if ( status )
			*status = static_cast< std::uint32_t > ( STATUS_SUCCESS );

		if ( diagnostics )
			*diagnostics = enum_diagnostics{ };

		std::vector< std::uint8_t > input ( sizeof ( PD_ENUM_MODULES_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_ENUM_MODULES_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;
		request->capacity = PD_MAX_MODULE_RECORDS;

		std::vector< std::uint8_t > output ( sizeof ( PD_ENUM_MODULES_RESPONSE ) +
			( PD_MAX_MODULE_RECORDS - 1 ) * sizeof ( PD_MODULE_RECORD ), 0 );

		if ( !this->device_control ( IOCTL_PD_ENUM_MODULES, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
		{
			if ( status )
				*status = static_cast< std::uint32_t > ( STATUS_ACCESS_DENIED );

			return modules;
		}

		const auto* response = reinterpret_cast< PD_ENUM_MODULES_RESPONSE* > ( output.data ( ) );

		if ( status )
			*status = static_cast< std::uint32_t > ( response->status );

		if ( diagnostics )
		{
			const auto& source = response->diagnostics;

			diagnostics->peb = source.peb;
			diagnostics->ldr = source.ldr;
			diagnostics->head = source.head;
			diagnostics->first = source.first;
			diagnostics->main_base = source.main_base;
			diagnostics->probe = source.probe;
			diagnostics->visited = source.visited;
			diagnostics->valid = source.valid;
			diagnostics->source = source.source;
			diagnostics->main_flags = source.main_flags;
			diagnostics->image_path.assign ( source.image_path,
				strnlen ( source.image_path, PD_MAX_PATH_LENGTH ) );
		}

		if ( response->status != STATUS_SUCCESS )
			return modules;

		const auto total = std::min< std::uint32_t > ( response->total, PD_MAX_MODULE_RECORDS );

		modules.reserve ( total );

		for ( std::uint32_t index = 0; index < total; ++index )
		{
			const auto& record = response->records[ index ];

			module_info module{ };
			module.path = std::string ( record.path );
			module.base = static_cast< std::uintptr_t > ( record.base );
			module.size = record.size;
			module.protection = record.protection;

			modules.push_back ( module );
		}

		return modules;
	}

	auto driver::enumerate_regions ( std::uint32_t process_id ) -> std::vector< region_info >
	{
		std::vector< region_info > regions;

		std::vector< std::uint8_t > input ( sizeof ( PD_ENUM_REGIONS_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_ENUM_REGIONS_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;
		request->capacity = PD_MAX_REGION_RECORDS;

		std::vector< std::uint8_t > output ( sizeof ( PD_ENUM_REGIONS_RESPONSE ) +
			( PD_MAX_REGION_RECORDS - 1 ) * sizeof ( PD_REGION_RECORD ), 0 );

		if ( !this->device_control ( IOCTL_PD_ENUM_REGIONS, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
			return regions;

		const auto* response = reinterpret_cast< PD_ENUM_REGIONS_RESPONSE* > ( output.data ( ) );

		if ( response->status != STATUS_SUCCESS )
			return regions;

		const auto total = std::min< std::uint32_t > ( response->total, PD_MAX_REGION_RECORDS );

		regions.reserve ( total );

		for ( std::uint32_t index = 0; index < total; ++index )
		{
			const auto& record = response->records[ index ];

			region_info region{ };
			region.base = record.base;
			region.size = record.size;
			region.protect = record.protect;
			region.type = record.type;
			region.state = record.state;

			regions.push_back ( region );
		}

		return regions;
	}

	auto driver::suspend_process ( std::uint32_t process_id ) -> bool
	{
		std::vector< std::uint8_t > input ( sizeof ( PD_CONTROL_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_CONTROL_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;

		std::vector< std::uint8_t > output ( sizeof ( PD_CONTROL_RESPONSE ), 0 );

		if ( !this->device_control ( IOCTL_PD_SUSPEND_PROCESS, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
			return false;

		return reinterpret_cast< PD_CONTROL_RESPONSE* > ( output.data ( ) )->status == STATUS_SUCCESS;
	}

	auto driver::resume_process ( std::uint32_t process_id ) -> bool
	{
		std::vector< std::uint8_t > input ( sizeof ( PD_CONTROL_REQUEST ), 0 );
		auto* request = reinterpret_cast< PD_CONTROL_REQUEST* > ( input.data ( ) );

		request->process_id = process_id;

		std::vector< std::uint8_t > output ( sizeof ( PD_CONTROL_RESPONSE ), 0 );

		if ( !this->device_control ( IOCTL_PD_RESUME_PROCESS, input.data ( ), ( std::uint32_t ) input.size ( ), output.data ( ), ( std::uint32_t ) output.size ( ) ) )
			return false;

		return reinterpret_cast< PD_CONTROL_RESPONSE* > ( output.data ( ) )->status == STATUS_SUCCESS;
	}
}
