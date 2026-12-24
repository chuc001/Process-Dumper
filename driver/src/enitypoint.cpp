#define WIN32_LEAN_AND_MEAN

#include <ntifs.h>
#include <ntstrsafe.h>

#include "driver/driver.h"

namespace
{
    auto complete_irp ( PIRP irp, NTSTATUS status, ULONG information ) -> NTSTATUS
    {
        irp->IoStatus.Status = status;
        irp->IoStatus.Information = information;

        IofCompleteRequest ( irp, IO_NO_INCREMENT );

        return status;
    }

    auto create_handler ( PDEVICE_OBJECT device_object, PIRP irp ) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER ( device_object );

        if ( !irp )
            return STATUS_INVALID_DEVICE_REQUEST;

        return complete_irp ( irp, STATUS_SUCCESS, 0 );
    }

    auto close_handler ( PDEVICE_OBJECT device_object, PIRP irp ) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER ( device_object );

        if ( !irp )
            return STATUS_INVALID_DEVICE_REQUEST;

        return complete_irp ( irp, STATUS_SUCCESS, 0 );
    }

    auto cleanup_handler ( PDEVICE_OBJECT device_object, PIRP irp ) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER ( device_object );

        if ( !irp )
            return STATUS_INVALID_DEVICE_REQUEST;

        return complete_irp ( irp, STATUS_SUCCESS, 0 );
    }

    auto device_control_handler ( PDEVICE_OBJECT device_object, PIRP irp ) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER ( device_object );

        const auto stack = IoGetCurrentIrpStackLocation ( irp );
        const auto ioctl = stack->Parameters.DeviceIoControl.IoControlCode;
        const auto input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
        const auto output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;

        PVOID buffer = irp->AssociatedIrp.SystemBuffer;

        ULONG information = 0;
        NTSTATUS status = STATUS_NOT_IMPLEMENTED;

        if ( !buffer || output_length < sizeof ( NTSTATUS ) )
        {
            return complete_irp ( irp, STATUS_BUFFER_TOO_SMALL, 0 );
        }

        switch ( ioctl )
        {
            case IOCTL_PD_READ_MEMORY:
            {
                if ( input_length < sizeof ( PD_MEMORY_REQUEST ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_MEMORY_REQUEST ) buffer;

                if ( request->size == 0 || request->size > PD_MAX_READ_SIZE )
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }

                if ( output_length < sizeof ( PD_MEMORY_RESPONSE ) + request->size - 1 )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* response = ( PPD_MEMORY_RESPONSE ) buffer;

                ULONG processed = 0;
                status = nexus::kernel::read_virtual ( request->process_id, request->address, response->data, request->size, request->flags, &processed );

                response->status = status;
                response->bytes_processed = processed;
                response->flags = request->flags;

                information = ( ULONG ) ( sizeof ( PD_MEMORY_RESPONSE ) + processed );
                status = STATUS_SUCCESS;
                break;
            }

            case IOCTL_PD_QUERY_PROTECTION:
            {
                if ( input_length < sizeof ( PD_PROTECTION_REQUEST ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_PROTECTION_REQUEST ) buffer;

                if ( request->size == 0 || request->size > PD_MAX_PROTECTION_QUERY || ( request->size & ( PD_PAGE_SIZE - 1 ) ) )
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }

                const auto page_count = request->size / PD_PAGE_SIZE;

                if ( output_length < sizeof ( PD_PROTECTION_RESPONSE ) + page_count - 1 )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* response = ( PPD_PROTECTION_RESPONSE ) buffer;

                response->page_count = page_count;
                response->page_size = PD_PAGE_SIZE;

                status = nexus::kernel::query_protection ( request->process_id, request->address, request->size, response->protections );
                response->status = status;

                information = ( ULONG ) ( sizeof ( PD_PROTECTION_RESPONSE ) + page_count - 1 );
                status = STATUS_SUCCESS;
                break;
            }

            case IOCTL_PD_PROTECT_MEMORY:
            {
                if ( input_length < sizeof ( PD_PROTECT_REQUEST ) || output_length < sizeof ( PD_PROTECT_RESPONSE ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_PROTECT_REQUEST ) buffer;
                auto* response = ( PPD_PROTECT_RESPONSE ) buffer;

                ULONGLONG old_protection = 0;
                status = nexus::kernel::protect_virtual ( request->process_id, request->address, request->size, request->protection, request->restore != 0, &old_protection );
                response->status = status;
                response->old_protection = old_protection;

                information = sizeof ( PD_PROTECT_RESPONSE );
                status = STATUS_SUCCESS;
                break;
            }

            case IOCTL_PD_ENUM_MODULES:
            {
                if ( input_length < sizeof ( PD_ENUM_MODULES_REQUEST ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_ENUM_MODULES_REQUEST ) buffer;
                auto* response = ( PPD_ENUM_MODULES_RESPONSE ) buffer;

                if ( request->capacity == 0 || request->capacity > PD_MAX_MODULE_RECORDS )
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }

                const auto target_process_id = request->process_id;
                const auto capacity = request->capacity;

                const auto required = ( ULONG ) ( sizeof ( PD_ENUM_MODULES_RESPONSE ) +
                    ( capacity - 1 ) * sizeof ( PD_MODULE_RECORD ) );

                if ( output_length < required )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                RtlZeroMemory ( response, required );

                auto total = ULONG { 0 };

                response->status = nexus::kernel::enumerate_modules ( target_process_id, &response->records[ 0 ], capacity, &total, &response->diagnostics );
                response->total = total;
                information = ( ULONG ) ( sizeof ( PD_ENUM_MODULES_RESPONSE ) + ( total != 0 ? total - 1 : 0 ) * sizeof ( PD_MODULE_RECORD ) );

                status = STATUS_SUCCESS;
                break;
            }

            case IOCTL_PD_ENUM_REGIONS:
            {
                if ( input_length < sizeof ( PD_ENUM_REGIONS_REQUEST ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_ENUM_REGIONS_REQUEST ) buffer;
                auto* response = ( PPD_ENUM_REGIONS_RESPONSE ) buffer;

                if ( request->capacity == 0 || request->capacity > PD_MAX_REGION_RECORDS )
                {
                    status = STATUS_INVALID_PARAMETER;
                    break;
                }

                const auto target_process_id = request->process_id;
                const auto capacity = request->capacity;

                const auto required = ( ULONG ) ( sizeof ( PD_ENUM_REGIONS_RESPONSE ) +
                    ( capacity - 1 ) * sizeof ( PD_REGION_RECORD ) );

                if ( output_length < required )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                RtlZeroMemory ( response, required );

                auto total = ULONG { 0 };

                response->status = nexus::kernel::enumerate_regions ( target_process_id, &response->records[ 0 ], capacity, &total );
                response->total = total;
                information = ( ULONG ) ( sizeof ( PD_ENUM_REGIONS_RESPONSE ) + ( total != 0 ? total - 1 : 0 ) * sizeof ( PD_REGION_RECORD ) );

                status = STATUS_SUCCESS;
                break;
            }

            case IOCTL_PD_SUSPEND_PROCESS:
            case IOCTL_PD_RESUME_PROCESS:
            {
                if ( input_length < sizeof ( PD_CONTROL_REQUEST ) || output_length < sizeof ( PD_CONTROL_RESPONSE ) )
                {
                    status = STATUS_BUFFER_TOO_SMALL;
                    break;
                }

                auto* request = ( PPD_CONTROL_REQUEST ) buffer;
                auto* response = ( PPD_CONTROL_RESPONSE ) buffer;

                BOOLEAN result = FALSE;
                if ( ioctl == IOCTL_PD_SUSPEND_PROCESS )
                    result = nexus::kernel::suspend_process ( request->process_id );
                else
                    result = nexus::kernel::resume_process ( request->process_id );

                response->status = result ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;

                information = sizeof ( PD_CONTROL_RESPONSE );
                status = STATUS_SUCCESS;
                break;
            }

            default:
            {
                status = STATUS_NOT_IMPLEMENTED;
                break;
            }
        }

        irp->IoStatus.Status = status;
        irp->IoStatus.Information = ( status == STATUS_SUCCESS ) ? information : 0;

        IofCompleteRequest ( irp, IO_NO_INCREMENT );

        return status;
    }

    auto unload_handler ( PDRIVER_OBJECT driver_object ) -> void
    {
        nexus::kernel::uninitialize_device ( driver_object );
    }

    auto dispatch_unsupported ( PDEVICE_OBJECT device_object, PIRP irp ) -> NTSTATUS
    {
        UNREFERENCED_PARAMETER ( device_object );

        if ( !irp )
            return STATUS_INVALID_DEVICE_REQUEST;

        return complete_irp ( irp, STATUS_NOT_SUPPORTED, 0 );
    }
}

namespace nexus::kernel
{
    auto initialize_device ( PDEVICE_OBJECT device_object ) -> BOOLEAN
    {
        auto* extension = ( PPD_DEVICE_EXTENSION ) device_object->DeviceExtension;

        if ( extension->magic != PD_DEVICE_MAGIC )
            return FALSE;

        UNICODE_STRING device_name{ };
        RtlInitUnicodeString ( &device_name, PD_DEVICE_NAME );
        RtlInitUnicodeString ( &extension->symbolic_link, PD_DOS_DEVICE_NAME );

        const NTSTATUS status = IoCreateSymbolicLink ( &extension->symbolic_link, &device_name );
        if ( !NT_SUCCESS ( status ) )
        {
            return FALSE;
        }

        extension->device_object = device_object;
        return TRUE;
    }

    auto uninitialize_device ( PDRIVER_OBJECT driver_object ) -> void
    {
        if ( !driver_object )
            return;

        __try
        {
            UNICODE_STRING symbolic_link{ };
            RtlInitUnicodeString ( &symbolic_link, PD_DOS_DEVICE_NAME );

            IoDeleteSymbolicLink ( &symbolic_link );

            PDEVICE_OBJECT device_object = driver_object->DeviceObject;

            while ( device_object )
            {
                PDEVICE_OBJECT next_device = device_object->NextDevice;

                IoDeleteDevice ( device_object );

                device_object = next_device;
            }
        }
        __except ( EXCEPTION_EXECUTE_HANDLER )
        {
        }
    }
}

extern "C" NTSTATUS DriverEntry ( PDRIVER_OBJECT driver_object, PUNICODE_STRING registry_path )
{
    UNREFERENCED_PARAMETER ( registry_path );
    for ( ULONG index = 0; index < IRP_MJ_MAXIMUM_FUNCTION; ++index )
        driver_object->MajorFunction[ index ] = dispatch_unsupported;

    driver_object->MajorFunction[ IRP_MJ_CREATE ] = create_handler;
    driver_object->MajorFunction[ IRP_MJ_CLOSE ] = close_handler;
    driver_object->MajorFunction[ IRP_MJ_CLEANUP ] = cleanup_handler;
    driver_object->MajorFunction[ IRP_MJ_DEVICE_CONTROL ] = device_control_handler;

    driver_object->DriverUnload = unload_handler;

    UNICODE_STRING device_name{ };
    RtlInitUnicodeString ( &device_name, PD_DEVICE_NAME );

    PDEVICE_OBJECT device_object = nullptr;
    NTSTATUS status = IoCreateDevice (
        driver_object, sizeof ( PD_DEVICE_EXTENSION ), &device_name, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &device_object );

    if ( !NT_SUCCESS ( status ) )
    {
        return status;
    }

    auto* extension = ( PPD_DEVICE_EXTENSION ) device_object->DeviceExtension;
    extension->magic = PD_DEVICE_MAGIC;

    if ( !nexus::kernel::initialize_device ( device_object ) )
    {
        IoDeleteDevice ( device_object );
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    }

    device_object->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;
}
