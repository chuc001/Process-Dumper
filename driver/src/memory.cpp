#define WIN32_LEAN_AND_MEAN

#include <ntifs.h>

#include "driver/driver.h"
#include "driver/target.h"

namespace
{
    using namespace nexus::kernel;

    auto force_page_protection ( PEPROCESS process, ULONGLONG page, ULONG protection, PULONG old_protection ) -> NTSTATUS
    {
        HANDLE handle = nullptr;

        const auto open = open_target_handle ( process, &handle );

        if ( !NT_SUCCESS ( open ) )
            return open;

        PVOID address = reinterpret_cast< PVOID > ( page );
        SIZE_T size = PD_PAGE_SIZE;

        const auto status = ZwProtectVirtualMemory (
            handle, &address, &size, protection, old_protection );

        ZwClose ( handle );

        return status;
    }

    auto restore_page_protection ( PEPROCESS process, ULONGLONG page, ULONG old_protection ) -> void
    {
        if ( old_protection == 0 )
            return;

        HANDLE handle = nullptr;

        if ( !NT_SUCCESS ( open_target_handle ( process, &handle ) ) )
            return;

        PVOID address = reinterpret_cast< PVOID > ( page );
        SIZE_T size = PD_PAGE_SIZE;

        ZwProtectVirtualMemory ( handle, &address, &size, old_protection, nullptr );

        ZwClose ( handle );
    }

    auto read_page ( PEPROCESS process, ULONGLONG page, PUCHAR destination, ULONG page_offset, ULONG chunk, ULONG flags ) -> BOOLEAN
    {
        if ( flags & PD_FLAG_FAULT_IN )
            fault_page ( page );

        ULONG old_protection = 0;
        BOOLEAN unprotect = FALSE;

        if ( flags & PD_FLAG_FORCE_UNPROTECT )
        {
            PD_PAGE_INFO info{ };

            if ( query_page ( process, page, &info ) && info.state == PD_MEM_COMMIT )
            {
                const auto current = info.protect & 0xFF;

                if ( ( info.protect & PAGE_GUARD ) || current == PAGE_NOACCESS )
                {
                    if ( NT_SUCCESS ( force_page_protection ( process, page, PAGE_READONLY, &old_protection ) ) )
                        unprotect = TRUE;
                }
            }
        }

        const auto copied = read_target ( page + page_offset, destination, chunk );

        if ( unprotect && ! ( flags & PD_FLAG_NO_RESTORE ) )
            restore_page_protection ( process, page, old_protection );

        return copied;
    }

    auto read_pages ( PEPROCESS process, ULONGLONG address, PUCHAR buffer, ULONG size, ULONG flags, PULONG processed ) -> NTSTATUS
    {
        ULONG done = 0;
        ULONG failed = 0;

        while ( done < size )
        {
            const auto address_done = address + done;
            const auto page = address_done & ~static_cast< ULONGLONG > ( PD_PAGE_SIZE - 1 );
            const auto page_offset = ( ULONG ) ( address_done - page );
            const auto remaining = size - done;
            const auto room = ( ULONG ) ( PD_PAGE_SIZE - page_offset );
            const auto chunk = ( room < remaining ) ? room : remaining;

            if ( !read_page ( process, page, buffer + done, page_offset, chunk, flags ) )
                failed += chunk;

            done += chunk;
        }

        if ( processed )
            *processed = size - failed;

        if ( failed == size )
            return STATUS_ACCESS_DENIED;

        if ( failed != 0 )
            return STATUS_PARTIAL_COPY;

        return STATUS_SUCCESS;
    }
}

namespace nexus::kernel
{
    auto read_virtual ( ULONG process_id, ULONGLONG address, PVOID buffer, ULONG size, ULONG flags, PULONG processed ) -> NTSTATUS
    {
        if ( !buffer || size == 0 )
            return STATUS_INVALID_PARAMETER;

        if ( processed )
            *processed = 0;

        if ( address + size < address )
            return STATUS_INVALID_PARAMETER;

        PEPROCESS process = nullptr;
        if ( !resolve_process ( process_id, &process ) )
            return STATUS_INVALID_PROCESS;

        NTSTATUS result = STATUS_SUCCESS;

        {
            const attach_scope scope ( process );

            SIZE_T moved = 0;
            const auto fast = MmCopyVirtualMemory ( process, reinterpret_cast< PVOID > ( address ), PsGetCurrentProcess ( ), buffer, size, KernelMode, &moved );
            if ( NT_SUCCESS ( fast ) && moved == size )
            {
                if ( processed )
                    *processed = ( ULONG ) moved;
            }
            else
            {
                RtlZeroMemory ( buffer, size );
                result = read_pages ( process, address, static_cast< PUCHAR > ( buffer ), size, flags, processed );
            }
        }

        ObDereferenceObject ( process );

        return result;
    }

    auto query_protection ( ULONG process_id, ULONGLONG address, ULONG size, PUCHAR protections ) -> NTSTATUS
    {
        if ( !protections || size == 0 || ( size % PD_PAGE_SIZE ) )
            return STATUS_INVALID_PARAMETER;

        for ( ULONG offset = 0; offset < size; offset += PD_PAGE_SIZE )
        {
            UCHAR probe = 0;
            ULONG got = 0;

            const auto status = read_virtual ( process_id, address + offset, &probe, sizeof ( probe ), PD_FLAG_FORCE_UNPROTECT, &got );

            protections[ offset / PD_PAGE_SIZE ] = ( NT_SUCCESS ( status ) && got == sizeof ( probe ) )
                ? ( PD_PAGE_STATE_COMMITTED | PD_PAGE_FLAG_READABLE )
                : 0;
        }

        return STATUS_SUCCESS;
    }

    auto protect_virtual ( ULONG process_id, ULONGLONG address, ULONG size, ULONG protection, BOOLEAN restore, PULONGLONG old ) -> NTSTATUS
    {
        if ( size == 0 || address + size < address )
            return STATUS_INVALID_PARAMETER;

        if ( !restore && protection > PAGE_WRITECOPY )
            return STATUS_INVALID_PARAMETER;

        PEPROCESS process = nullptr;
        if ( !resolve_process ( process_id, &process ) )
            return STATUS_INVALID_PROCESS;

        NTSTATUS result;

        if ( restore )
        {
            PD_PAGE_INFO info{ };

            result = query_page ( process, address, &info ) ? STATUS_SUCCESS : STATUS_ACCESS_DENIED;

            if ( NT_SUCCESS ( result ) && old )
                *old = ( ULONGLONG ) info.protect;
        }
        else
        {
            PVOID base = reinterpret_cast< PVOID > ( address );
            SIZE_T region = size;

            HANDLE handle = nullptr;

            result = open_target_handle ( process, &handle );

            if ( NT_SUCCESS ( result ) )
            {
                ULONG previous = 0;
                result = ZwProtectVirtualMemory ( handle, &base, &region, protection, &previous );

                ZwClose ( handle );

                if ( NT_SUCCESS ( result ) && old )
                    *old = ( ULONGLONG ) previous;
            }
        }

        ObDereferenceObject ( process );

        return result;
    }
}
