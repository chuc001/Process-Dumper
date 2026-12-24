#pragma once

#include <ntifs.h>

#include "driver/ntdecls.h"
#include "shared/definitions.h"

#define PD_MEM_FREE    0x10000
#define PD_MEM_RESERVE 0x2000
#define PD_MEM_COMMIT  0x1000

typedef struct _PD_PAGE_INFO
{
    ULONGLONG base_address;
    ULONGLONG allocation_base;
    ULONG allocation_protect;
    ULONG reserved;
    ULONGLONG region_size;
    ULONG state;
    ULONG protect;
    ULONG type;
} PD_PAGE_INFO, * PPD_PAGE_INFO;

typedef struct _PD_LDR_ENTRY
{
    LIST_ENTRY in_load_order_links;
    LIST_ENTRY in_memory_order_links;
    LIST_ENTRY in_initialization_order_links;
    PVOID dll_base;
    PVOID entry_point;
    ULONG size_of_image;
    ULONG reserved;
    UNICODE_STRING full_dll_name;
    UNICODE_STRING base_dll_name;
} PD_LDR_ENTRY, * PPD_LDR_ENTRY;

static_assert ( FIELD_OFFSET ( PD_LDR_ENTRY, dll_base ) == 0x30, "DllBase moved" );
static_assert ( FIELD_OFFSET ( PD_LDR_ENTRY, entry_point ) == 0x38, "EntryPoint moved" );
static_assert ( FIELD_OFFSET ( PD_LDR_ENTRY, size_of_image ) == 0x40, "SizeOfImage moved" );
static_assert ( FIELD_OFFSET ( PD_LDR_ENTRY, full_dll_name ) == 0x48, "FullDllName moved" );
static_assert ( FIELD_OFFSET ( PD_LDR_ENTRY, base_dll_name ) == 0x58, "BaseDllName moved" );

namespace nexus::kernel
{
    constexpr ULONG PD_PEB_LDR_OFFSET = 0x18;
    constexpr ULONG PD_PEB_LDR_INLOAD_OFFSET = 0x10;
    constexpr ULONG PD_PEB_IMAGE_BASE_OFFSET = 0x10;

    constexpr ULONG PD_LDR_DLL_BASE_OFFSET = 0x30;
    constexpr ULONG PD_LDR_SIZE_OF_IMAGE_OFFSET = 0x40;
    constexpr ULONG PD_LDR_FULL_NAME_OFFSET = 0x48;

    static_assert ( PD_LDR_DLL_BASE_OFFSET == FIELD_OFFSET ( PD_LDR_ENTRY, dll_base ), "DllBase moved" );
    static_assert ( PD_LDR_SIZE_OF_IMAGE_OFFSET == FIELD_OFFSET ( PD_LDR_ENTRY, size_of_image ), "SizeOfImage moved" );
    static_assert ( PD_LDR_FULL_NAME_OFFSET == FIELD_OFFSET ( PD_LDR_ENTRY, full_dll_name ), "FullDllName moved" );

    constexpr ULONG PD_PEB_PROBE_OFFSETS[] =
    {
        0x550, 0x548, 0x558, 0x338, 0x2D8, 0x2C0, 0x2B8, 0x320, 0x3C0, 0x2E0
    };
    constexpr ULONG PD_PEB_PROBE_COUNT = sizeof ( PD_PEB_PROBE_OFFSETS ) / sizeof ( PD_PEB_PROBE_OFFSETS[ 0 ] );

    constexpr ULONG PD_MAX_MODULE_COUNT = 2048;

    constexpr ULONGLONG PD_SCAN_FIRST = 0x0000000000001000ULL;
    constexpr ULONGLONG PD_SCAN_LAST  = 0x00007FFFFFFF0000ULL;

    constexpr ULONG PD_SCAN_MAX_QUERIES = 0x40000;

    constexpr ULONG PD_MEM_IMAGE = 0x1000000UL;

    inline auto is_user_address ( ULONGLONG value ) -> BOOLEAN
    {
        return value >= 0x10000ULL && value < PD_SCAN_LAST;
    }

    inline auto is_image_type ( ULONG type ) -> BOOLEAN
    {
        return type == PD_MEM_IMAGE;
    }

    class attach_scope
    {
    public:
        explicit attach_scope ( PEPROCESS process ) noexcept : m_process ( process )
        {
            if ( m_process )
                KeStackAttachProcess ( m_process, &m_state );
        }

        ~attach_scope ( ) noexcept
        {
            if ( m_process )
                KeUnstackDetachProcess ( &m_state );
        }

        attach_scope ( const attach_scope& ) = delete;
        auto operator= ( const attach_scope& ) -> attach_scope& = delete;

    private:
        PEPROCESS m_process{ nullptr };
        KAPC_STATE m_state;
    };

    inline auto read_target ( ULONGLONG address, PVOID destination, ULONG size ) -> BOOLEAN
    {
        __try
        {
            RtlCopyMemory ( destination, reinterpret_cast< PVOID > ( address ), size );
        }
        __except ( EXCEPTION_EXECUTE_HANDLER )
        {
            return FALSE;
        }

        return TRUE;
    }

    inline auto read_pointer ( ULONGLONG address, PULONGLONG value ) -> BOOLEAN
    {
        return read_target ( address, value, sizeof ( ULONGLONG ) );
    }

    inline auto read_ulong_target ( ULONGLONG address, PULONG value ) -> BOOLEAN
    {
        return read_target ( address, value, sizeof ( ULONG ) );
    }

    inline auto attach_if_needed ( PEPROCESS process, KAPC_STATE* state ) -> BOOLEAN
    {
        if ( !process || process == PsGetCurrentProcess ( ) )
            return FALSE;

        KeStackAttachProcess ( process, state );

        return TRUE;
    }

    inline auto open_target_handle ( PEPROCESS process, PHANDLE handle ) -> NTSTATUS
    {
        if ( !process || !handle )
            return STATUS_INVALID_PARAMETER;

        *handle = nullptr;

        return ObOpenObjectByPointer (
            process, OBJ_KERNEL_HANDLE, nullptr, PROCESS_ALL_ACCESS,
            *PsProcessType, KernelMode, handle );
    }

    inline auto query_page ( PEPROCESS process, ULONGLONG page, PPD_PAGE_INFO info ) -> BOOLEAN
    {
        if ( !process || !info )
            return FALSE;

        RtlZeroMemory ( info, sizeof ( PD_PAGE_INFO ) );

        HANDLE handle = nullptr;

        if ( !NT_SUCCESS ( open_target_handle ( process, &handle ) ) )
            return FALSE;

        const NTSTATUS status = ZwQueryVirtualMemory (
            handle, reinterpret_cast< PVOID > ( page ),
            MemoryBasicInformation, info, sizeof ( PD_PAGE_INFO ), nullptr );

        ZwClose ( handle );

        return NT_SUCCESS ( status );
    }

    inline auto fault_page ( ULONGLONG page ) -> BOOLEAN
    {
        const PMDL mdl = IoAllocateMdl ( reinterpret_cast< PVOID > ( page ), PD_PAGE_SIZE, FALSE, FALSE, nullptr );
        if ( !mdl )
            return FALSE;

        BOOLEAN locked = FALSE;

        __try
        {
            MmProbeAndLockPages ( mdl, TRUE, IoReadAccess );
            locked = TRUE;
        }
        __except ( EXCEPTION_EXECUTE_HANDLER )
        {
            locked = FALSE;
        }

        if ( locked )
            MmUnlockPages ( mdl );

        IoFreeMdl ( mdl );

        return locked;
    }
}
