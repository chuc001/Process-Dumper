#define WIN32_LEAN_AND_MEAN

#include <ntifs.h>

#include "driver/driver.h"
#include "driver/target.h"

namespace
{
    auto is_user_address ( ULONGLONG value ) -> BOOLEAN
    {
        return value >= 0x10000ULL && value < 0x00007FFFFFFF0000ULL;
    }
}

namespace nexus::kernel
{
    auto resolve_process ( ULONG process_id, PEPROCESS* process ) -> BOOLEAN
    {
        if ( !process || process_id == 0 || process_id == 4 )
            return FALSE;

        *process = nullptr;

        const auto status = PsLookupProcessByProcessId ( reinterpret_cast< HANDLE > ( static_cast< ULONG_PTR > ( process_id ) ), process );

        if ( !NT_SUCCESS ( status ) )
            return FALSE;

        return *process != nullptr;
    }

    auto resolve_peb ( PEPROCESS process, PULONGLONG peb ) -> BOOLEAN
    {
        if ( !process || !peb )
            return FALSE;

        ULONGLONG value = 0;

        __try
        {
            value = reinterpret_cast< ULONGLONG > ( PsGetProcessPeb ( process ) );
        }
        __except ( EXCEPTION_EXECUTE_HANDLER )
        {
            return FALSE;
        }

        if ( !is_user_address ( value ) )
            return FALSE;

        *peb = value;

        return TRUE;
    }

    auto suspend_process ( ULONG process_id ) -> BOOLEAN
    {
        PEPROCESS process = nullptr;

        if ( !resolve_process ( process_id, &process ) )
            return FALSE;

        const auto status = PsSuspendProcess ( process );

        ObDereferenceObject ( process );

        return NT_SUCCESS ( status );
    }

    auto resume_process ( ULONG process_id ) -> BOOLEAN
    {
        PEPROCESS process = nullptr;

        if ( !resolve_process ( process_id, &process ) )
            return FALSE;

        const auto status = PsResumeProcess ( process );

        ObDereferenceObject ( process );

        return NT_SUCCESS ( status );
    }
}