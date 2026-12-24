#pragma once

#include <ntifs.h>

#ifndef STATUS_PARTIAL_COPY
#define STATUS_PARTIAL_COPY ((NTSTATUS)0x80000017L)
#endif

#ifndef STATUS_INVALID_PROCESS
#define STATUS_INVALID_PROCESS ((NTSTATUS)0xC00000A5L)
#endif

#define PD_PROCESS_IMAGE_FILE_NAME 27
#define PD_MEMORY_MAPPED_FILENAME   2

extern "C"
{
    NTKERNELAPI NTSTATUS ZwQueryInformationProcess ( HANDLE process, PROCESSINFOCLASS information_class, PVOID information, ULONG length, PULONG return_length );

    NTKERNELAPI NTSTATUS MmCopyVirtualMemory ( PEPROCESS source_process, PVOID source_address, PEPROCESS target_process, PVOID target_address, SIZE_T buffer_size, KPROCESSOR_MODE previous_mode, PSIZE_T return_size );

    NTKERNELAPI NTSTATUS ZwProtectVirtualMemory ( HANDLE process, PVOID* base_address, PSIZE_T region_size, ULONG new_protect, PULONG old_protect );

    NTKERNELAPI NTSTATUS PsSuspendProcess ( PEPROCESS process );
    NTKERNELAPI NTSTATUS PsResumeProcess ( PEPROCESS process );

    NTKERNELAPI PVOID PsGetProcessPeb ( PEPROCESS process );

    NTKERNELAPI LIST_ENTRY PsLoadedModuleList;
}
