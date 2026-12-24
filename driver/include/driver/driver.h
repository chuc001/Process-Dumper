#pragma once

#include <ntifs.h>

#include "shared/definitions.h"

#define PD_POOL_TAG 'pmud'
#define PD_DEVICE_MAGIC 0x50445247

typedef struct _PD_DEVICE_EXTENSION
{
    ULONG magic;
    PDEVICE_OBJECT device_object;
    UNICODE_STRING symbolic_link;
} PD_DEVICE_EXTENSION, * PPD_DEVICE_EXTENSION;

namespace nexus::kernel
{
    auto initialize_device ( PDEVICE_OBJECT device_object ) -> BOOLEAN;
    auto uninitialize_device ( PDRIVER_OBJECT driver_object ) -> void;

    auto resolve_process ( ULONG process_id, PEPROCESS* process ) -> BOOLEAN;
    auto resolve_peb ( PEPROCESS process, PULONGLONG peb ) -> BOOLEAN;
    auto suspend_process ( ULONG process_id ) -> BOOLEAN;
    auto resume_process ( ULONG process_id ) -> BOOLEAN;

    auto enumerate_modules ( ULONG process_id, PPD_MODULE_RECORD records, ULONG capacity, PULONG total, PPD_ENUM_DIAGNOSTICS diagnostics ) -> NTSTATUS;
    auto enumerate_regions ( ULONG process_id, PPD_REGION_RECORD records, ULONG capacity, PULONG total ) -> NTSTATUS;

    auto read_virtual ( ULONG process_id, ULONGLONG address, PVOID buffer, ULONG size, ULONG flags, PULONG processed ) -> NTSTATUS;
    auto query_protection ( ULONG process_id, ULONGLONG address, ULONG size, PUCHAR protections ) -> NTSTATUS;
    auto protect_virtual ( ULONG process_id, ULONGLONG address, ULONG size, ULONG protection, BOOLEAN restore, PULONGLONG old ) -> NTSTATUS;
}
