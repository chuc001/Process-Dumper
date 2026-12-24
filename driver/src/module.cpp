#define WIN32_LEAN_AND_MEAN

#include <ntifs.h>

#include "driver/driver.h"
#include "driver/target.h"

namespace
{
    using namespace nexus::kernel;

    auto copy_unicode_ascii ( const WCHAR* source, SIZE_T characters, PCHAR destination, ULONG destination_size ) -> BOOLEAN;

    auto copy_target_string ( ULONGLONG address, PCHAR destination, ULONG destination_size ) -> BOOLEAN
    {
        if ( !destination || destination_size == 0 )
            return FALSE;

        destination[ 0 ] = '\0';

        UNICODE_STRING source{ };

        if ( !read_target ( address, &source, sizeof ( source ) ) )
            return FALSE;

        if ( !source.Buffer || source.Length == 0 || source.Length > 0x800 || ( source.Length & 1 ) )
            return FALSE;

        const auto characters = static_cast< SIZE_T > ( source.Length / sizeof ( WCHAR ) );

        WCHAR scratch[ 1024 ]{ };

        if ( !read_target ( ( ULONGLONG ) source.Buffer, scratch, source.Length ) )
            return FALSE;

        return copy_unicode_ascii ( scratch, characters, destination, destination_size );
    }

    auto copy_unicode_ascii ( const WCHAR* source, SIZE_T characters, PCHAR destination, ULONG destination_size ) -> BOOLEAN
    {
        if ( !source || characters == 0 || !destination || destination_size == 0 )
            return FALSE;

        ULONG written = 0;

        for ( ULONG index = 0; index < characters && written < ( destination_size - 1 ); ++index )
        {
            const auto value = source[ index ];

            destination[ written++ ] = ( value >= 0x20 && value < 0x7F ) ? ( CHAR ) value : '?';
        }

        destination[ written ] = '\0';

        return written != 0;
    }

    auto image_dimensions ( ULONGLONG base, PULONG size ) -> BOOLEAN
    {
        if ( !is_user_address ( base ) || !size )
            return FALSE;

        USHORT dos = 0;

        if ( !read_target ( base, &dos, sizeof ( dos ) ) || dos != 0x5A4D )
            return FALSE;

        ULONG offset = 0;

        if ( !read_ulong_target ( base + 0x3C, &offset ) || offset < 0x40 || offset > 0x400 )
            return FALSE;

        ULONG signature = 0;

        if ( !read_ulong_target ( base + offset, &signature ) || signature != 0x00004550 )
            return FALSE;

        if ( !read_ulong_target ( base + offset + 0x50, size ) )
            return FALSE;

        return *size != 0 && *size <= 0x10000000;
    }

    auto walk_loader_list ( PEPROCESS process, ULONGLONG peb, PPD_MODULE_RECORD records, ULONG capacity, PULONG produced, PPD_ENUM_DIAGNOSTICS diagnostics ) -> ULONG
    {
        if ( produced )
            *produced = 0;

        if ( !process || !is_user_address ( peb ) || !records || capacity == 0 )
            return 0;

        ULONGLONG ldr = 0;

        if ( !read_pointer ( peb + PD_PEB_LDR_OFFSET, &ldr ) || !is_user_address ( ldr ) )
            return 0;

        const auto head = ldr + PD_PEB_LDR_INLOAD_OFFSET;

        ULONGLONG forward = 0;

        if ( !read_pointer ( head, &forward ) )
            return 0;

        if ( diagnostics )
        {
            diagnostics->peb = peb;
            diagnostics->ldr = ldr;
            diagnostics->head = head;
            diagnostics->first = forward;
        }

        if ( forward == 0 || forward == head || !is_user_address ( forward ) )
            return 0;

        auto count = ULONG { 0 };
        auto cursor = head;
        auto visited = ULONG { 0 };

        for ( ; visited < PD_MAX_MODULE_COUNT; ++visited )
        {
            if ( !read_pointer ( ( ULONGLONG ) cursor + FIELD_OFFSET ( LIST_ENTRY, Flink ), &forward ) )
                break;

            if ( forward == 0 || forward == head || !is_user_address ( forward ) )
                break;

            cursor = forward;

            ULONGLONG base = 0;
            ULONG size = 0;

            if ( !read_pointer ( cursor + PD_LDR_DLL_BASE_OFFSET, &base ) )
                continue;

            if ( !read_ulong_target ( cursor + PD_LDR_SIZE_OF_IMAGE_OFFSET, &size ) )
                continue;

            if ( !is_user_address ( base ) || size == 0 || size > 0x10000000 )
                continue;

            if ( count >= capacity )
                break;

            auto* record = &records[ count++ ];

            record->base = base;
            record->size = size;
            record->protection = 0;
            record->path[ 0 ] = '\0';

            copy_target_string ( cursor + PD_LDR_FULL_NAME_OFFSET, record->path, PD_MAX_PATH_LENGTH );

            PD_PAGE_INFO info{ };

            record->protection = query_page ( process, base, &info ) ? ( ULONG ) info.protect : 0;
        }

        if ( diagnostics )
        {
            diagnostics->visited = visited;
            diagnostics->valid = count;
        }

        if ( produced )
            *produced = count;

        return count;
    }

    auto collect_peb_candidates ( PEPROCESS process, PULONGLONG candidates, ULONG capacity ) -> ULONG
    {
        if ( !process || !candidates || capacity == 0 )
            return 0;

        auto count = ULONG { 0 };

        ULONGLONG exported_peb = 0;

        if ( resolve_peb ( process, &exported_peb ) )
            candidates[ count++ ] = exported_peb;

        const auto origin = reinterpret_cast< ULONGLONG > ( process );

        for ( ULONG index = 0; index < PD_PEB_PROBE_COUNT && count < capacity; ++index )
        {
            ULONGLONG value = 0;

            if ( !read_target ( origin + PD_PEB_PROBE_OFFSETS[ index ], &value, sizeof ( value ) ) )
                continue;

            if ( !is_user_address ( value ) )
                continue;

            auto duplicate = FALSE;

            for ( ULONG scan = 0; scan < count; ++scan )
            {
                if ( candidates[ scan ] == value )
                {
                    duplicate = TRUE;
                    break;
                }
            }

            if ( !duplicate )
                candidates[ count++ ] = value;
        }

        return count;
    }

    auto query_image_name ( PEPROCESS process, ULONGLONG base, PCHAR destination, ULONG destination_size ) -> BOOLEAN
    {
        if ( !process || !destination || destination_size == 0 )
            return FALSE;

        destination[ 0 ] = '\0';

        UCHAR scratch[ 1024 ]{ };
        SIZE_T length = 0;

        KAPC_STATE state{ };
        const auto attached = attach_if_needed ( process, &state );

        const auto status = ZwQueryVirtualMemory (
            NtCurrentProcess ( ), reinterpret_cast< PVOID > ( base ),
            static_cast< MEMORY_INFORMATION_CLASS > ( PD_MEMORY_MAPPED_FILENAME ),
            scratch, sizeof ( scratch ), &length
        );

        if ( attached )
            KeUnstackDetachProcess ( &state );

        if ( !NT_SUCCESS ( status ) || length < sizeof ( UNICODE_STRING ) || length > sizeof ( scratch ) )
            return FALSE;

        const auto* name = reinterpret_cast< const UNICODE_STRING* > ( scratch );

        return copy_unicode_ascii ( name->Buffer, name->Length / sizeof ( WCHAR ), destination, destination_size );
    }

    auto file_name_of ( const CHAR* path ) -> const CHAR*
    {
        const auto* result = path;

        for ( const auto* cursor = path; cursor && *cursor; ++cursor )
        {
            if ( *cursor == '\\' || *cursor == '/' )
                result = cursor + 1;
        }

        return result;
    }

    auto names_match ( const CHAR* left, const CHAR* right ) -> BOOLEAN
    {
        if ( !left || !right )
            return FALSE;

        while ( *left && *right )
        {
            auto first = *left++;
            auto second = *right++;

            if ( first >= 'A' && first <= 'Z' )
                first = ( CHAR ) ( first + ( 'a' - 'A' ) );

            if ( second >= 'A' && second <= 'Z' )
                second = ( CHAR ) ( second + ( 'a' - 'A' ) );

            if ( first != second )
                return FALSE;
        }

        return *left == '\0' && *right == '\0';
    }

    auto promote_main_image ( PPD_MODULE_RECORD records, ULONG count, PCHAR image_path ) -> void
    {
        if ( !records || count < 2 || !image_path || image_path[ 0 ] == '\0' )
            return;

        const auto* wanted = file_name_of ( image_path );

        for ( ULONG index = 1; index < count; ++index )
        {
            if ( !names_match ( file_name_of ( records[ index ].path ), wanted ) )
                continue;

            const auto temporary = records[ 0 ];

            records[ 0 ] = records[ index ];
            records[ index ] = temporary;

            return;
        }
    }

    auto ensure_main_image ( PEPROCESS process, ULONGLONG peb, PPD_MODULE_RECORD records, PULONG count, ULONG capacity, PCHAR image_path, PULONG flags, PULONGLONG image_base ) -> BOOLEAN
    {
        if ( !records || !count || *count == 0 || capacity == 0 )
            return FALSE;

        if ( image_path && image_path[ 0 ] != '\0' )
        {
            const auto* wanted = file_name_of ( image_path );

            for ( ULONG index = 0; index < *count; ++index )
            {
                if ( !names_match ( file_name_of ( records[ index ].path ), wanted ) )
                    continue;

                if ( index != 0 )
                {
                    const auto temporary = records[ 0 ];

                    records[ 0 ] = records[ index ];
                    records[ index ] = temporary;
                }

                if ( flags )
                    *flags |= PD_MAIN_FLAG_NAME_MATCH;

                return TRUE;
            }
        }

        if ( !is_user_address ( peb ) )
        {
            if ( flags )
                *flags |= PD_MAIN_FLAG_NO_PEB;

            return FALSE;
        }

        ULONGLONG main_base = 0;

        if ( !read_pointer ( peb + PD_PEB_IMAGE_BASE_OFFSET, &main_base ) || !is_user_address ( main_base ) )
        {
            if ( flags )
                *flags |= PD_MAIN_FLAG_NO_IMAGE_BASE;

            return FALSE;
        }

        if ( flags )
            *flags |= PD_MAIN_FLAG_PEB_OK;

        if ( image_base )
            *image_base = main_base;

        for ( ULONG index = 0; index < *count; ++index )
        {
            if ( records[ index ].base != main_base )
                continue;

            if ( index != 0 )
            {
                const auto temporary = records[ 0 ];

                records[ 0 ] = records[ index ];
                records[ index ] = temporary;
            }

            if ( flags )
                *flags |= PD_MAIN_FLAG_BASE_MATCH;

            return TRUE;
        }

        if ( *count >= capacity )
        {
            if ( flags )
                *flags |= PD_MAIN_FLAG_FULL;

            return FALSE;
        }

        ULONG size = 0;

        if ( image_dimensions ( main_base, &size ) )
        {
            if ( flags )
                *flags |= PD_MAIN_FLAG_HEADER_OK;
        }
        else
        {
            PD_PAGE_INFO info{ };

            if ( query_page ( process, main_base, &info ) && is_user_address ( info.allocation_base ) &&
                 info.allocation_base == main_base )
            {
                auto end = info.allocation_base + info.region_size;

                for ( auto cursor = end; cursor < info.allocation_base + 0x10000000ULL; )
                {
                    PD_PAGE_INFO next{ };

                    if ( !query_page ( process, cursor, &next ) || next.allocation_base != info.allocation_base ||
                         next.region_size == 0 )
                        break;

                    cursor += next.region_size;
                    end = cursor;
                }

                size = static_cast< ULONG > ( end - info.allocation_base );

                if ( flags )
                    *flags |= PD_MAIN_FLAG_REGION_SIZE;
            }
        }

        if ( size == 0 )
        {
            if ( flags )
                *flags |= PD_MAIN_FLAG_NO_SIZE;

            return FALSE;
        }

        for ( ULONG index = *count; index > 0; --index )
            records[ index ] = records[ index - 1 ];

        auto* record = &records[ 0 ];

        record->base = main_base;
        record->size = size;
        record->protection = 0;
        record->path[ 0 ] = '\0';

        if ( image_path && image_path[ 0 ] != '\0' )
        {
            ULONG length = 0;

            while ( length < PD_MAX_PATH_LENGTH - 1 && image_path[ length ] != '\0' )
                ++length;

            RtlCopyMemory ( record->path, image_path, length );
            record->path[ length ] = '\0';
        }

        ++*count;

        if ( flags )
            *flags |= PD_MAIN_FLAG_SYNTHESIZED;

        return TRUE;
    }

    auto process_image_path ( PEPROCESS process, PCHAR destination, ULONG destination_size ) -> BOOLEAN
    {
        if ( !process || !destination || destination_size == 0 )
            return FALSE;

        destination[ 0 ] = '\0';

        auto length = ULONG { 0 };

        KAPC_STATE state{ };
        const auto attached = attach_if_needed ( process, &state );

        ZwQueryInformationProcess ( NtCurrentProcess ( ), static_cast< PROCESSINFOCLASS > ( PD_PROCESS_IMAGE_FILE_NAME ), nullptr, 0, &length );

        if ( length < sizeof ( UNICODE_STRING ) || length > sizeof ( ULONG ) * 256 )
        {
            if ( attached )
                KeUnstackDetachProcess ( &state );

            return FALSE;
        }

        UCHAR scratch[ 1024 ]{ };

        const auto status = ZwQueryInformationProcess ( NtCurrentProcess ( ),
            static_cast< PROCESSINFOCLASS > ( PD_PROCESS_IMAGE_FILE_NAME ), scratch, length, &length );

        if ( attached )
            KeUnstackDetachProcess ( &state );

        if ( !NT_SUCCESS ( status ) )
            return FALSE;

        const auto* name = reinterpret_cast< const UNICODE_STRING* > ( scratch );

        return copy_unicode_ascii ( name->Buffer, name->Length / sizeof ( WCHAR ), destination, destination_size );
    }

    auto scan_image_regions ( PEPROCESS process, PPD_MODULE_RECORD records, ULONG capacity,
        PULONG produced, PCHAR image_path ) -> ULONG
    {
        if ( !process || !records || capacity == 0 )
            return 0;

        auto count = ULONG { 0 };
        auto cursor = ULONGLONG { PD_SCAN_FIRST };
        auto queries = ULONG { 0 };

        while ( cursor < PD_SCAN_LAST && count < capacity && queries < PD_SCAN_MAX_QUERIES )
        {
            PD_PAGE_INFO info{ };

            ++queries;

            if ( !query_page ( process, cursor, &info ) )
            {
                cursor += PD_PAGE_SIZE;
                continue;
            }

            const auto advance = info.region_size != 0 ? info.region_size : PD_PAGE_SIZE;

            if ( is_image_type ( info.type ) && info.state == PD_MEM_COMMIT &&
                 is_user_address ( info.allocation_base ) )
            {
                ULONG size = 0;

                if ( image_dimensions ( info.allocation_base, &size ) )
                {
                    auto* record = &records[ count++ ];

                    record->base = info.allocation_base;
                    record->size = size;
                    record->protection = ( ULONG ) info.allocation_protect;
                    record->path[ 0 ] = '\0';

                    query_image_name ( process, info.allocation_base, record->path, PD_MAX_PATH_LENGTH );
                }
            }

            if ( advance < PD_PAGE_SIZE )
                break;

            cursor += advance;
        }

        promote_main_image ( records, count, image_path );

        ULONGLONG peb = 0;

        if ( resolve_peb ( process, &peb ) )
            ensure_main_image ( process, peb, records, &count, capacity, image_path, nullptr, nullptr );

        if ( produced )
            *produced = count;

        return count;
    }
}

namespace nexus::kernel
{
    auto enumerate_modules ( ULONG process_id, PPD_MODULE_RECORD records, ULONG capacity, PULONG total, PPD_ENUM_DIAGNOSTICS diagnostics ) -> NTSTATUS
    {
        if ( !records || capacity == 0 )
            return STATUS_INVALID_PARAMETER;

        RtlZeroMemory ( records, capacity * sizeof ( PD_MODULE_RECORD ) );

        if ( total )
            *total = 0;

        if ( diagnostics )
            RtlZeroMemory ( diagnostics, sizeof ( PD_ENUM_DIAGNOSTICS ) );

        PEPROCESS process = nullptr;

        if ( !resolve_process ( process_id, &process ) )
            return STATUS_INVALID_PROCESS;

        NTSTATUS result = STATUS_ACCESS_DENIED;

        ULONG produced = 0;
        ULONG visited = 0;

        CHAR image_path[ PD_MAX_PATH_LENGTH ]{ };

        {
            const attach_scope scope ( process );

            process_image_path ( process, image_path, PD_MAX_PATH_LENGTH );

            ULONGLONG candidates[ PD_PEB_PROBE_COUNT + 1 ]{ };

            const auto candidate_count = collect_peb_candidates ( process, candidates, PD_PEB_PROBE_COUNT + 1 );

            for ( ULONG index = 0; index < candidate_count; ++index )
            {
                PD_ENUM_DIAGNOSTICS attempt{ };

                const auto found = walk_loader_list ( process, candidates[ index ], records, capacity, &produced, &attempt );

                if ( found != 0 )
                {
                    promote_main_image ( records, produced, image_path );
                    ensure_main_image ( process, attempt.peb, records, &produced, capacity,
                        image_path, &attempt.main_flags, &attempt.main_base );

                    if ( diagnostics )
                    {
                        *diagnostics = attempt;
                        diagnostics->source = PD_SOURCE_PEB;
                        diagnostics->probe = index;
                    }

                    result = STATUS_SUCCESS;
                    visited = attempt.visited;

                    break;
                }
            }

            if ( result != STATUS_SUCCESS )
            {
                RtlZeroMemory ( records, capacity * sizeof ( PD_MODULE_RECORD ) );

                if ( diagnostics )
                    RtlZeroMemory ( diagnostics, sizeof ( PD_ENUM_DIAGNOSTICS ) );

                produced = scan_image_regions ( process, records, capacity, &produced, image_path );

                if ( diagnostics )
                {
                    diagnostics->source = PD_SOURCE_VAD;
                    diagnostics->valid = produced;
                }

                if ( produced != 0 )
                {
                    result = STATUS_SUCCESS;
                    visited = produced;
                }
            }
        }

        ObDereferenceObject ( process );

        if ( total )
            *total = produced;

        if ( diagnostics )
        {
            diagnostics->visited = visited;

            RtlCopyMemory ( diagnostics->image_path, image_path, sizeof ( diagnostics->image_path ) );
        }

        return result;
    }

    auto enumerate_regions ( ULONG process_id, PPD_REGION_RECORD records, ULONG capacity, PULONG total ) -> NTSTATUS
    {
        if ( !records || capacity == 0 )
            return STATUS_INVALID_PARAMETER;

        if ( total )
            *total = 0;

        PEPROCESS process = nullptr;
        if ( !resolve_process ( process_id, &process ) )
            return STATUS_INVALID_PROCESS;

        HANDLE handle = nullptr;
        if ( !NT_SUCCESS ( open_target_handle ( process, &handle ) ) )
        {
            ObDereferenceObject ( process );
            return STATUS_ACCESS_DENIED;
        }

        ULONG count = 0;
        ULONG queries = 0;
        ULONGLONG cursor = PD_SCAN_FIRST;

        while ( cursor < PD_SCAN_LAST && count < capacity && queries < PD_SCAN_MAX_QUERIES )
        {
            PD_PAGE_INFO info{ };
            ++queries;

            const NTSTATUS status = ZwQueryVirtualMemory ( handle, reinterpret_cast< PVOID > ( cursor ),
                MemoryBasicInformation, &info, sizeof ( info ), nullptr );

            if ( !NT_SUCCESS ( status ) )
            {
                cursor += PD_PAGE_SIZE;
                continue;
            }

            const ULONGLONG advance = info.region_size ? info.region_size : PD_PAGE_SIZE;

            if ( info.state == PD_MEM_COMMIT && is_user_address ( info.base_address ) && info.region_size != 0 )
            {
                auto* record = &records[ count++ ];
                record->base = info.base_address;
                record->size = info.region_size;
                record->protect = info.protect;
                record->type = info.type;
                record->state = info.state;
                record->reserved = 0;
            }

            if ( cursor + advance <= cursor )
                break;

            cursor += advance;
        }

        ZwClose ( handle );
        ObDereferenceObject ( process );

        if ( total )
            *total = count;

        return STATUS_SUCCESS;
    }
}
