#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <DbgHelp.h>

#include <cstring>

#include "core/log.h"
#include "core/utils.h"
#include "dump/minidump.h"

namespace nexus::dump
{
	namespace
	{
		auto reserve ( std::vector< std::uint8_t >& buffer, std::size_t alignment, std::size_t size ) -> std::uint32_t
		{
			const auto offset = ( buffer.size ( ) + alignment - 1 ) & ~ ( alignment - 1 );

			buffer.resize ( offset + size, 0 );

			return static_cast< std::uint32_t > ( offset );
		}
	}

	auto write_minidump ( const std::wstring& path, const std::vector< minidump_module >& modules, const std::vector< std::uint8_t >& image ) -> bool
	{
		std::vector< std::uint8_t > buffer;

		reserve ( buffer, 8, sizeof ( MINIDUMP_HEADER ) );

		std::vector< std::uint32_t > names;

		names.reserve ( modules.size ( ) );

		for ( const auto& module : modules )
		{
			const auto length = module.name.size ( );

			const auto rva = reserve ( buffer, 4, sizeof ( MINIDUMP_STRING ) + length + 1 );

			auto* value = reinterpret_cast< MINIDUMP_STRING* > ( buffer.data ( ) + rva );

			value->Length = static_cast< ULONG > ( length );

			std::memcpy ( buffer.data ( ) + rva + sizeof ( MINIDUMP_STRING ), module.name.c_str ( ), length + 1 );

			names.push_back ( rva );
		}

		const auto modules_size = sizeof ( ULONG ) + ( modules.size ( ) * sizeof ( MINIDUMP_MODULE ) );

		const auto modules_rva = reserve ( buffer, 8, modules_size );

		auto* module_list = reinterpret_cast< MINIDUMP_MODULE_LIST* > ( buffer.data ( ) + modules_rva );

		module_list->NumberOfModules = static_cast< ULONG > ( modules.size ( ) );

		for ( std::size_t index = 0; index < modules.size ( ); ++index )
		{
			auto& entry = module_list->Modules[ index ];

			entry.BaseOfImage = modules[ index ].base;
			entry.SizeOfImage = modules[ index ].size;
			entry.CheckSum = 0;
			entry.TimeDateStamp = 0;
			entry.ModuleNameRva = names[ index ];
		}

		const auto data_rva = static_cast< std::uint32_t > ( buffer.size ( ) );

		buffer.insert ( buffer.end ( ), image.begin ( ), image.end ( ) );

		const auto memory_rva = reserve ( buffer, 8, sizeof ( ULONG ) + sizeof ( MINIDUMP_MEMORY_DESCRIPTOR ) );

		auto* memory_list = reinterpret_cast< MINIDUMP_MEMORY_LIST* > ( buffer.data ( ) + memory_rva );

		memory_list->NumberOfMemoryRanges = image.empty ( ) ? 0 : 1;

		if ( !image.empty ( ) )
		{
			memory_list->MemoryRanges[ 0 ].StartOfMemoryRange = modules.empty ( ) ? 0 : modules[ 0 ].base;
			memory_list->MemoryRanges[ 0 ].Memory.DataSize = static_cast< ULONG > ( image.size ( ) );
			memory_list->MemoryRanges[ 0 ].Memory.Rva = data_rva;
		}

		const auto directory_rva = reserve ( buffer, 4, 2 * sizeof ( MINIDUMP_DIRECTORY ) );

		auto* directory = reinterpret_cast< MINIDUMP_DIRECTORY* > ( buffer.data ( ) + directory_rva );

		directory[ 0 ].StreamType = ModuleListStream;
		directory[ 0 ].Location.DataSize = static_cast< ULONG > ( modules_size );
		directory[ 0 ].Location.Rva = modules_rva;

		directory[ 1 ].StreamType = MemoryListStream;
		directory[ 1 ].Location.DataSize = static_cast< ULONG > ( sizeof ( ULONG ) + sizeof ( MINIDUMP_MEMORY_DESCRIPTOR ) );
		directory[ 1 ].Location.Rva = memory_rva;

		auto* header = reinterpret_cast< MINIDUMP_HEADER* > ( buffer.data ( ) );

		header->Signature = MINIDUMP_SIGNATURE;
		header->Version = MINIDUMP_VERSION;
		header->NumberOfStreams = 2;
		header->StreamDirectoryRva = directory_rva;
		header->CheckSum = 0;
		header->TimeDateStamp = GetTickCount ( );
		header->Flags = MiniDumpNormal;

		if ( !g_utils->write_file ( path, buffer ) )
			return false;

		g_logger->success ( "minidump: %u module(s), %u bytes of memory, %u bytes on disk", static_cast< unsigned > ( modules.size ( ) ), static_cast< unsigned > ( image.size ( ) ), static_cast< unsigned > ( buffer.size ( ) ) );

		return true;
	}
}
