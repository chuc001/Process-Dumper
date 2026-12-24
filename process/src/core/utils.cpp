#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <vector>

#include "core/log.h"
#include "core/utils.h"

namespace nexus
{
	auto utils::create_directory ( const std::wstring& path ) -> bool
	{
		if ( path.empty ( ) )
			return false;

		if ( CreateDirectoryW ( path.c_str ( ), nullptr ) )
			return true;

		return GetLastError ( ) == ERROR_ALREADY_EXISTS;
	}

	auto utils::read_file ( const std::wstring& path ) -> std::vector< std::uint8_t >
	{
		std::ifstream file ( path, std::ios::binary | std::ios::ate );
		if ( !file )
			return { };

		const auto size = file.tellg ( );
		if ( size <= 0 )
			return { };

		std::vector< std::uint8_t > buffer ( static_cast< std::size_t > ( size ) );
		file.seekg ( 0, std::ios::beg );
		file.read ( reinterpret_cast< char* > ( buffer.data ( ) ), size );

		return buffer;
	}

	auto utils::write_file ( const std::wstring& path, const std::vector< std::uint8_t >& buffer ) -> bool
	{
		std::ofstream file ( path, std::ios::binary | std::ios::trunc );
		if ( !file )
		{
			g_logger->error ( "utils: cannot open \"%ls\" for writing", path.c_str ( ) );
			return false;
		}

		if ( !buffer.empty ( ) )
			file.write ( reinterpret_cast< const char* > ( buffer.data ( ) ), static_cast< std::streamsize > ( buffer.size ( ) ) );

		file.flush ( );
		return file.good ( );
	}

	auto utils::file_name ( const std::string& path ) -> std::string
	{
		const auto split = path.find_last_of ( "\\/" );
		return ( split == std::string::npos ) ? path : path.substr ( split + 1 );
	}

	auto utils::to_lower ( std::string value ) -> std::string
	{
		std::transform ( value.begin ( ), value.end ( ), value.begin ( ),
			[] ( unsigned char c ) { return static_cast< char > ( std::tolower ( c ) ); } );

		return value;
	}

	auto utils::iequals ( const std::string& lhs, const std::string& rhs ) -> bool
	{
		return lhs.size ( ) == rhs.size ( ) && utils::to_lower ( lhs ) == utils::to_lower ( rhs );
	}
}
