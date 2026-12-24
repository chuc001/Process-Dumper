#pragma once

#include <cstdint>
#include <list>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace nexus::pe
{
	class image;

	struct image_ref
	{
		std::wstring   path;
		std::string    name;
		std::uintptr_t base{ 0 };
		std::uint32_t  size{ 0 };
	};

	struct import_entry
	{
		std::string    module_name;
		std::string    import_name;
		std::uint32_t  name_rva{ 0 };
		std::uint32_t  iat_rva{ 0 };
		std::uint16_t  ordinal{ 0 };
		std::uint64_t  resolved_address{ 0 };
		bool           by_ordinal{ false };
	};

	struct export_ref
	{
		std::string   module_name;
		std::string   export_name;
		std::uint16_t ordinal{ 0 };
	};

	using export_map = std::unordered_map< std::uint64_t, export_ref >;

	class import_directory
	{
	public:
		using entry_ptr = std::shared_ptr< import_entry >;

		auto refresh ( image* img ) -> bool;
		auto rebuild ( image* img, const std::vector< image_ref >& loaded, const export_map& exports ) -> bool;

		auto count ( ) const -> std::size_t;
		auto all ( ) const -> const std::list< entry_ptr >&;
		auto modules ( ) const -> const std::vector< std::string >&;

	private:
		auto discover ( image* img, const export_map& exports ) -> bool;

		std::vector< std::string > m_module_names;
		std::list< entry_ptr >    m_imports;
	};
}
