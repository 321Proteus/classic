#pragma once

/**
 * @file settings.hpp
 * @brief The plugin's settings, saved in the database
 */
#include <pro.h>
#include <vector>

namespace classic {

struct settings_t {
	/** Namespaces of libraries, single classes, or prefixes: `_ck*` */
	std::vector<qstring> library_scopes = { "std", "stdext", "__cxxabiv1",
		"__gnu_cxx", "Concurrency", "type_info",
		// the demangler of the MSVC runtime
		"DNameNode", "DNameStatusNode", "charNode", "pairNode", "pcharNode",
		"pDNameNode" };
	bool hide_com = true;	   /**< COM interfaces are library classes */
	bool show_library = false; /**< Library classes in the class list too */
};

/** @brief Whether @p cls is one of those @p scope of the settings stands for */
bool covers(const qstring& scope, const qstring& cls);
/** @brief Whether @p cls is in one of the library scopes */
bool is_listed(const settings_t& settings, const qstring& cls);

settings_t load_settings();
void save_settings(const settings_t& settings);

} // namespace classic
