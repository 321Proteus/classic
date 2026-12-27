#pragma once

/**
 * @file this_types.hpp
 * @brief Tells the decompiler the type of `this`
 */
#include "classic/scan/classes.hpp"
#include "vtable_tree.hpp"
#include <set>

namespace classic {

/**
 * @brief Sets the type of `this` in the constructors, destructors and virtual
 * methods only one of @p classes has. The other arguments are left for the
 * decompiler to find, and nothing the user has set is changed
 */
void set_this_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes);

} // namespace classic
