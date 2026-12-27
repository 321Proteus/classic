#pragma once

/**
 * @file this_types.hpp
 * @brief Types methods, or at least their `this`
 */
#include "classic/scan/classes.hpp"
#include "vtable_tree.hpp"
#include <set>

namespace classic {

/**
 * @brief Types the constructors, destructors and virtual methods only one of
 * @p classes has: all of a method if its vtable has a type, otherwise only
 * `this`, and the decompiler finds the other arguments. Nothing the user has
 * set is changed
 */
void set_this_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes);

} // namespace classic
