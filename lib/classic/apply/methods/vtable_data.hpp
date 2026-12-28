#pragma once

/**
 * @file vtable_data.hpp
 * @brief Types and names the vtables in the binary
 */
#include "classic/scan/classes.hpp"
#include "vtable_tree.hpp"
#include <set>

namespace classic {

/**
 * @brief Applies the vtable types of @p classes to their vtables, and names
 * them. Existing types and names stay, except for the numbered names IDA gives
 * the second and later vtables of a class. The new names are marked as
 * automatic, so the next scan doesn't take them for symbols
 */
void set_vtable_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes);

} // namespace classic
