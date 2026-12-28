#pragma once

/**
 * @file class_types.hpp
 * @brief Makes the types of classes in the local types
 */
#include "classic/scan/classes.hpp"
#include "methods/vtable_tree.hpp"

namespace classic {

/** @brief The name of the type of a class. IDA doesn't allow all characters */
qstring type_name(const class_t& c);
/** @brief `Class_vtbl`, or `Class_0010_vtbl` for the subobject at 0x10 */
qstring vtable_type_name(const vtable_node_t& node);

/**
 * @brief Makes `Class`, with the fields its methods use, and `Class_vtbl` for
 * @p classes and their bases, in the folder "Classic", types and names their
 * vtables, and sets the type of `this` in their methods. Types and names that
 * already exist stay as they are
 */
void create_class_types(
	const class_list_t& list, const std::vector<const class_t*>& classes);

} // namespace classic
