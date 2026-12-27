#pragma once

/**
 * @file virtual_methods.hpp
 * @brief Which class and slot the functions in vtables are for
 */
#include "vtable_tree.hpp"
#include <optional>

namespace classic {

struct virtual_method_t {
	/** The vtable of the topmost class that has the function */
	const vtable_node_t* node;
	/** Nothing if it is in several, and it isn't clear which one it is */
	std::optional<size_t> slot;
	/** It only adjusts `this` and calls the method */
	bool is_thunk = false;
	/** It is called on the whole object, not on the part the vtable is for */
	bool gets_object = true;

	const slot_t* get_slot() const {
		return slot ? &node->slots[*slot] : nullptr;
	}
};

/**
 * @brief Finds the class and slot of the functions in @p vtables, without those
 * that several classes have: the linker merges functions with the same code
 * @param msvc how the compiler passes `this` to methods of a second base
 */
std::map<ea_t, virtual_method_t> find_virtual_methods(
	const vtable_tree_t& vtables, bool msvc);

} // namespace classic
