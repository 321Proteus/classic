#pragma once

/**
 * @file fields.hpp
 * @brief The fields of classes, from how their methods use `this`
 */
#include "methods/vtable_tree.hpp"
#include <typeinf.hpp>

namespace classic {

/** @brief What is known about the fields of a class, by their offsets */
struct fields_t {
	std::map<asize_t, tinfo_t> values; /**< No two overlap */
	/** What the pointers among them point to */
	std::map<asize_t, const class_t*> pointers;
	/** Whole objects. Their fields are among the values too */
	std::map<asize_t, const class_t*> objects;
};

/**
 * @brief Finds the fields that constructors, destructors and virtual methods
 * read or set, and the functions they call on the same object. Those of the
 * bases are among them. Where the code doesn't agree on a field, there is none
 */
std::map<const class_t*, fields_t> find_fields(
	const class_list_t& list, const vtable_tree_t& vtables);

} // namespace classic
