#pragma once

/**
 * @file fields.hpp
 * @brief The fields of classes, from how their methods use `this`
 */
#include "methods/vtable_tree.hpp"
#include <typeinf.hpp>

namespace classic {

/** @brief The types of fields by their offsets. No two overlap */
using fields_t = std::map<asize_t, tinfo_t>;

/**
 * @brief Finds the fields that constructors, destructors and virtual methods
 * read or set, and the functions they call on the same object. Those of the
 * bases are among them. Where the code doesn't agree on a field, there is none
 */
std::map<const class_t*, fields_t> find_fields(
	const class_list_t& list, const vtable_tree_t& vtables);

} // namespace classic
