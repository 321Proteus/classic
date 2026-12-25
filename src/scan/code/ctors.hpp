#pragma once

/**
 * @file ctors.hpp
 * @brief Tells constructors from destructors
 */
#include "code.hpp"

namespace classic {

struct ctor_t {
	method_kind_t kind;					 /**< Never METHOD */
	std::vector<const class_t*> classes; /**< Several if merged by the linker */
	variant_t variant = variant_t::COMPLETE;
	bool sure = false; /**< The kind and the class have good evidence */
};

/** @brief Constructors and destructors by address */
using ctors_t = std::map<ea_t, ctor_t>;

/** @brief The functions that allocate and free objects: `operator new` and
 * `operator delete`, by their names or by how they are used */
struct allocators_t {
	std::set<ea_t> news, deletes;
};
allocators_t find_allocators(const code_t& code);

/** @param msvc whether the code follows the MSVC ABI */
ctors_t find_ctors(const class_list_t& list, const code_t& code,
	const allocators_t& memory, bool msvc);

/** @brief Sizes of classes, from the memory allocated for their objects. Those
 * with contradicting ones are left out */
std::map<const class_t*, asize_t> find_sizes(const class_list_t& list,
	const code_t& code, const ctors_t& ctors, const std::set<ea_t>& news);

} // namespace classic
