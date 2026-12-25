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

/** @brief The functions of the C++ runtime that say something about objects */
struct runtime_t {
	/** `operator new` and `operator delete`, by their names or by how they are
	 * used. What allocates exceptions is one of the first */
	std::set<ea_t> news, deletes;
	std::set<ea_t> throws; /**< `__cxa_throw(object, typeinfo, destructor)` */
};
runtime_t find_runtime(const code_t& code);

/** @param msvc whether the code follows the MSVC ABI */
ctors_t find_ctors(const class_list_t& list, const code_t& code,
	const runtime_t& runtime, bool msvc);

/** @brief Sizes of classes, from the memory allocated and freed for their
 * objects. Those with contradicting ones are left out */
std::map<const class_t*, asize_t> find_sizes(const class_list_t& list,
	const code_t& code, const ctors_t& ctors, const runtime_t& runtime);

} // namespace classic
