#pragma once

/**
 * @file mangle.hpp
 * @brief Makes mangled names, so that IDA shows functions as methods of classes
 */
#include "classic/scan/classes.hpp"

namespace classic {

struct function_name_t {
	method_kind_t kind = method_kind_t::METHOD;
	qstring method = {}; /**< Not for constructors and destructors */
	variant_t variant = variant_t::COMPLETE;
	sval_t adjust = 0; /**< What a thunk adds to `this` */
};

/**
 * @brief The mangled name of a method of @p c, or empty if IDA can't read it.
 * The arguments aren't known, so they are `...`
 */
qstring mangle(const class_t& c, const function_name_t& f);

/** @brief MSVC: ``c::`vftable'{for `base'}``, or empty if IDA can't read it */
qstring mangle_vtable(
	const class_t& c, const std::vector<const class_t*>& bases);

/**
 * @brief Itanium: `c::vftable`, or `c::vftable_0010` for the subobject at 0x10.
 * Compilers only name the start of all vtables of a class, not what objects
 * point to
 */
qstring mangle_vtable(const class_t& c, sval_t offset);

} // namespace classic
