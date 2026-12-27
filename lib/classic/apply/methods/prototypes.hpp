#pragma once

/**
 * @file prototypes.hpp
 * @brief Types of whole functions, from vtable types
 */
#include "virtual_methods.hpp"
#include <typeinf.hpp>

namespace classic {

/**
 * @brief What the function @p m at @p ea is, by the type of its slot in the
 * class or a base. The vtable types have to be read before Classic makes its
 * own
 * @param self the type of `this`
 * @return empty if there is no type, or IDA can't express how the function
 * passes objects
 */
tinfo_t make_prototype(
	ea_t ea, const virtual_method_t& m, const tinfo_t& self, bool msvc);

} // namespace classic
