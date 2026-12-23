#pragma once

/**
 * @file names.hpp
 * @brief Demangled C++ names
 */
#include <pro.h>

namespace classic {

/**
 * @brief Demangles @p mangled without arguments and return type, or empty
 * @param type what it is: the bits of demangle.hpp, such as `MT_CONSTR`
 */
qstring demangle(const qstring& mangled, int32* type = nullptr);

/**
 * @brief Splits `a::B<c::D>::e` into `a::B<c::D>` and `e`
 * @return false if @p name has no scope
 */
bool split_scope(const qstring& name, qstring* scope, qstring* member);

/** @brief The name constructors of @p cls have: `B` of `a::B<c::D>` */
qstring ctor_name(const qstring& cls);

} // namespace classic
