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

/**
 * @brief Whether @p name is @p scope or in it. What is local to a function,
 * `a::f(int)'::`1'::B, is in the scopes of the function
 */
bool is_in_scope(const qstring& name, const qstring& scope);

/**
 * @brief The outermost scope of @p name: `a` of `a::B<c::D>`. It is the name
 * itself if it has none, or if that is an anonymous namespace
 */
qstring outer_scope(const qstring& name);

/** @brief The name constructors of @p cls have: `B` of `a::B<c::D>` */
qstring ctor_name(const qstring& cls);

} // namespace classic
