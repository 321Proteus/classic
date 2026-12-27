#pragma once

/**
 * @file method_names.hpp
 * @brief Names constructors, destructors and virtual methods
 */
#include "classic/scan/classes.hpp"

namespace classic {

/**
 * @brief Names those with good evidence that only one class has. Virtual
 * methods get the names vtable types have for their slots, or `method_N`.
 * Names from the binary or the user stay. The new ones are marked as automatic,
 * so the next scan doesn't take them for symbols, and the next call replaces
 * them
 */
void name_methods(const class_list_t& list);

} // namespace classic
