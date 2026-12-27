#pragma once

/**
 * @file library.hpp
 * @brief Tells the classes of libraries from the program's own
 */
#include "classes.hpp"
#include "classic/db/settings.hpp"

namespace classic {

/** @brief Library classes, and why each of them is one */
using library_t = std::map<const class_t*, qstring>;

library_t find_library(const class_list_t& list, const settings_t& settings);

} // namespace classic
