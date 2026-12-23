#pragma once

/**
 * @file class_list.hpp
 * @brief The window with the classes found
 */
#include "scan/classes.hpp"

namespace classic {

/** @brief Opens the list, or replaces the contents of the open one */
void show_classes(const class_list_t& list);

/** @brief Applies changed settings to the list, if it is open */
void refresh_classes();

} // namespace classic
