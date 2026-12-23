#pragma once

/**
 * @file class_list.hpp
 * @brief The window with the classes found
 */
#include "scan/classes.hpp"
#include <kernwin.hpp>

namespace classic {

/** @brief Opens the list, or replaces the contents of the open one */
void show_classes(const class_list_t& list);

/** @brief Applies changed settings to the list, if it is open */
void refresh_classes();

/** @brief The class selected in the list, or empty */
qstring selected_class(const action_ctx_base_t& ctx);

} // namespace classic
