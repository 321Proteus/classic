#pragma once

/**
 * @file class_list.hpp
 * @brief The window with the classes found
 */
#include "classic/scan/classes.hpp"
#include <kernwin.hpp>

namespace classic {

/** @brief Opens the list, or replaces the contents of the open one */
void show_classes(class_list_t list);

/** @brief Applies changed settings to the list, if it is open */
void refresh_classes();

struct selected_class_t {
	qstring name;	 /**< Empty if not one class is selected */
	qstring library; /**< Why it is a library class, or empty */
};
selected_class_t selected_class(const action_ctx_base_t& ctx);

/** @brief The selected classes, without candidates */
std::vector<const class_t*> selected_classes(const action_ctx_base_t& ctx);

/** @brief All the classes, null if the list isn't the current window */
const class_list_t* all_classes(const action_ctx_base_t& ctx);

} // namespace classic
