#pragma once

/**
 * @file actions.hpp
 * @brief The commands in the context menus of the plugin's windows
 */
#include <idp.hpp>
#include <kernwin.hpp>

namespace classic {

void register_actions(plugmod_t* owner);
void unregister_actions();

/** @brief Adds the commands for the class list to the menu of @p widget */
void attach_class_actions(TWidget* widget);

} // namespace classic
