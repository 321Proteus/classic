#pragma once

/**
 * @file scan.hpp
 * @brief Finds the C++ classes of the database
 */
#include "classes.hpp"

namespace classic {

/**
 * @brief Collects what the binary states about its classes. Reads data only:
 * nothing is decompiled and the database doesn't change
 */
class_list_t scan();

/** @brief Prints the result as tab-separated lines, for scripts and tests */
void print_report(const class_list_t& list);

} // namespace classic
