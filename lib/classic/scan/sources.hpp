#pragma once

/**
 * @file sources.hpp
 * @brief The information sources of a scan. Each adds what it knows to the
 * class list
 */
#include "classes.hpp"
#include "classic/db/pointers.hpp"

namespace classic {

/** @brief Class bases accepted at most, more means it isn't RTTI */
constexpr uint32 MAX_BASES = 128;

/** @brief Classes, bases and vtables from Itanium RTTI (GCC, Clang, MinGW) */
void scan_itanium(const pointer_index_t& index, class_list_t& out);

/**
 * @brief Tells the vtables of a class from those used while building derived
 * objects, and reads the offsets of virtual bases from its own ones. After
 * scan_symbols(), as only symbols name the construction vtables
 */
void finish_itanium(class_list_t& out);

/** @brief Classes, bases and vtables from MSVC RTTI */
void scan_msvc(const pointer_index_t& index, class_list_t& out);

/** @brief Sizes and special methods of the classes MSVC code throws */
void scan_msvc_throws(const pointer_index_t& index, class_list_t& out);

/** @brief Methods, and vtables without RTTI, from the names in the database */
void scan_symbols(class_list_t& out);

/**
 * @brief Constructors, destructors and class sizes, from the functions that
 * store vtables. After the names of functions are known: they are never
 * replaced
 */
void scan_code(class_list_t& out);

/**
 * @brief Class sizes from the types of the database. These may be of another
 * version of a library, or of something else with the same name, so only those
 * that fit the bases and vtables are used
 */
void scan_types(class_list_t& out);

/** @brief Code pointer tables that look like vtables of no known class */
void scan_candidates(const pointer_index_t& index, class_list_t& out);

/** @brief The number of consecutive slots of the vtable at @p ea */
size_t count_slots(ea_t ea);

/** @brief Whether a typeinfo of any type, not only of a class, is at @p ea */
bool is_itanium_typeinfo(ea_t ea);

/**
 * @brief Finds the vtables in a `_ZTV` or `_ZTC` symbol, which starts before
 * the first one and may hold more, for the other subobjects
 */
std::vector<vtable_t> itanium_vtables_at(ea_t start);

/** @brief Name of the MSVC class with the type descriptor @p td, or empty */
qstring msvc_class_name(ea_t td);

/** @brief Whether the classes follow the MSVC ABI */
bool is_msvc(const class_list_t& list);

/** @brief Reads a 32-bit reference in MSVC RTTI, or BADADDR */
ea_t msvc_ref(ea_t field);

/** @brief The locations of the 32-bit references to @p target */
pointer_range_t msvc_refs_to(const pointer_index_t& index, ea_t target);

} // namespace classic
