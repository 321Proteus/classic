#pragma once

/**
 * @file slot_types.hpp
 * @brief The vtable types that are in the database already: from type
 * libraries, headers or the user
 */
#include <pro.h>
#include <typeinf.hpp>
#include <vector>

namespace classic {

/** @brief What destructors are called in the vtable types */
constexpr char DESTRUCTOR[] = "destructor";

struct slot_type_t {
	qstring method; /**< DESTRUCTOR, or empty if the type doesn't tell */
	/** The function, or empty: it has at least `this` as an argument */
	tinfo_t function;
};

/** @brief Whether @p name only says which slot it is: `method_12`, or REverb's
 * `vfunc12` */
bool is_dummy_method(const qstring& name);

/** @brief The slots of the vtable type @p name, empty if there is none */
std::vector<slot_type_t> read_slot_types(const qstring& name);

} // namespace classic
