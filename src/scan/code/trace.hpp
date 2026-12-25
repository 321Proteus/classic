#pragma once

/**
 * @file trace.hpp
 * @brief Follows the values of registers through a function, to see which
 * objects it stores vtables in and which functions it calls on them. Works on
 * the disassembly: nothing is decompiled
 */
#include <pro.h>
#include <funcs.hpp>
#include <vector>

namespace classic {

/** @brief What is known about a value: where it comes from, and an offset */
struct value_t {
	enum kind_t : uchar {
		UNKNOWN,
		CONST,	/**< The number `off` */
		ARG,	/**< Argument `id` of the function, plus `off` */
		RESULT, /**< What the call at `id` returned, plus `off` */
		STACK,	/**< Address of a local variable, `off` from the entry */
	};

	kind_t kind = UNKNOWN;
	ea_t id = 0;
	sval_t off = 0;

	bool operator==(const value_t& r) const {
		return kind == r.kind && id == r.id && off == r.off;
	}
	bool operator!=(const value_t& r) const { return !(*this == r); }

	/** @brief The first argument: `this` of a method */
	bool is_this() const { return kind == ARG && id == 0 && off == 0; }
};

struct event_t {
	enum kind_t : uchar { STORE, CALL };
	kind_t kind;
	ea_t at;
	ea_t target;	/**< The vtable stored or the function called, or BADADDR */
	value_t object; /**< Where the vtable goes, or the first argument */
	value_t second = {}, third = {}; /**< The next arguments */
};

/** @brief What a function does, in the order of execution */
struct trace_t {
	std::vector<event_t> events;
	bool returns_this = false;	/**< On every path */
	bool returns_other = false; /**< Something else on some path */
	bool uses_args = false;		/**< Any but the first one */
};

/** @brief Whether the code of this database can be traced */
bool can_trace();

/** @param vtables the address points of all vtables, ascending */
trace_t trace_function(func_t* f, const std::vector<ea_t>& vtables);

} // namespace classic
