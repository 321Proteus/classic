#pragma once

/**
 * @file trace.hpp
 * @brief Follows the values of registers through a function, to see which
 * objects it stores vtables in and which functions it calls on them. Works on
 * the disassembly: nothing is decompiled
 */
#include <pro.h>
#include <funcs.hpp>
#include <ua.hpp>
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
	value_t object; /**< Where the vtable goes, or `this` of the call */
	/** What a function that isn't a method gets. The first is the same as
	 * `object`, except in 32-bit Windows code */
	value_t args[3] = {};
};

struct return_t {
	value_t value;
	bool from_tail_call; /**< It is what the function called last returns */
};

/** @brief Memory used at an offset from the first argument. Stores of numbers
 * are left out */
struct access_t {
	sval_t offset;
	op_dtype_t type;
};

/** @brief A value with the size of a pointer, but not a number, stored at an
 * offset from the first argument */
struct store_t {
	sval_t offset;
	value_t value;
};

/** @brief What a function does, in the order of execution */
struct trace_t {
	std::vector<event_t> events;
	std::vector<access_t> accesses;
	std::vector<store_t> stores;
	std::vector<return_t> returns;
	bool uses_args = false; /**< Any but the first one */
	/** It returns an object by value. the caller passes the address for it,
	 * like `this`, and gets it back. Unknown for 32-bit ARM, and never on
	 * ARM64, where the address isn't in the place of the first argument */
	bool returns_object = false;

	/** @brief Whether every path returns `this`, except for those that end
	 * with a call of another function */
	bool returns_this() const;
	/** @brief Whether every path does */
	bool always_returns_this() const;
};

/** @brief Whether the code of this database can be traced */
bool can_trace();

/** @param vtables the address points of all vtables, ascending */
trace_t trace_function(func_t* f, const std::vector<ea_t>& vtables);

} // namespace classic
