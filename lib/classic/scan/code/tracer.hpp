#pragma once

/**
 * @file tracer.hpp
 * @brief What the tracers of all processors have in common
 */
#include "trace.hpp"
#include "classic/db/read.hpp"
#include <algorithm>
#include <map>
#include <ua.hpp>

namespace classic {

/** @brief A vector register as pointers: compilers move several at once */
struct vector_t {
	static constexpr int SIZE = 16;
	value_t lanes[SIZE / 4]; /**< Only half of them in 64-bit code */

	bool operator!=(const vector_t& r) const {
		return !std::equal(
			std::begin(lanes), std::end(lanes), std::begin(r.lanes));
	}
};

struct state_t {
	value_t regs[32];
	vector_t vectors[32];
	std::map<sval_t, value_t> stack;

	/** @brief Keeps only what is the same on both paths */
	void join(const state_t& o);
};

/** @brief A number, or an address */
inline value_t constant(uval_t v) {
	return { value_t::CONST, 0, ptr_size() == 8 ? sval_t(v) : uint32(v) };
}

/** @brief A number IDA doesn't extend to 64 bits in 32-bit code */
inline sval_t as_signed(uval_t v) {
	return ptr_size() == 8 ? sval_t(v) : int32(v);
}

inline value_t shifted(const value_t& v, sval_t by) {
	if (v.kind == value_t::CONST) return constant(v.off + by);
	if (v.kind == value_t::UNKNOWN) return v;
	return { v.kind, v.id, v.off + by };
}

class tracer_t {
public:
	tracer_t(func_t* f, const std::vector<ea_t>& vtables)
		: func_(f), vtables_(vtables) {}
	virtual ~tracer_t() = default;

	trace_t run();

protected:
	func_t* func_;
	trace_t out_;
	state_t st_;
	insn_t insn_;

	/** @brief Puts the arguments into the registers and the stack */
	virtual void enter() = 0;
	/** @brief Follows insn_ */
	virtual void step() = 0;

	/** @brief Reads memory. Of constants, only the GOT and what leads to
	 * vtables are of interest */
	value_t load(const value_t& address) const;
	/** @brief Reads @p size bytes to the lanes of a vector */
	vector_t load_vector(const value_t& address, int size) const;
	void store(const value_t& address, const value_t& v);
	void store_vector(const value_t& address, const vector_t& v, int size);

	void add_access(const value_t& address, op_dtype_t type) {
		if (address.kind == value_t::ARG && address.id == 0)
			out_.accesses.push_back({ address.off, type });
	}

	/** @brief The address in the stack pointer before insn_ */
	value_t stack_pointer() const;
	/** @brief Whether insn_ leaves the function for @p to */
	bool leaves_to(ea_t to) const;
	void add_return(const value_t& v, bool from_tail_call = false) {
		out_.returns.push_back({ v, from_tail_call });
	}

private:
	const std::vector<ea_t>& vtables_;

	bool is_vtable(const value_t& v) const {
		return v.kind == value_t::CONST && std::binary_search(vtables_.begin(),
											   vtables_.end(), ea_t(v.off));
	}
};

/** @brief Whether the function @p ea keeps all the registers: compilers call
 * some helpers before they save the arguments */
bool keeps_registers(ea_t ea);

trace_t trace_x86(func_t* f, const std::vector<ea_t>& vtables);
trace_t trace_arm(func_t* f, const std::vector<ea_t>& vtables);

} // namespace classic
