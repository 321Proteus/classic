/**
 * @file trace.cpp
 * @brief The tracer, for x86-64
 */
#include "trace.hpp"
#include "db/read.hpp"
#include "db/segments.hpp"
#include <algorithm>
#include <gdl.hpp>
#include <intel.hpp>
#include <map>
#include <optional>

namespace classic {

namespace {

constexpr int GPRS = 16;
constexpr int XMMS = 16;

/** @brief The two halves: compilers store two vtables at once */
struct xmm_t {
	value_t lo, hi;
	bool operator!=(const xmm_t& r) const { return lo != r.lo || hi != r.hi; }
};

struct state_t {
	value_t regs[GPRS];
	xmm_t xmms[XMMS];
	std::map<sval_t, value_t> stack;

	/** @brief Keeps only what is the same on both paths */
	void join(const state_t& o) {
		for (int i = 0; i < GPRS; i++)
			if (regs[i] != o.regs[i]) regs[i] = {};
		for (int i = 0; i < XMMS; i++)
			if (xmms[i] != o.xmms[i]) xmms[i] = {};
		for (auto it = stack.begin(); it != stack.end();) {
			const auto other = o.stack.find(it->first);
			if (other == o.stack.end() || other->second != it->second)
				it = stack.erase(it);
			else
				++it;
		}
	}
};

struct abi_t {
	std::vector<int> args;		/**< Registers */
	std::vector<int> volatiles; /**< Registers a call may change */
	int volatile_xmms;
};

const abi_t& abi() {
	static const abi_t WIN = { { R_cx, R_dx, R_r8, R_r9 },
		{ R_ax, R_cx, R_dx, R_r8, R_r9, R_r10, R_r11 }, 6 };
	static const abi_t SYSV = { { R_di, R_si, R_dx, R_cx, R_r8, R_r9 },
		{ R_ax, R_cx, R_dx, R_si, R_di, R_r8, R_r9, R_r10, R_r11 }, XMMS };
	return inf_get_filetype() == f_PE ? WIN : SYSV;
}

value_t constant(ea_t v) { return { value_t::CONST, 0, sval_t(v) }; }

value_t shifted(value_t v, sval_t by) {
	if (v.kind != value_t::UNKNOWN) v.off += by;
	return v;
}

/** @brief The number of the whole register @p r is a part of, or -1 */
int gpr(int r) {
	if (r >= R_al && r <= R_bl) return r - R_al;
	if (r >= R_ah && r <= R_bh) return r - R_ah;
	if (r >= R_spl && r <= R_dil) return r - R_spl + R_sp;
	return r >= 0 && r < GPRS ? r : -1;
}

int xmm(const op_t& x) {
	if (x.type != o_reg) return -1;
	const int r = x.reg - R_xmm0;
	return r >= 0 && r < XMMS ? r : -1;
}

class tracer_t {
public:
	tracer_t(func_t* f, const std::vector<ea_t>& vtables)
		: func_(f), vtables_(vtables) {}

	trace_t run();

private:
	func_t* func_;
	const std::vector<ea_t>& vtables_;
	trace_t out_;
	state_t st_;
	insn_t insn_;
	bool returns_ = false;
	bool checks_cookie_ = false; /**< The next call checks the stack cookie */

	void step();
	bool step_sse();
	void call(const op_t& target);
	void ret();
	void check_args();

	bool is_vtable(const value_t& v) const {
		return v.kind == value_t::CONST && std::binary_search(vtables_.begin(),
											   vtables_.end(), ea_t(v.off));
	}

	/** @brief Reads memory. Of constants, only the GOT and what leads to
	 * vtables are of interest: the GOT has the start of the symbol, just before
	 * one */
	value_t load(const value_t& address) const {
		if (address.kind == value_t::STACK) {
			const auto it = st_.stack.find(address.off);
			return it == st_.stack.end() ? value_t{} : it->second;
		}
		if (address.kind != value_t::CONST || !is_loaded(address.off))
			return {};

		constexpr ea_t MAX_HEADER = 64;
		const ea_t p = read_ptr(address.off);
		if (is_loader_table(getseg(address.off))) return constant(p);
		const auto vt = std::lower_bound(vtables_.begin(), vtables_.end(), p);
		return vt != vtables_.end() && *vt - p <= MAX_HEADER ? constant(p)
															 : value_t{};
	}

	void store(const value_t& address, const value_t& v) {
		if (address.kind == value_t::UNKNOWN) return;
		if (is_vtable(v))
			out_.events.push_back(
				{ event_t::STORE, insn_.ea, ea_t(v.off), address });
		if (address.kind == value_t::STACK) st_.stack[address.off] = v;
	}

	/** @brief The address a memory operand refers to */
	value_t address(const op_t& x) const {
		if (x86_index_reg(insn_, x) != R_none) return {};
		if (x.type == o_mem) return constant(x.addr);
		const int base = gpr(x86_base_reg(insn_, x));
		if (base < 0) return {};
		return shifted(st_.regs[base], x.type == o_displ ? sval_t(x.addr) : 0);
	}

	/** @brief The value of a 64-bit operand */
	value_t value(const op_t& x) const {
		switch (x.type) {
		case o_reg: {
			if (const int r = xmm(x); r >= 0) return st_.xmms[r].lo;
			const int r = gpr(x.reg);
			return r >= 0 ? st_.regs[r] : value_t{};
		}
		case o_imm:	   return constant(x.value);
		case o_mem:
		case o_phrase:
		case o_displ:  return load(address(x));
		default:	   return {};
		}
	}

	void set(const op_t& reg, const value_t& v) {
		if (const int r = gpr(reg.reg); r >= 0) st_.regs[r] = v;
	}

	/** @brief Forgets what the instruction changes */
	void clobber() {
		const uint32 feature = insn_.get_canon_feature(PH);
		static const uint32 CHANGES[] = { CF_CHG1, CF_CHG2, CF_CHG3 };
		for (int i = 0; i < 3; i++) {
			if ((feature & CHANGES[i]) == 0) continue;
			const op_t& x = insn_.ops[i];
			if (const int r = xmm(x); r >= 0) st_.xmms[r] = {};
			else if (x.type == o_reg)
				set(x, {});
			else if (x.type == o_phrase || x.type == o_displ) {
				const value_t a = address(x);
				if (a.kind == value_t::STACK) st_.stack.erase(a.off);
			}
		}
	}
};

/** @brief Sets uses_args when the value of an argument is needed. Copying one
 * to another place isn't a use */
void tracer_t::check_args() {
	auto is_arg = [](const value_t& v) {
		return v.kind == value_t::ARG && v.id != 0;
	};
	if (out_.uses_args || insn_.itype == NN_push) return;

	const op_t &a = insn_.Op1, &b = insn_.Op2;
	if (insn_.itype == NN_xor && a.type == o_reg && b.type == o_reg &&
		a.reg == b.reg)
		return;
	const bool copy = insn_.itype == NN_mov &&
					  (a.type == o_reg || address(a).kind == value_t::STACK);

	const uint32 feature = insn_.get_canon_feature(PH);
	static const uint32 USES[] = { CF_USE1, CF_USE2, CF_USE3 };
	for (int i = 0; i < 3; i++) {
		const op_t& x = insn_.ops[i];
		if (x.type == o_reg) {
			const bool used = (feature & USES[i]) != 0 && !(copy && i == 1);
			if (used && xmm(x) < 0 && is_arg(value(x))) out_.uses_args = true;
		} else if ((x.type == o_phrase || x.type == o_displ) &&
				   insn_.itype != NN_lea && is_arg(address(x)))
			out_.uses_args = true;
	}
}

void tracer_t::call(const op_t& target) {
	// MSVC checks the stack cookie just before returning, and the function that
	// does it keeps the result in rax
	if (checks_cookie_) {
		checks_cookie_ = false;
		return;
	}

	ea_t to = BADADDR;
	if (target.type == o_near || target.type == o_far || target.type == o_mem)
		to = target.addr; // of o_mem, the import table entry

	const std::vector<int>& args = abi().args;
	out_.events.push_back({ event_t::CALL, insn_.ea, to, st_.regs[args[0]],
		st_.regs[args[1]], st_.regs[args[2]] });
	for (const int r : abi().volatiles)
		st_.regs[r] = {};
	for (int i = 0; i < abi().volatile_xmms; i++)
		st_.xmms[i] = {};
	st_.regs[R_ax] = { value_t::RESULT, insn_.ea, 0 };
}

void tracer_t::ret() {
	const bool is_this = st_.regs[R_ax].is_this();
	out_.returns_this = is_this && (out_.returns_this || !returns_);
	out_.returns_other |= !is_this;
	returns_ = true;
}

/** @brief The SSE instructions that move pointers */
bool tracer_t::step_sse() {
	const op_t &a = insn_.Op1, &b = insn_.Op2;
	const bool vex = insn_.Op3.type != o_void && insn_.itype != NN_pinsrq;
	const op_t& last = vex ? insn_.Op3 : b;
	const int dst = xmm(a), src = xmm(b);
	xmm_t* const d = dst >= 0 ? &st_.xmms[dst] : nullptr;

	switch (insn_.itype) {
	case NN_movq:
	case NN_vmovq:
		if (d != nullptr) *d = { value(b), constant(0) };
		else if (a.type == o_reg)
			set(a, value(b));
		else
			store(address(a), value(b));
		return true;

	case NN_movhps:
	case NN_movhpd:
	case NN_vmovhps:
		if (d != nullptr)
			*d = { vex && src >= 0 ? st_.xmms[src].lo : d->lo, value(last) };
		else if (src >= 0)
			store(address(a), st_.xmms[src].hi);
		return true;

	case NN_punpcklqdq:
	case NN_movlhps:
	case NN_unpcklpd:
	case NN_vpunpcklqdq:
	case NN_vmovlhps:
		if (d != nullptr)
			*d = { vex && src >= 0 ? st_.xmms[src].lo : d->lo, value(last) };
		return true;

	case NN_pinsrq:
		if (d != nullptr) (insn_.Op3.value == 0 ? d->lo : d->hi) = value(b);
		return true;

	case NN_movups:
	case NN_movaps:
	case NN_movdqa:
	case NN_movdqu:
	case NN_movapd:
	case NN_movupd:
	case NN_vmovups:
	case NN_vmovaps:
	case NN_vmovdqa:
	case NN_vmovdqu:
		if (d != nullptr) {
			if (src >= 0) *d = st_.xmms[src];
			else {
				const value_t from = address(b);
				*d = { load(from), load(shifted(from, 8)) };
			}
		} else if (src >= 0) {
			const value_t to = address(a);
			store(to, st_.xmms[src].lo);
			store(shifted(to, 8), st_.xmms[src].hi);
		} else
			clobber(); // 256 bits
		return true;

	default: return false;
	}
}

void tracer_t::step() {
	const op_t &a = insn_.Op1, &b = insn_.Op2;
	const bool is_64 = a.dtype == dt_qword;
	value_t& sp = st_.regs[R_sp];

	check_args();
	switch (insn_.itype) {
	case NN_call:
	case NN_callfi:
	case NN_callni: call(a); return;

	case NN_jmp:
	case NN_jmpfi:
	case NN_jmpni:
		// a call at the end of the function
		if (a.type == o_mem ? is_extern(a.addr) || is_extern(read_ptr(a.addr))
							: (a.type == o_near || a.type == o_far) &&
								  get_func(a.addr) != func_)
			call(a);
		return;

	case NN_retn:
	case NN_retf: ret(); return;

	case NN_mov:
		if (a.type == o_reg) {
			value_t v = is_64 || a.dtype == dt_dword ? value(b) : value_t{};
			if (!is_64 && v.kind != value_t::CONST) v = {};
			set(a, v);
		} else if (is_64)
			store(address(a), value(b));
		else
			clobber();
		return;

	case NN_lea: set(a, is_64 ? address(b) : value_t{}); return;

	case NN_add:
	case NN_sub:
		if (!is_64 || a.type != o_reg || b.type != o_imm) break;
		set(a, shifted(value(a),
				   insn_.itype == NN_add ? sval_t(b.value) : -sval_t(b.value)));
		return;

	case NN_and: // aligns the stack
		if (a.type != o_reg || a.reg != R_sp || b.type != o_imm) break;
		sp.off &= sval_t(b.value);
		return;

	case NN_xor:
		if (a.type != o_reg || b.type != o_reg) break;
		if (a.reg != b.reg) {
			checks_cookie_ = inf_get_filetype() == f_PE && a.reg == R_cx &&
							 value(b).kind == value_t::STACK;
			break;
		}

		set(a, constant(0));
		return;

	case NN_push: {
		const value_t v = value(a);
		sp = shifted(sp, -8);
		if (sp.kind == value_t::STACK) st_.stack[sp.off] = v;
		return;
	}
	case NN_pop: {
		const value_t v = load(sp);
		sp = shifted(sp, 8);
		if (a.type == o_reg) set(a, v);
		return;
	}
	case NN_leave:
		sp = st_.regs[R_bp];
		st_.regs[R_bp] = load(sp);
		sp = shifted(sp, 8);
		return;
	}
	if (!step_sse()) clobber();
}

trace_t tracer_t::run() {
	const qflow_chart_t fc("", func_, BADADDR, BADADDR, FC_NOEXT);
	if (fc.size() == 0) return {};

	// Each block after those that lead to it, except for loops. What the entry
	// doesn't lead to, such as exception handlers, is left out
	std::vector<int> order;
	std::vector<bool> seen(fc.size());
	std::vector<std::pair<int, int>> path{ { 0, 0 } }; // block, next successor
	seen[0] = true;

	while (!path.empty()) {
		auto& [block, next] = path.back();
		if (next == fc.nsucc(block)) {
			order.push_back(block);
			path.pop_back();
			continue;
		}

		const int to = fc.succ(block, next++);
		if (!seen[to]) {
			seen[to] = true;
			path.push_back({ to, 0 });
		}
	}

	std::reverse(order.begin(), order.end());

	std::vector<std::optional<state_t>> before(fc.size());
	std::vector<bool> done(fc.size());

	state_t& entry = before[0].emplace();
	entry.regs[R_sp] = { value_t::STACK, 0, 0 };

	for (size_t i = 0; i < abi().args.size(); i++)
		entry.regs[abi().args[i]] = { value_t::ARG, i, 0 };

	for (const int n : order) {
		st_ = std::move(*before[n]);
		before[n].reset();
		done[n] = true;

		const range_t& block = fc.blocks[n];
		for (ea_t ea = block.start_ea; ea < block.end_ea;
			ea = next_head(ea, block.end_ea))
			if (decode_insn(&insn_, ea) > 0) step();

		for (int i = 0; i < fc.nsucc(n); i++) {
			const int to = fc.succ(n, i);
			if (done[to]) continue; // a loop

			if (before[to]) before[to]->join(st_);
			else
				before[to] = st_;
		}
	}

	return std::move(out_);
}

} // namespace

bool can_trace() { return PH.id == PLFM_386 && inf_is_64bit(); }

trace_t trace_function(func_t* f, const std::vector<ea_t>& vtables) {
	return tracer_t(f, vtables).run();
}

} // namespace classic
