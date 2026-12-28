/**
 * @file trace_x86.cpp
 * @brief The tracer for x86, 32-bit and 64-bit
 */
#include "tracer.hpp"
#include "classic/db/segments.hpp"
#include <intel.hpp>
#include <name.hpp>

namespace classic {

namespace {

constexpr int GPRS = 16;
constexpr int VECTORS = 16;

struct abi_t {
	std::vector<int> args;		/**< Registers. The others are on the stack */
	std::vector<int> volatiles; /**< Registers a call may change */
	int volatile_vectors;
};

const abi_t& abi() {
	// not WIN32 and WIN64: those are macros on Windows
	static const abi_t MS_X64 = { { R_cx, R_dx, R_r8, R_r9 },
		{ R_ax, R_cx, R_dx, R_r8, R_r9, R_r10, R_r11 }, 6 };
	static const abi_t SYSV_X64 = { { R_di, R_si, R_dx, R_cx, R_r8, R_r9 },
		{ R_ax, R_cx, R_dx, R_si, R_di, R_r8, R_r9, R_r10, R_r11 }, VECTORS };
	static const abi_t MS_X86 = { { R_cx }, { R_ax, R_cx, R_dx }, VECTORS };
	static const abi_t SYSV_X86 = { {}, { R_ax, R_cx, R_dx }, VECTORS };

	const bool is_pe = inf_get_filetype() == f_PE;
	if (inf_is_64bit()) return is_pe ? MS_X64 : SYSV_X64;
	return is_pe ? MS_X86 : SYSV_X86;
}

/** @brief The number of the whole register @p r is a part of, or -1 */
int gpr(int r) {
	if (r >= R_al && r <= R_bl) return r - R_al;
	if (r >= R_ah && r <= R_bh) return r - R_ah;
	if (r >= R_spl && r <= R_dil) return r - R_spl + R_sp;
	return r >= 0 && r < GPRS ? r : -1;
}

/** @brief The number of an XMM register, or -1 */
int xmm(const op_t& x) {
	if (x.type != o_reg) return -1;
	const int r = x.reg - R_xmm0;
	return r >= 0 && r < VECTORS ? r : -1;
}

/** @brief The register that gets the return address if @p ea is a function that
 * does nothing else, or -1. 32-bit code can't refer to data otherwise */
int thunk_register(ea_t ea) {
	insn_t first, second;
	if (decode_insn(&first, ea) <= 0 || first.itype != NN_mov ||
		first.Op1.type != o_reg || first.Op2.type != o_phrase ||
		x86_base_reg(first, first.Op2) != R_sp ||
		x86_index_reg(first, first.Op2) != R_none ||
		decode_insn(&second, ea + first.size) <= 0 || second.itype != NN_retn)
		return -1;
	return gpr(first.Op1.reg);
}

class x86_tracer_t : public tracer_t {
public:
	using tracer_t::tracer_t;

	/** @brief Whether a function that returns its first argument may do it for
	 * an object. In 32-bit System V code it removes the address from the stack
	 * then, and in Windows code `this` is in a register the address never is */
	bool may_return_object() const {
		if (psz_ == 8) return true;
		return pops_address_ && abi().args.empty();
	}

private:
	const int psz_ = ptr_size();
	const uchar ptr_type_ = psz_ == 8 ? dt_qword : dt_dword;
	bool pops_address_ = false;	 /**< `retn 4` */
	bool checks_cookie_ = false; /**< The next call checks the stack cookie */

	void enter() override;
	void step() override;
	bool step_sse();
	void call(const op_t& target, bool is_jump);
	bool call_helper(ea_t to);
	void check_args();
	void add_accesses();

	/** @brief The address a memory operand refers to */
	value_t address(const op_t& x) const {
		if (x86_index_reg(insn_, x) != R_none) return {};
		if (x.type == o_mem) return constant(x.addr);
		const int base = gpr(x86_base_reg(insn_, x));
		if (base < 0) return {};
		return shifted(
			st_.regs[base], x.type == o_displ ? as_signed(x.addr) : 0);
	}

	/** @brief The value of an operand with the size of a pointer */
	value_t value(const op_t& x) const {
		switch (x.type) {
		case o_reg: {
			if (const int r = xmm(x); r >= 0) return st_.vectors[r].lanes[0];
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

	/** @brief The first @p size bytes of an operand */
	vector_t vector(const op_t& x, int size) const {
		if (x.type != o_reg) return load_vector(address(x), size);
		vector_t out;
		if (const int r = xmm(x); r < 0) out.lanes[0] = value(x);
		else
			std::copy_n(st_.vectors[r].lanes, size / psz_, out.lanes);
		return out;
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
			if (const int r = xmm(x); r >= 0) st_.vectors[r] = {};
			else if (x.type == o_reg)
				set(x, {});
			else if (x.type == o_phrase || x.type == o_displ) {
				const value_t a = address(x);
				if (a.kind == value_t::STACK) st_.stack.erase(a.off);
			}
		}
	}
};

void x86_tracer_t::enter() {
	ea_t id = 0;
	for (const int r : abi().args)
		st_.regs[r] = { value_t::ARG, id++, 0 };
	if (psz_ == 8) return;

	constexpr int MAX_ARGS = 8;
	for (int i = 1; i <= MAX_ARGS; i++) // after the return address
		st_.stack[i * psz_] = { value_t::ARG, id++, 0 };
}

/** @brief Sets uses_args when the value of an argument is needed. Copying one
 * to another place isn't a use */
void x86_tracer_t::check_args() {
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
		const bool used = (feature & USES[i]) != 0 && !(copy && i == 1);
		if (x.type == o_reg) {
			if (used && xmm(x) < 0 && is_arg(value(x))) out_.uses_args = true;
		} else if ((x.type == o_phrase || x.type == o_displ) &&
				   insn_.itype != NN_lea) {
			const value_t at = address(x);
			// 32-bit code has them on the stack
			if (is_arg(at) ||
				(used && at.kind == value_t::STACK && is_arg(load(at))))
				out_.uses_args = true;
		}
	}
}

void x86_tracer_t::add_accesses() {
	if (insn_.itype == NN_lea || insn_.itype == NN_nop ||
		(insn_.itype == NN_mov && value(insn_.Op2).kind == value_t::CONST))
		return;

	for (const op_t& x : insn_.ops) {
		if (x.type != o_phrase && x.type != o_displ) continue;
		// IDA has only the size of SSE operands. The names tell the rest, such
		// as `addss` and `vaddsd`
		op_dtype_t type = x.dtype;
		const qstring name = insn_.get_canon_mnem(PH);
		if (name.find("cvtsi") == qstring::npos) { // from integers
			if (name.ends_with("ss")) type = dt_float;
			if (name.ends_with("sd")) type = dt_double;
		}

		add_access(address(x), type);
	}
}

/** @brief Handles what the compiler calls for its own needs
 * @return false for other functions */
bool x86_tracer_t::call_helper(ea_t to) {
	// MSVC checks the stack cookie just before returning, and the function that
	// does it keeps the result in rax
	if (checks_cookie_) {
		checks_cookie_ = false;
		return true;
	}
	if (to == BADADDR) return false;

	if (psz_ == 4) {
		const ea_t next = insn_.ea + insn_.size;
		if (to == next) { // to pop the address
			st_.stack[st_.regs[R_sp].off - psz_] = constant(next);
			return true;
		}
		if (const int r = thunk_register(to); r >= 0) {
			st_.regs[r] = constant(next);
			return true;
		}
		qstring name;
		get_name(&name, to);
		if (name.find("EH_prolog") != qstring::npos) { // makes the frame
			st_.regs[R_bp] = { value_t::STACK, 0, -psz_ };
			st_.regs[R_ax] = {};
			return true;
		}
	}
	return keeps_registers(to);
}

void x86_tracer_t::call(const op_t& target, bool is_jump) {
	ea_t to = BADADDR;
	if (target.type == o_near || target.type == o_far || target.type == o_mem)
		to = target.addr; // of o_mem, the import table entry
	if (call_helper(to)) return;

	event_t e{ event_t::CALL, insn_.ea, to, {} };
	const std::vector<int>& args = abi().args;
	if (psz_ == 8) {
		for (size_t i = 0; i < qnumber(e.args); i++)
			e.args[i] = st_.regs[args[i]];
	} else {
		// the return address is still there if this is a jump
		for (size_t i = 0; i < qnumber(e.args); i++)
			e.args[i] = load(shifted(st_.regs[R_sp], (i + is_jump) * psz_));
	}
	e.object = args.empty() ? e.args[0] : st_.regs[args[0]];
	out_.events.push_back(e);

	for (const int r : abi().volatiles)
		st_.regs[r] = {};
	for (int i = 0; i < abi().volatile_vectors; i++)
		st_.vectors[i] = {};
	st_.regs[R_ax] = { value_t::RESULT, insn_.ea, 0 };
	if (is_jump) add_return(st_.regs[R_ax], true);
}

/** @brief The SSE instructions that move pointers */
bool x86_tracer_t::step_sse() {
	const op_t &a = insn_.Op1, &b = insn_.Op2;
	const bool vex = insn_.Op3.type != o_void && insn_.itype != NN_pinsrq &&
					 insn_.itype != NN_pinsrd;
	const op_t& last = vex ? insn_.Op3 : b;
	const int dst = xmm(a), src = xmm(b);
	vector_t* const d = dst >= 0 ? &st_.vectors[dst] : nullptr;
	const int half = 8 / psz_; // lanes

	/** Puts a vector into the first operand, the rest of a register is zero */
	auto move = [&](int size) {
		vector_t v = vector(b, size);
		if (d != nullptr) {
			for (int i = size / psz_; i < 2 * half; i++)
				v.lanes[i] = constant(0);
			*d = v;
		} else if (a.type == o_reg)
			set(a, v.lanes[0]);
		else
			store_vector(address(a), v, size);
	};
	/** The low half of one register, and what is given as the high one */
	auto join = [&](const vector_t& high) {
		vector_t v = vex && src >= 0 ? st_.vectors[src] : *d;
		std::copy_n(high.lanes, half, v.lanes + half);
		*d = v;
	};

	switch (insn_.itype) {
	case NN_movd:
	case NN_vmovd:
		if (psz_ == 8) return false;
		move(4);
		return true;
	case NN_movq:
	case NN_vmovq: move(8); return true;
	case NN_movsd: // the other two forms keep a part of the register
		if (psz_ == 8 || (a.type == o_reg && b.type == o_reg)) return false;
		move(8);
		return true;

	case NN_movhps:
	case NN_movhpd:
	case NN_vmovhps:
		if (d != nullptr) join(vector(last, 8));
		else if (src >= 0) {
			vector_t high;
			std::copy_n(st_.vectors[src].lanes + half, half, high.lanes);
			store_vector(address(a), high, 8);
		}
		return true;

	case NN_punpcklqdq:
	case NN_movlhps:
	case NN_unpcklpd:
	case NN_vpunpcklqdq:
	case NN_vmovlhps:
		if (d != nullptr) join(vector(last, 8));
		return true;

	case NN_punpckldq:
	case NN_unpcklps:
		if (psz_ == 8 || d == nullptr) return false;
		{
			const vector_t v = vector(b, 8);
			*d = { { d->lanes[0], v.lanes[0], d->lanes[1], v.lanes[1] } };
		}
		return true;

	case NN_pinsrd:
	case NN_pinsrq:
		if (d == nullptr || (insn_.itype == NN_pinsrd) != (psz_ == 4))
			return false;
		d->lanes[insn_.Op3.value & (2 * half - 1)] = value(b);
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
		if (dst < 0 && src < 0) return false; // 256 bits
		move(vector_t::SIZE);
		return true;

	default: return false;
	}
}

void x86_tracer_t::step() {
	const op_t &a = insn_.Op1, &b = insn_.Op2;
	const bool is_ptr = a.dtype == ptr_type_;
	value_t& sp = st_.regs[R_sp];
	sp = stack_pointer();

	check_args();
	add_accesses();
	switch (insn_.itype) {
	case NN_call:
	case NN_callfi:
	case NN_callni: call(a, false); return;

	case NN_jmp:
	case NN_jmpfi:
	case NN_jmpni:
		// a call at the end of the function
		if (a.type == o_mem
				? is_extern(a.addr) || is_extern(read_ptr(a.addr))
				: (a.type == o_near || a.type == o_far) && leaves_to(a.addr))
			call(a, true);
		return;

	case NN_retn:
	case NN_retf:
		pops_address_ |= a.type == o_imm && a.value == uval_t(psz_);
		add_return(st_.regs[R_ax]);
		return;

	case NN_mov:
		if (a.type == o_reg) {
			value_t v = is_ptr || a.dtype == dt_dword ? value(b) : value_t{};
			if (!is_ptr && v.kind != value_t::CONST) v = {};
			set(a, v);
		} else if (is_ptr)
			store(address(a), value(b));
		else
			clobber();
		return;

	case NN_lea: set(a, is_ptr ? address(b) : value_t{}); return;

	case NN_add:
	case NN_sub:
		if (!is_ptr || a.type != o_reg || b.type != o_imm) break;
		set(a, shifted(value(a), insn_.itype == NN_add ? as_signed(b.value)
													   : -as_signed(b.value)));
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

	case NN_push: store(shifted(sp, -psz_), value(a)); return;
	case NN_pop:
		if (a.type == o_reg) set(a, load(sp));
		return;
	case NN_leave: st_.regs[R_bp] = load(st_.regs[R_bp]); return;
	}
	if (!step_sse()) clobber();
}

} // namespace

trace_t trace_x86(func_t* f, const std::vector<ea_t>& vtables) {
	x86_tracer_t tracer(f, vtables);
	trace_t t = tracer.run();
	t.returns_object = t.returns_this() && tracer.may_return_object();
	return t;
}

} // namespace classic
