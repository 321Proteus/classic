/**
 * @file trace_arm.cpp
 * @brief The tracer for ARM, 32-bit and 64-bit
 */
#include "tracer.hpp"
#include "classic/db/segments.hpp"
#include <allins.hpp>
#include <segregs.hpp>

namespace classic {

namespace {

// How IDA describes ARM code. The SDK doesn't say, so this is from what the
// disassembly shows

/** @brief Numbers of registers. The W ones are the X ones with another type */
enum reg_t {
	REG_SP = 13,
	REG_PC = 15,
	REG_THUMB = 20, /**< Not a register: the mode of the code */
	REG_X0 = 129,
	REG_X30 = 159,
	REG_XZR = 160,
	REG_SP64 = 161,
	REG_V0 = 163,
	REG_V31 = 194,
};

/** @brief The fields of insn_t::auxpref */
enum aux_t : uint32 {
	AUX_DOWN = 0x10, /**< LDM and STM: to lower addresses */
	AUX_PRE = 0x20,	 /**< `[X0,#8]!` */
	AUX_POST = 0x80, /**< `[X0],#8`; LDM and STM: from the address itself */
};

constexpr optype_t o_shifted_reg = o_idpspec0;
constexpr optype_t o_reg_list = o_idpspec1; /**< A bit for each in specval */

constexpr uchar COND_ALWAYS = 14; /**< Of insn_t::segpref */
constexpr char SIZE_D = 4;		  /**< Of vector elements, in specflag1 */

constexpr int SP64 = 31; /**< Where the state has it */

bool is_vector(const op_t& x) {
	return x.type == o_reg && x.reg >= REG_V0 && x.reg <= REG_V31;
}

bool is_memory(const op_t& x) {
	return x.type == o_mem || x.type == o_phrase || x.type == o_displ;
}

int size_of(const op_t& x) { return int(get_dtype_size(x.dtype)); }

class arm_tracer_t : public tracer_t {
public:
	using tracer_t::tracer_t;

private:
	const int psz_ = ptr_size();
	const bool is_64_ = psz_ == 8;
	const uchar ptr_type_ = is_64_ ? dt_qword : dt_dword;
	const int sp_ = is_64_ ? SP64 : int(REG_SP);

	void enter() override;
	void step() override;
	void follow();
	bool step_vector();
	void call(const op_t& target, bool is_jump);
	void transfer(bool is_load, int count);
	void transfer_list(bool is_load);
	void check_args();
	void add_accesses();

	/** @brief The index of a register in the state, or -1 */
	int gpr(int r) const {
		if (r == REG_SP64) return SP64;
		if (is_64_) return r >= REG_X0 && r <= REG_X30 ? r - REG_X0 : -1;
		return r >= 0 && r < REG_PC ? r : -1;
	}

	value_t reg(int r) const {
		if (r == REG_XZR) return constant(0);
		if (!is_64_ && r == REG_PC) {
			const bool thumb = get_sreg(insn_.ea, REG_THUMB) == 1;
			return constant(insn_.ea + (thumb ? 4 : 8));
		}
		const int i = gpr(r);
		return i >= 0 ? st_.regs[i] : value_t{};
	}

	void set(const op_t& x, const value_t& v) {
		if (is_vector(x)) st_.vectors[x.reg - REG_V0] = {};
		else if (const int i = gpr(x.reg); i >= 0)
			st_.regs[i] = v;
	}

	/** @brief The value of a register or a number */
	value_t value(const op_t& x) const {
		if (x.type == o_reg && !is_vector(x)) return reg(x.reg);
		if (x.type == o_imm) return constant(x.value << x.specval);
		return {};
	}

	/** @brief The sum of two values, if one of them is a number */
	static value_t sum(const value_t& a, const value_t& b) {
		if (b.kind == value_t::CONST) return shifted(a, as_signed(b.off));
		if (a.kind == value_t::CONST) return shifted(b, as_signed(a.off));
		return {};
	}

	/** @brief The address a memory operand refers to */
	value_t address(const op_t& x) const {
		if (x.type == o_mem) return constant(x.addr);
		if ((insn_.auxpref & AUX_POST) != 0) return reg(x.reg);
		if (x.type == o_displ) return shifted(reg(x.reg), as_signed(x.addr));
		const bool is_plain = x.specflag2 == 0 && x.value == 0;
		const int index = uchar(x.specflag1);
		return is_plain ? sum(reg(x.reg), reg(index)) : value_t{};
	}

	/** @brief The element of a vector register `x` is, such as V0.D[1] */
	value_t* element(const op_t& x) {
		if (!is_vector(x) || x.specflag1 != SIZE_D || x.specflag3 == 0)
			return nullptr;
		return &st_.vectors[x.reg - REG_V0].lanes[x.specflag3 - 1];
	}

	/** @brief Forgets what the instruction changes */
	void clobber() {
		const uint32 feature = insn_.get_canon_feature(PH);
		static const uint32 CHANGES[] = { CF_CHG1, CF_CHG2, CF_CHG3 };
		for (int i = 0; i < 3; i++) {
			const op_t& x = insn_.ops[i];
			if (x.type == o_reg_list && insn_.itype != ARM_stm &&
				insn_.itype != ARM_push) {
				for (int r = 0; r < REG_PC; r++)
					if ((x.specval >> r & 1) != 0) st_.regs[r] = {};
			} else if ((feature & CHANGES[i]) == 0)
				continue;
			else if (x.type == o_reg)
				set(x, {});
			else if (is_memory(x)) {
				const value_t a = address(x);
				if (a.kind == value_t::STACK) st_.stack.erase(a.off);
			}
		}
	}
};

void arm_tracer_t::enter() {
	// X8 has the address for an object to return, so it isn't mistaken for
	// `this`
	const int args = is_64_ ? 8 : 4;
	for (int i = 0; i < args; i++)
		st_.regs[i] = { value_t::ARG, ea_t(i), 0 };
}

/** @brief Sets uses_args when the value of an argument is needed. Copying one
 * to another place isn't a use */
void arm_tracer_t::check_args() {
	if (out_.uses_args || insn_.itype == ARM_push || insn_.itype == ARM_stm)
		return;
	auto is_arg = [&](int r) {
		const value_t v = reg(r);
		return v.kind == value_t::ARG && v.id != 0;
	};

	bool is_copy = insn_.itype == ARM_mov;
	for (const op_t& x : insn_.ops)
		is_copy |= is_memory(x) && address(x).kind == value_t::STACK;

	const uint32 feature = insn_.get_canon_feature(PH);
	static const uint32 USES[] = { CF_USE1, CF_USE2, CF_USE3 };
	for (int i = 0; i < 3; i++) {
		const op_t& x = insn_.ops[i];
		const bool is_reg = x.type == o_reg || x.type == o_shifted_reg;
		if (is_reg ? (feature & USES[i]) != 0 && !is_copy && is_arg(x.reg)
				   : (x.type == o_phrase || x.type == o_displ) && is_arg(x.reg))
			out_.uses_args = true;
	}
}

void arm_tracer_t::add_accesses() {
	if (insn_.itype == ARM_prfm) return;
	const bool is_store = insn_.itype == ARM_str || insn_.itype == ARM_stur ||
						  insn_.itype == ARM_stp;
	for (int i = 0; i < UA_MAXOP; i++) {
		const op_t& x = insn_.ops[i];
		if (x.type != o_phrase && x.type != o_displ) continue;

		// floating point registers may have integers too
		op_dtype_t type = x.dtype;
		if (type == dt_float) type = dt_dword;
		if (type == dt_double) type = dt_qword;

		const int count = i == 2 ? 2 : 1; // registers before the address
		for (int n = 0; n < count; n++)
			if (!is_store || value(insn_.ops[n]).kind != value_t::CONST)
				add_access(shifted(address(x), n * size_of(x)), type);
	}
}

void arm_tracer_t::call(const op_t& target, bool is_jump) {
	ea_t to = BADADDR;
	if (target.type == o_near || target.type == o_far) to = target.addr;
	else if (const value_t v = value(target); v.kind == value_t::CONST)
		to = code_address(v.off);
	if (to != BADADDR && keeps_registers(to)) return;

	event_t e{ event_t::CALL, insn_.ea, to, st_.regs[0] };
	std::copy_n(st_.regs, qnumber(e.args), e.args);
	out_.events.push_back(e);

	const value_t result{ value_t::RESULT, insn_.ea, 0 };
	if (is_jump) add_return(result, true);
	if (is_jump && insn_.segpref != COND_ALWAYS) return;

	const int volatiles = is_64_ ? 19 : 4;
	std::fill_n(st_.regs, volatiles, value_t{});
	if (!is_64_) st_.regs[12] = {};
	st_.regs[is_64_ ? 30 : 14] = {};
	std::fill(std::begin(st_.vectors), std::end(st_.vectors), vector_t{});
	st_.regs[0] = result;
}

/** @brief Loads or stores @p count registers, next to each other in memory */
void arm_tracer_t::transfer(bool is_load, int count) {
	const op_t& memory = insn_.ops[count];
	const value_t from = address(memory);
	const int size = size_of(memory);

	// the address may be in a register that is loaded
	const bool is_literal = !is_64_ && memory.type == o_mem;
	vector_t loaded[2];
	for (int i = 0; i < count && is_load; i++)
		loaded[i] = is_literal && size == psz_
						? vector_t{ { constant(read_ptr(memory.addr)) } }
						: load_vector(shifted(from, i * size), size);

	for (int i = 0; i < count; i++) {
		const op_t& x = insn_.ops[i];
		const value_t at = shifted(from, i * size);
		if (is_load) {
			if (is_vector(x)) {
				if (size == psz_) loaded[i].lanes[1] = constant(0);
				st_.vectors[x.reg - REG_V0] = loaded[i];
			} else
				set(x, size == psz_ ? loaded[i].lanes[0] : value_t{});
		} else if (is_vector(x))
			store_vector(at, st_.vectors[x.reg - REG_V0], size);
		else if (size == psz_)
			store(at, value(x));
		else if (at.kind == value_t::STACK)
			st_.stack.erase(at.off);
	}

	if ((insn_.auxpref & (AUX_PRE | AUX_POST)) == 0) return;
	if (const int base = gpr(memory.reg); base >= 0 && base != sp_)
		st_.regs[base] = memory.type == o_displ
							 ? shifted(reg(memory.reg), as_signed(memory.addr))
							 : value_t{};
}

/** @brief LDM, STM, PUSH and POP */
void arm_tracer_t::transfer_list(bool is_load) {
	const bool is_stack = insn_.itype == ARM_push || insn_.itype == ARM_pop;
	const uval_t list = (is_stack ? insn_.Op1 : insn_.Op2).specval;
	int count = 0;
	for (int r = 0; r <= REG_PC; r++)
		count += list >> r & 1;

	const value_t base = is_stack ? st_.regs[sp_] : reg(insn_.Op1.reg);
	const bool down = is_stack ? !is_load : (insn_.auxpref & AUX_DOWN) != 0;
	const bool from_base = is_stack ? is_load : (insn_.auxpref & AUX_POST) != 0;
	value_t at = shifted(base, down ? -count * psz_ : 0);
	if (from_base == down) at = shifted(at, psz_);

	for (int r = 0; r <= REG_PC; r++) {
		if ((list >> r & 1) == 0) continue;
		if (!is_load) store(at, reg(r));
		else if (r != REG_PC)
			st_.regs[r] = load(at);
		at = shifted(at, psz_);
	}
	// the operand doesn't say if the base changes, `!` is only in the text
	if (!is_stack && insn_.Op1.reg != REG_SP)
		if (const int r = gpr(insn_.Op1.reg); r >= 0) st_.regs[r] = {};
}

/** @brief The instructions that move pointers in vector registers */
bool arm_tracer_t::step_vector() {
	const op_t &a = insn_.Op1, &b = insn_.Op2;
	if (!is_64_) return false;
	value_t* const from = element(b);

	switch (insn_.itype) {
	case ARM_fmov:
		if (is_vector(a) == is_vector(b) || b.type != o_reg) return false;
		if (is_vector(b)) set(a, st_.vectors[b.reg - REG_V0].lanes[0]);
		else
			st_.vectors[a.reg - REG_V0] = { { value(b), constant(0) } };
		return true;

	case ARM_mov:
		if (!is_vector(a) || !is_vector(b)) return false;
		st_.vectors[a.reg - REG_V0] = st_.vectors[b.reg - REG_V0];
		return true;

	case ARM_dup: {
		if (!is_vector(a) || a.specflag1 != SIZE_D) return false;
		const value_t v = from != nullptr ? *from : value(b);
		st_.vectors[a.reg - REG_V0] = { { v, v } };
		return true;
	}
	case ARM_ins: {
		value_t* const to = element(a);
		if (to == nullptr) return false;
		*to = from != nullptr ? *from : value(b);
		return true;
	}
	case ARM_zip1: {
		if (!is_vector(a) || a.specflag1 != SIZE_D) return false;
		const value_t lo = st_.vectors[b.reg - REG_V0].lanes[0],
					  hi = st_.vectors[insn_.Op3.reg - REG_V0].lanes[0];
		st_.vectors[a.reg - REG_V0] = { { lo, hi } };
		return true;
	}
	default: return false;
	}
}

void arm_tracer_t::step() {
	st_.regs[sp_] = stack_pointer();
	check_args();
	add_accesses();

	const bool is_return = is_ret_insn(insn_);
	const bool is_call = has_insn_feature(insn_.itype, CF_CALL);
	const bool is_store =
		(insn_.get_canon_feature(PH) & (CF_CHG1 | CF_JUMP)) == 0;
	// 32-bit instructions may depend on a condition: what they change is
	// unknown then
	if (insn_.segpref != COND_ALWAYS && !is_return && !is_call && !is_store &&
		insn_.itype != ARM_b) {
		clobber();
		return;
	}
	if (!is_return) {
		follow();
		return;
	}
	if (insn_.segpref == COND_ALWAYS && insn_.itype == ARM_pop)
		transfer_list(true);
	add_return(st_.regs[0]);
}

void arm_tracer_t::follow() {
	const op_t &a = insn_.Op1, &b = insn_.Op2, &c = insn_.Op3;
	const bool is_ptr = a.dtype == ptr_type_;

	switch (insn_.itype) {
	case ARM_bl:
	case ARM_blr:
	case ARM_blx1:
	case ARM_blx2: call(a, false); return;

	case ARM_b:	   // a call at the end of the function
		if (a.type == o_near && leaves_to(a.addr)) call(a, true);
		return;

	case ARM_pac:  // signed pointers are the same here
	case ARM_aut:
	case ARM_xpac: return;

	case ARM_mov:
	case ARM_movl:
	case ARM_adr:
	case ARM_adrl:
	case ARM_adrp: {
		if (step_vector()) return;
		const value_t v = value(b);
		set(a, is_ptr || v.kind == value_t::CONST ? v : value_t{});
		return;
	}
	case ARM_movt:
	case ARM_movk: {
		const int shift = insn_.itype == ARM_movt ? 16 : int(b.specval);
		const value_t v = value(a);
		set(a, v.kind == value_t::CONST
				   ? constant((v.off & ~(uval_t(0xFFFF) << shift)) |
							  (b.value & 0xFFFF) << shift)
				   : value_t{});
		return;
	}

	case ARM_add:
	case ARM_sub: {
		const value_t x = value(c.type == o_void ? a : b);
		value_t y = value(c.type == o_void ? b : c);
		if (!is_ptr || a.type != o_reg || is_vector(a)) break;
		if (insn_.itype == ARM_sub)
			y = y.kind == value_t::CONST ? constant(-y.off) : value_t{};
		set(a, sum(x, y));
		return;
	}

	case ARM_ldr:
	case ARM_ldur: transfer(true, 1); return;
	case ARM_str:
	case ARM_stur: transfer(false, 1); return;
	case ARM_ldp:
	case ARM_ldnp:
	case ARM_ldrd: transfer(true, 2); return;
	case ARM_stp:
	case ARM_stnp:
	case ARM_strd: transfer(false, 2); return;

	case ARM_ldm:
	case ARM_pop:  transfer_list(true); return;
	case ARM_stm:
	case ARM_push: transfer_list(false); return;

	case ARM_vmov: // two registers may get a value, the third has it
		if (gpr(a.reg) >= 0 && a.type == o_reg) set(a, {});
		if (gpr(a.reg) >= 0 && c.type != o_void) set(b, {});
		return;
	}
	if (!step_vector()) clobber();
}

} // namespace

trace_t trace_arm(func_t* f, const std::vector<ea_t>& vtables) {
	return arm_tracer_t(f, vtables).run();
}

} // namespace classic
