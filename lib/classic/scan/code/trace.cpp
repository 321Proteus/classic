/**
 * @file trace.cpp
 * @brief The part of the tracer that is the same for all processors
 */
#include "tracer.hpp"
#include "classic/db/segments.hpp"
#include <frame.hpp>
#include <gdl.hpp>
#include <memory>
#include <name.hpp>

namespace classic {

bool trace_t::returns_this() const {
	bool found = false;
	for (const return_t& r : returns) {
		if (r.value.is_this()) found = true;
		else if (!r.from_tail_call)
			return false;
	}
	return found;
}

bool trace_t::always_returns_this() const {
	return !returns.empty() &&
		   std::all_of(returns.begin(), returns.end(),
			   [](const return_t& r) { return r.value.is_this(); });
}

void state_t::join(const state_t& o) {
	for (size_t i = 0; i < qnumber(regs); i++)
		if (regs[i] != o.regs[i]) regs[i] = {};
	for (size_t i = 0; i < qnumber(vectors); i++)
		if (vectors[i] != o.vectors[i]) vectors[i] = {};
	for (auto it = stack.begin(); it != stack.end();) {
		const auto other = o.stack.find(it->first);
		if (other == o.stack.end() || other->second != it->second)
			it = stack.erase(it);
		else
			++it;
	}
}

value_t tracer_t::load(const value_t& address) const {
	if (address.kind == value_t::STACK) {
		const auto it = st_.stack.find(address.off);
		return it == st_.stack.end() ? value_t{} : it->second;
	}
	if (address.kind != value_t::CONST || !is_loaded(address.off)) return {};

	// the GOT has the start of the symbol, just before the vtable
	constexpr ea_t MAX_HEADER = 64;
	const ea_t p = read_ptr(address.off);
	if (is_loader_table(getseg(address.off))) return constant(p);
	const auto vt = std::lower_bound(vtables_.begin(), vtables_.end(), p);
	return vt != vtables_.end() && *vt - p <= MAX_HEADER ? constant(p)
														 : value_t{};
}

vector_t tracer_t::load_vector(const value_t& address, int size) const {
	vector_t out;
	for (int i = 0; i < size / ptr_size(); i++)
		out.lanes[i] = load(shifted(address, i * ptr_size()));
	return out;
}

void tracer_t::store(const value_t& address, const value_t& v) {
	if (address.kind == value_t::UNKNOWN) return;
	if (is_vtable(v))
		out_.events.push_back(
			{ event_t::STORE, insn_.ea, ea_t(v.off), address });
	if (address.kind == value_t::STACK) st_.stack[address.off] = v;
	if (address.kind == value_t::ARG && address.id == 0 &&
		v.kind != value_t::CONST)
		out_.stores.push_back({ address.off, v });
}

void tracer_t::store_vector(
	const value_t& address, const vector_t& v, int size) {
	for (int i = 0; i < size / ptr_size(); i++)
		store(shifted(address, i * ptr_size()), v.lanes[i]);
}

value_t tracer_t::stack_pointer() const {
#if IDA_SDK_VERSION >= 940
	const sval_t off = get_func_spd(func_->start_ea, insn_.ea);
#else
	const sval_t off = get_spd(func_, insn_.ea);
#endif
	return { value_t::STACK, 0, off };
}

bool tracer_t::leaves_to(ea_t to) const { return get_func(to) != func_; }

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

	std::vector<std::unique_ptr<state_t>> before(fc.size());
	std::vector<bool> done(fc.size());

	enter();
	before[0] = std::make_unique<state_t>(std::move(st_));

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
				before[to] = std::make_unique<state_t>(st_);
		}
	}

	return std::move(out_);
}

bool keeps_registers(ea_t ea) {
	static const char* const HELPERS[] = { "chkstk", "alloca_probe",
		"EH_epilog", "security_check_cookie" };
	qstring name;
	if (get_name(&name, ea) <= 0) return false;
	return std::any_of(std::begin(HELPERS), std::end(HELPERS),
		[&](const char* h) { return name.find(h) != qstring::npos; });
}

bool can_trace() { return PH.id == PLFM_386 || PH.id == PLFM_ARM; }

trace_t trace_function(func_t* f, const std::vector<ea_t>& vtables) {
	return PH.id == PLFM_ARM ? trace_arm(f, vtables) : trace_x86(f, vtables);
}

} // namespace classic
