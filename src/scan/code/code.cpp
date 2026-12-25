#include "code.hpp"
#include "db/read.hpp"
#include "db/segments.hpp"
#include <xref.hpp>

namespace classic {

namespace {

/** @brief The start of the function with @p ea, or BADADDR */
ea_t function_at(ea_t ea) {
	const func_t* f = get_func(ea);
	return f == nullptr ? BADADDR : f->start_ea;
}

/** @brief Calls @p use with every function that refers to the data at @p ea,
 * directly or through the GOT */
template <class F> void for_users(ea_t ea, const F& use, bool direct = true) {
	xrefblk_t xb;
	for (bool ok = xb.first_to(ea, XREF_DATA); ok; ok = xb.next_to()) {
		if (is_code(get_flags(xb.from))) {
			if (const ea_t f = function_at(xb.from); f != BADADDR) use(f);
		} else if (const segment_t* s = getseg(xb.from);
			direct && s != nullptr && is_loader_table(s))
			for_users(xb.from, use, false);
	}
}

} // namespace

code_t::code_t(const class_list_t& list) {
	const int psz = ptr_size();
	for (const class_t& c : list.classes) {
		for (const vtable_t& vt : c.vtables) {
			vtables_.emplace(vt.ea, owner_t{ &c, vt.offset });
			for (size_t i = 0; i < vt.slots; i++)
				slots_.emplace(read_ptr(vt.ea + i * psz), &c);
		}
	}
	for (const auto& [ea, owner] : vtables_)
		vtable_eas_.push_back(ea);

	for (const ea_t ea : vtable_eas_) {
		auto use = [&](ea_t f) { trace(f); };
		for_users(ea, use);
		// Itanium code may refer to the symbol, which starts before
		constexpr int MAX_HEADER = 8;
		for (int i = 2; i <= MAX_HEADER; i++) {
			const ea_t start = ea - i * psz;
			if (vtables_.count(start) != 0) break;
			for_users(start, use);
		}
	}

	for (const auto& [ea, t] : traces_)
		add_candidate(ea);
	trace_callers();
}

bool code_t::is_primary(ea_t ea) const {
	const sval_t offset = vtables_.at(ea).offset;
	return offset == 0 || offset == UNKNOWN_OFFSET;
}

ea_t code_t::resolve(ea_t function) const {
	if (func_t* f = get_func(function); f != nullptr && f->start_ea == function)
		if (const ea_t to = thunk_target(f); to != BADADDR) function = to;

	const auto it = forwards_.find(function);
	return it == forwards_.end() ? function : it->second;
}

std::vector<const class_t*> code_t::slot_owners(ea_t ea) const {
	std::vector<const class_t*> out;
	const auto [first, last] = slots_.equal_range(ea);

	for (auto it = first; it != last; it++) {
		out.push_back(it->second);
	}

	return out;
}

void code_t::trace(ea_t function) {
	const auto [it, is_new] = traces_.try_emplace(function);
	if (is_new) it->second = trace_function(get_func(function), vtable_eas_);
}

void code_t::add_candidate(ea_t function) {
	const trace_t& t = traces_.at(function);
	candidate_t c;
	c.trace = &t;

	for (size_t i = 0; i < t.events.size(); i++) {
		const event_t& e = t.events[i];
		if (e.kind != event_t::STORE || !e.object.is_this() ||
			!is_primary(e.target))
			continue;

		if (c.classes.empty()) c.first_store = i;
		c.last_store = i;

		const class_t* cls = class_of(e.target);
		if (c.classes.empty() || c.classes.back() != cls)
			c.classes.push_back(cls);
	}

	if (!c.classes.empty()) candidates_.emplace(function, std::move(c));
}

/**
 * Itanium compilers make two constructors, for whole objects and for bases, and
 * the first often only calls the second. A function that returns an object
 * looks the same, but returns its address too
 */
bool code_t::forwards_to(ea_t function, ea_t candidate) const {
	const trace_t& t = traces_.at(function);
	return inf_get_filetype() != f_PE && t.events.size() == 1 &&
		   t.events[0].kind == event_t::CALL && t.events[0].object.is_this() &&
		   resolve(t.events[0].target) == candidate && !t.returns_this;
}

void code_t::add_callers(ea_t function, bool only_virtual) {
	xrefblk_t xb;
	for (bool ok = xb.first_to(function, XREF_ALL); ok; ok = xb.next_to()) {
		const ea_t f = function_at(xb.from);
		if (f == BADADDR || f == function) continue;

		if (!only_virtual || slots_.count(f) != 0) trace(f);
		if ((get_func(f)->flags & FUNC_THUNK) != 0)
			add_callers(f, only_virtual);
	}
}

void code_t::trace_callers() {
	struct call_t {
		ea_t to, candidate;
	};
	std::vector<call_t> pending;
	for (const auto& [ea, c] : candidates_)
		pending.push_back({ ea, ea });

	while (!pending.empty()) {
		const call_t call = pending.back();
		pending.pop_back();

		xrefblk_t xb;
		for (bool ok = xb.first_to(call.to, XREF_FAR); ok; ok = xb.next_to()) {
			const ea_t f = function_at(xb.from);
			if (!xb.iscode || f == BADADDR || f == call.to) continue;
			if ((get_func(f)->flags & FUNC_THUNK) != 0) {
				pending.push_back({ f, call.candidate });
				continue;
			}
			trace(f);
			if (candidates_.count(f) == 0 && forwards_.count(f) == 0 &&
				forwards_to(f, call.candidate)) {
				forwards_.emplace(f, call.candidate);
				candidates_.at(call.candidate).forwarders.push_back(f);
				pending.push_back({ f, call.candidate });
			}
		}
	}
}

} // namespace classic
