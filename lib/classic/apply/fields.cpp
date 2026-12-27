#include "fields.hpp"
#include "classic/db/read.hpp"
#include "classic/scan/code/trace.hpp"
#include "classic/scan/sources.hpp"
#include "methods/virtual_methods.hpp"
#include <algorithm>
#include <funcs.hpp>
#include <set>

namespace classic {

namespace {

/** @brief What the code does with the objects of a class */
struct usage_t {
	/** By offset and size, whether it is a floating point number */
	std::map<std::pair<asize_t, asize_t>, bool> accesses;
	std::set<std::pair<ea_t, sval_t>> visited; /**< Functions and offsets */
};

class collector_t {
public:
	const trace_t& trace(func_t* f) {
		const auto [it, is_new] = traces_.try_emplace(f->start_ea);
		if (is_new) it->second = trace_function(f, {});
		return it->second;
	}

	/** @brief Adds what a function does with an object, and what those it calls
	 * do
	 * @param offset in the object, of what the first argument points to */
	void add(usage_t& usage, ea_t function, sval_t offset, int depth = 0);

private:
	std::map<ea_t, trace_t> traces_;
};

void collector_t::add(usage_t& usage, ea_t function, sval_t offset, int depth) {
	constexpr int MAX_DEPTH = 3;
	func_t* f = get_func(function);
	if (f == nullptr || f->start_ea != function || (f->flags & FUNC_LIB) != 0 ||
		!usage.visited.emplace(function, offset).second)
		return;

	const trace_t& t = trace(f);
	for (const access_t& a : t.accesses) {
		const sval_t at = offset + a.offset;
		const asize_t size = get_dtype_size(a.type);
		const bool is_float = a.type == dt_float || a.type == dt_double;

		// a larger one copies several fields, and so does an unaligned one
		if (at < 0 || size == 0 || size > 8 || at % size != 0) continue;
		usage.accesses[{ asize_t(at), size }] |= is_float;
	}

	if (depth == MAX_DEPTH) return;

	for (const event_t& e : t.events) {
		if (e.kind == event_t::CALL && e.object.kind == value_t::ARG &&
			e.object.id == 0)
			add(usage, e.target, offset + e.object.off, depth + 1);
	}
}

tinfo_t field_type(asize_t size, bool is_float) {
	if (is_float)
		return tinfo_t(BT_FLOAT | (size == 4 ? BTMT_FLOAT : BTMT_DOUBLE));
	switch (size) {
	case 1:	 return tinfo_t(BT_UNK_BYTE);
	case 2:	 return tinfo_t(BT_UNK_WORD);
	case 4:	 return tinfo_t(BT_UNK_DWORD);
	default: return tinfo_t(BT_UNK_QWORD);
	}
}

/** @brief The accesses that don't overlap others */
fields_t fields_of(const usage_t& usage) {
	fields_t out;
	asize_t end = 0;

	for (auto it = usage.accesses.begin(); it != usage.accesses.end(); it++) {
		const auto [offset, size] = it->first;
		const auto next = std::next(it);

		// 32-bit code only moves a pair of fields, or a half of one, like this
		const bool is_clear = it->second || size <= asize_t(ptr_size());
		if (is_clear && offset >= end &&
			(next == usage.accesses.end() ||
				next->first.first >= offset + size))
			out.emplace(offset, field_type(size, it->second));

		end = std::max(end, offset + size);
	}

	return out;
}

} // namespace

std::map<const class_t*, fields_t> find_fields(
	const class_list_t& list, const vtable_tree_t& vtables) {
	if (!can_trace()) return {};

	collector_t collector;
	std::map<const class_t*, usage_t> usages;
	std::set<ea_t> special;

	for (const class_t& c : list.classes) {
		for (const method_t& m : c.methods) {
			if (m.kind == method_kind_t::METHOD) continue;

			special.insert(m.ea);
			if (!m.shared && (m.sure || !m.from_code))
				collector.add(usages[&c], m.ea, 0);
		}
	}

	for (const auto& [ea, m] : find_virtual_methods(vtables, is_msvc(list))) {
		func_t* f = get_func(ea);
		if (m.is_thunk || f == nullptr || special.count(ea) != 0) continue;
		// the first argument may be the address for an object it returns
		const trace_t& t = collector.trace(f);
		if (t.returns_object || (is_arm32() && t.returns_this())) continue;
		collector.add(
			usages[m.node->cls], ea, m.gets_object ? 0 : m.node->offset);
	}

	std::map<const class_t*, fields_t> out;
	for (const auto& [c, usage] : usages)
		// where the fields of virtual bases are depends on the whole object
		if (!list.has_virtual_bases(*c)) out.emplace(c, fields_of(usage));
	return out;
}

} // namespace classic
