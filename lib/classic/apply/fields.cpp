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
	/** The classes of the objects that pointers are set to, null if unknown */
	std::map<asize_t, std::set<const class_t*>> pointers;
	/** The classes constructed at each offset: of an object, and its bases */
	std::map<asize_t, std::set<const class_t*>> objects;
	std::set<std::pair<ea_t, sval_t>> visited; /**< Functions and offsets */
};

/** @brief Whether @p m is sure to be a constructor or destructor of its class,
 * and of no other */
bool is_special(const method_t& m) {
	return m.kind != method_kind_t::METHOD && !m.shared &&
		   (m.sure || !m.from_code);
}

class collector_t {
public:
	explicit collector_t(const class_list_t& list);

	const trace_t& trace(func_t* f) {
		const auto [it, is_new] = traces_.try_emplace(f->start_ea);
		if (is_new) it->second = trace_function(f, vtable_eas_);
		return it->second;
	}

	/** @brief Adds what a function does with an object, and what those it calls
	 * do
	 * @param offset in the object, of what the first argument points to
	 * @param constructs whether it is a constructor, or one calls it */
	void add(usage_t& usage, ea_t function, sval_t offset, bool constructs,
		int depth = 0);

private:
	std::map<ea_t, const class_t*> vtables_; /**< Those of whole objects */
	std::vector<ea_t> vtable_eas_;
	std::map<ea_t, const class_t*> ctors_;
	std::map<ea_t, trace_t> traces_;

	/** @brief The class that the object of an event gets, or null */
	const class_t* constructed(const event_t& e) const {
		const auto& from = e.kind == event_t::STORE ? vtables_ : ctors_;
		const auto it = from.find(e.target);
		return it != from.end() ? it->second : nullptr;
	}
};

collector_t::collector_t(const class_list_t& list) {
	for (const class_t& c : list.classes) {
		for (const vtable_t& vt : c.vtables) {
			if (vt.offset == 0 && vt.kind == vtable_kind_t::OWN)
				vtables_.emplace(vt.ea, &c);
		}

		for (const method_t& m : c.methods) {
			if (m.kind == method_kind_t::CTOR && is_special(m))
				ctors_.emplace(m.ea, &c);
		}
	}

	for (const auto& [ea, c] : vtables_)
		vtable_eas_.push_back(ea);
}

void collector_t::add(
	usage_t& usage, ea_t function, sval_t offset, bool constructs, int depth) {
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

	std::map<ea_t, const class_t*> results; // by the call that returned them
	for (const event_t& e : t.events) {
		const class_t* c = constructed(e);
		if (c != nullptr && e.object.kind == value_t::RESULT &&
			e.object.off == 0) {
			results[e.object.id] = c;
			results[e.at] = c; // constructors may return the object
		}
		if (e.object.kind != value_t::ARG || e.object.id != 0) continue;

		const sval_t at = offset + e.object.off;
		if (constructs && c != nullptr && at > 0) usage.objects[at].insert(c);
		if (e.kind == event_t::CALL && depth < MAX_DEPTH)
			add(usage, e.target, at, constructs, depth + 1);
	}

	for (const store_t& s : t.stores) {
		const class_t* c = nullptr;
		if (s.value.kind == value_t::RESULT && s.value.off == 0)
			if (const auto it = results.find(s.value.id); it != results.end())
				c = it->second;
		usage.pointers[offset + s.offset].insert(c);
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

/** @brief The class in @p all that derives from the others, or null */
const class_t* most_derived(
	const class_list_t& list, const std::set<const class_t*>& all) {
	for (const class_t* c : all) {
		if (std::all_of(all.begin(), all.end(), [&](const class_t* other) {
				return c == other || list.derives_from(*c, *other);
			}))
			return c;
	}

	return nullptr;
}

/** @brief The accesses that don't overlap others, and the objects */
fields_t fields_of(const class_list_t& list, const usage_t& usage) {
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
			out.values.emplace(offset, field_type(size, it->second));

		end = std::max(end, offset + size);
	}

	for (const auto& [offset, classes] : usage.pointers) {
		if (classes.size() == 1 && *classes.begin() != nullptr)
			out.pointers.emplace(offset, *classes.begin());
	}

	for (const auto& [offset, classes] : usage.objects) {
		if (const class_t* c = most_derived(list, classes); c != nullptr)
			out.objects.emplace(offset, c);
	}

	return out;
}

} // namespace

std::map<const class_t*, fields_t> find_fields(
	const class_list_t& list, const vtable_tree_t& vtables) {
	if (!can_trace()) return {};

	collector_t collector(list);
	std::map<const class_t*, usage_t> usages;
	std::set<ea_t> special;

	for (const class_t& c : list.classes) {
		for (const method_t& m : c.methods) {
			if (m.kind == method_kind_t::METHOD) continue;

			special.insert(m.ea);
			if (is_special(m))
				collector.add(
					usages[&c], m.ea, 0, m.kind == method_kind_t::CTOR);
		}
	}

	for (const auto& [ea, m] : find_virtual_methods(vtables, is_msvc(list))) {
		func_t* f = get_func(ea);
		if (m.is_thunk || f == nullptr || special.count(ea) != 0) continue;
		// the first argument may be the address for an object it returns
		const trace_t& t = collector.trace(f);
		if (t.returns_object || (is_arm32() && t.returns_this())) continue;
		collector.add(
			usages[m.node->cls], ea, m.gets_object ? 0 : m.node->offset, false);
	}

	std::map<const class_t*, fields_t> out;
	for (const auto& [c, usage] : usages)
		// where the fields of virtual bases are depends on the whole object
		if (!list.has_virtual_bases(*c)) out.emplace(c, fields_of(list, usage));
	return out;
}

} // namespace classic
