/**
 * @file symbols.cpp
 * @brief Classes and methods from mangled names: the symbols, exports and
 * imports of the binary
 */
#include "sources.hpp"
#include "classic/db/names.hpp"
#include "classic/db/segments.hpp"
#include <algorithm>
#include <bytes.hpp>
#include <demangle.hpp>
#include <funcs.hpp>
#include <name.hpp>

namespace classic {

namespace {

bool is_mangled(const char* n) {
	return n[0] == '?' || strncmp(n, "_Z", 2) == 0 || strncmp(n, "__Z", 3) == 0;
}

/** @brief Removes @p prefix from @p s if it starts with it */
bool cut_prefix(qstring& s, const char* prefix) {
	if (!s.starts_with(prefix)) return false;
	s.remove(0, strlen(prefix));
	return true;
}

/** @brief Classes by the addresses of their vtables */
using owners_t = std::map<ea_t, class_t*>;

/**
 * @brief The class with the vtable at @p ea, or the one named @p name. IDA
 * names vtables from the RTTI, but changes some characters: the class is
 * `<lambda_1>` and the symbol says `_lambda_1_`
 */
class_t& owner_of(
	class_list_t& out, const owners_t& owners, ea_t ea, const qstring& name) {
	auto it = owners.find(ea);
	class_t& c = it != owners.end() ? *it->second : out.add(name);
	c.evidence |= EV_SYMBOL;
	return c;
}

void add_itanium_vtables(
	class_list_t& out, const owners_t& owners, const qstring& name, ea_t ea) {
	if (is_extern(ea)) {
		class_t& c = out.add(name);
		c.evidence |= EV_SYMBOL;
		c.imported = true;
		return;
	}
	const std::vector<vtable_t> vtables = itanium_vtables_at(ea);
	if (vtables.empty()) {
		out.add(name).evidence |= EV_SYMBOL;
		return;
	}
	// The symbol has all the vtables of the class. One that has others is of
	// another file, with the same name
	class_t* c = &owner_of(out, owners, vtables[0].ea, name);
	auto same = [&](const vtable_t& vt) { return vt.ea == vtables[0].ea; };
	if (!c->vtables.empty() &&
		std::none_of(c->vtables.begin(), c->vtables.end(), same)) {
		c = &out.add_another(name);
		c->evidence |= EV_SYMBOL;
	}
	for (const vtable_t& vt : vtables)
		c->add_vtable(vt);
}

void mark_construction_vtables(const owners_t& owners, ea_t ea) {
	for (const vtable_t& vt : itanium_vtables_at(ea)) {
		auto it = owners.find(vt.ea);
		if (it == owners.end()) continue;
		for (vtable_t& v : it->second->vtables)
			if (v.ea == vt.ea) v.kind = vtable_kind_t::CONSTRUCTION;
	}
}

void add_msvc_vtable(
	class_list_t& out, const owners_t& owners, const qstring& name, ea_t ea) {
	vtable_t vt;
	vt.ea = ea;
	vt.slots = count_slots(ea);
	if (vt.slots == 0) return;

	class_t& c = owner_of(out, owners, ea, name);
	// only the RTTI has the offsets
	if (!c.vtables.empty()) vt.offset = UNKNOWN_OFFSET;
	c.add_vtable(vt);
}

struct function_t {
	qstring name;
	ea_t ea;
	method_kind_t kind;
	bool imported;
	bool library; /**< The name may be a guess by IDA */
};

void add_method(class_list_t& out, const function_t& f) {
	qstring scope;
	method_t m;
	m.ea = f.ea;
	m.kind = f.kind;
	if (!split_scope(f.name, &scope, &m.name)) return;

	class_t* c = out.find(scope);
	if (c == nullptr) {
		// The scope of others may be a namespace. Library functions can have
		// the wrong name: many are alike, or merged by the linker
		if (f.kind == method_kind_t::METHOD || f.library ||
			out.is_ambiguous(scope))
			return;
		c = &out.add(scope);
		c->imported = f.imported;
	}
	c->evidence |= f.library ? EV_LIBRARY : EV_SYMBOL;

	auto same = [&](const method_t& o) { return o.ea == f.ea; };
	if (std::none_of(c->methods.begin(), c->methods.end(), same))
		c->methods.push_back(m);
}

method_kind_t method_kind(int32 type) {
	switch (type & M_TYPMASK) {
	case MT_CONSTR: return method_kind_t::CTOR;
	case MT_DESTR:	return method_kind_t::DTOR;
	default:		return method_kind_t::METHOD;
	}
}

} // namespace

void scan_symbols(class_list_t& out) {
	std::vector<function_t> functions;
	owners_t owners;
	for (class_t& c : out.classes)
		for (const vtable_t& vt : c.vtables)
			owners.emplace(vt.ea, &c);

	for (size_t i = 0, n = get_nlist_size(); i < n; i++) {
		const char* mangled = get_nlist_name(i);
		if (mangled == nullptr || !is_mangled(mangled)) continue;

		const ea_t ea = get_nlist_ea(i);
		if (has_auto_name(get_flags(ea))) continue; // ours: only a guess

		int32 type;
		qstring name = demangle(mangled, &type);
		if (name.empty()) continue;

		func_t* f = get_func(ea);
		if (f != nullptr && f->start_ea == ea) {
			const bool thunk = (type & M_THUNK) != 0 ||
							   name.find("thunk to'") != qstring::npos;
			if (!thunk)
				functions.push_back({ name, ea, method_kind(type),
					is_extern(ea) || is_import_thunk(f),
					(f->flags & FUNC_LIB) != 0 });
		} else if (qstring(mangled).ends_with("_ptr")) {
			continue; // IDA's name for a GOT entry
		} else if (cut_prefix(name, "`vtable for'")) {
			add_itanium_vtables(out, owners, name, ea);
		} else if (name.starts_with("`construction vtable for'")) {
			mark_construction_vtables(owners, ea);
		} else if (const size_t at = name.find("::`vftable'");
			at != qstring::npos) {
			name.resize(at);
			cut_prefix(name, "const ");
			add_msvc_vtable(out, owners, name, ea);
		}
	}

	// constructors and destructors first: they tell which scopes are classes
	for (const bool special : { true, false })
		for (const function_t& f : functions)
			if ((f.kind != method_kind_t::METHOD) == special)
				add_method(out, f);
}

} // namespace classic
