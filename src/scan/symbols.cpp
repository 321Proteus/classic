/**
 * @file symbols.cpp
 * @brief Classes and methods from mangled names: the symbols, exports and
 * imports of the binary
 */
#include "sources.hpp"
#include "db/names.hpp"
#include "db/segments.hpp"
#include <algorithm>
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

void add_itanium_vtables(class_list_t& out, const qstring& name, ea_t ea) {
	class_t& c = out.add(name);
	c.evidence |= EV_SYMBOL;
	if (is_extern(ea)) {
		c.imported = true;
		return;
	}
	for (const vtable_t& vt : itanium_vtables_at(ea))
		c.add_vtable(vt);
}

void mark_construction_vtables(class_list_t& out, qstring name, ea_t ea) {
	const size_t in = name.find("-in-");
	if (in == qstring::npos) return;
	name.resize(in);
	class_t* c = out.find(name);
	if (c == nullptr) return;
	for (const vtable_t& vt : itanium_vtables_at(ea))
		for (vtable_t& v : c->vtables)
			if (v.ea == vt.ea) v.kind = vtable_kind_t::CONSTRUCTION;
}

/** @brief Classes by the addresses of their vtables */
using owners_t = std::map<ea_t, class_t*>;

void add_msvc_vtable(
	class_list_t& out, const owners_t& owners, const qstring& name, ea_t ea) {
	// IDA names vtables from the RTTI, but changes some characters: the class
	// is `<lambda_1>` and the symbol says `_lambda_1_`
	if (auto it = owners.find(ea); it != owners.end()) {
		it->second->evidence |= EV_SYMBOL;
		return;
	}

	vtable_t vt;
	vt.ea = ea;
	vt.slots = count_slots(ea);
	if (vt.slots == 0) return;

	class_t& c = out.add(name);
	c.evidence |= EV_SYMBOL;
	// only the RTTI has the offsets
	if (!c.vtables.empty()) vt.offset = UNKNOWN_OFFSET;
	c.add_vtable(vt);
}

/** @brief A function of a class, not of a namespace as far as we can tell */
void add_method(class_list_t& out, const qstring& name, ea_t ea) {
	qstring scope;
	method_t m;
	m.ea = ea;
	if (!split_scope(name, &scope, &m.name)) return;

	const qstring ctor = ctor_name(scope);
	if (m.name == ctor) m.kind = method_kind_t::CTOR;
	else if (m.name == qstring("~") + ctor)
		m.kind = method_kind_t::DTOR;

	class_t* c = out.find(scope);
	if (c == nullptr) {
		if (m.kind == method_kind_t::METHOD) return;
		c = &out.add(scope);
		c->imported = is_extern(ea);
	}
	c->evidence |= EV_SYMBOL;

	auto same = [&](const method_t& o) { return o.ea == ea; };
	if (std::none_of(c->methods.begin(), c->methods.end(), same))
		c->methods.push_back(m);
}

} // namespace

void scan_symbols(class_list_t& out) {
	std::vector<std::pair<qstring, ea_t>> functions;
	owners_t owners;
	for (class_t& c : out.classes)
		for (const vtable_t& vt : c.vtables)
			owners.emplace(vt.ea, &c);

	for (size_t i = 0, n = get_nlist_size(); i < n; i++) {
		const char* mangled = get_nlist_name(i);
		if (mangled == nullptr || !is_mangled(mangled)) continue;

		const ea_t ea = get_nlist_ea(i);
		qstring name = demangle(mangled);
		if (name.empty()) continue;

		const func_t* f = get_func(ea);
		if (f != nullptr && f->start_ea == ea) {
			if (name.find("thunk to'") == qstring::npos)
				functions.emplace_back(name, ea);

		} else if (qstring(mangled).ends_with("_ptr")) {
			continue; // IDA's name for a GOT entry

		} else if (cut_prefix(name, "`vtable for'")) {
			add_itanium_vtables(out, name, ea);

		} else if (cut_prefix(name, "`construction vtable for'")) {
			mark_construction_vtables(out, name, ea);

		} else if (const size_t at = name.find("::`vftable'");
			at != qstring::npos) {
			name.resize(at);
			cut_prefix(name, "const ");
			add_msvc_vtable(out, owners, name, ea);
		}
	}

	// constructors and destructors first: they tell which scopes are classes
	for (const bool ctors : { true, false })
		for (const auto& [name, ea] : functions) {
			qstring scope, member;
			if (!split_scope(name, &scope, &member)) continue;
			const bool is_ctor = member == ctor_name(scope) || member[0] == '~';
			if (is_ctor == ctors) add_method(out, name, ea);
		}
}

} // namespace classic
