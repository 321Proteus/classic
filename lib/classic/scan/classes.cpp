#include "classes.hpp"
#include <algorithm>

namespace classic {

void class_t::add_vtable(const vtable_t& vt) {
	for (const vtable_t& v : vtables)
		if (v.ea == vt.ea) return;
	vtables.push_back(vt);
}

const vtable_t* class_t::primary_vtable() const {
	for (const vtable_t& v : vtables)
		if (v.offset == 0 && v.kind == vtable_kind_t::OWN) return &v;
	return nullptr;
}

const class_t* class_list_t::find(ea_t typeinfo) const {
	const auto it = by_typeinfo_.find(typeinfo);
	return it == by_typeinfo_.end() ? nullptr : it->second;
}

class_t* class_list_t::find(ea_t typeinfo) {
	auto it = by_typeinfo_.find(typeinfo);
	return it == by_typeinfo_.end() ? nullptr : it->second;
}

class_t* class_list_t::find(const qstring& name) {
	auto it = by_name_.find(name);
	return it == by_name_.end() ? nullptr : it->second;
}

bool class_list_t::is_ambiguous(const qstring& name) const {
	auto it = by_name_.find(name);
	return it != by_name_.end() && it->second == nullptr;
}

const class_t* class_list_t::find_base(const base_t& base) const {
	auto ti = by_typeinfo_.find(base.typeinfo);
	if (ti != by_typeinfo_.end()) return ti->second;

	auto it = by_name_.find(base.name);
	return it == by_name_.end() ? nullptr : it->second;
}

std::set<const class_t*> class_list_t::ancestors(const class_t& cls) const {
	std::vector<const class_t*> pending{ &cls };
	std::set<const class_t*> out;

	while (!pending.empty()) {
		const class_t* c = pending.back();
		pending.pop_back();

		for (const base_t& b : c->bases) {
			const class_t* p = find_base(b);
			if (p != nullptr && out.insert(p).second) pending.push_back(p);
		}
	}

	return out;
}

bool class_list_t::derives_from(const class_t& cls, const class_t& base) const {
	return ancestors(cls).count(&base) != 0;
}

bool class_list_t::has_virtual_bases(const class_t& cls) const {
	std::set<const class_t*> all = ancestors(cls);
	all.insert(&cls);
	return std::any_of(all.begin(), all.end(), [](const class_t* c) {
		return std::any_of(c->bases.begin(), c->bases.end(),
			[](const base_t& b) { return b.is_virtual; });
	});
}

class_t& class_list_t::add(ea_t typeinfo, const qstring& name) {
	if (class_t* c = find(typeinfo)) return *c;
	class_t& c = add_another(name);
	c.typeinfo = typeinfo;
	by_typeinfo_[typeinfo] = &c;
	return c;
}

class_t& class_list_t::add(const qstring& name) {
	if (class_t* c = find(name)) return *c;
	return add_another(name);
}

class_t& class_list_t::add_another(const qstring& name) {
	class_t& c = classes.emplace_back();
	c.name = name;
	const auto [it, is_new] = by_name_.emplace(name, &c);
	if (!is_new) it->second = nullptr;
	return c;
}

qstring evidence_text(uint32 evidence) {
	static const struct {
		evidence_t flag;
		const char* text;
	} NAMES[] = {
		{ EV_RTTI, "RTTI" },
		{ EV_SYMBOL, "symbol" },
		{ EV_THROW, "throw" },
		{ EV_TYPE, "type" },
		{ EV_LIBRARY, "library" },
	};

	qstring out;
	for (const auto& n : NAMES) {
		if ((evidence & n.flag) == 0) continue;
		if (!out.empty()) out += ", ";
		out += n.text;
	}
	return out;
}

} // namespace classic
