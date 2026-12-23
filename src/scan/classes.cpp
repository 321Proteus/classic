#include "classes.hpp"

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

class_t* class_list_t::find(ea_t typeinfo) {
	auto it = by_typeinfo_.find(typeinfo);
	return it == by_typeinfo_.end() ? nullptr : it->second;
}

class_t* class_list_t::find(const qstring& name) {
	auto it = by_name_.find(name);
	return it == by_name_.end() ? nullptr : it->second;
}

class_t& class_list_t::add(ea_t typeinfo, const qstring& name) {
	if (class_t* c = find(typeinfo)) return *c;
	class_t& c = classes.emplace_back();
	c.name = name;
	c.typeinfo = typeinfo;
	by_typeinfo_[typeinfo] = &c;
	by_name_.emplace(name, &c); // may be taken: anonymous namespaces
	return c;
}

class_t& class_list_t::add(const qstring& name) {
	if (class_t* c = find(name)) return *c;
	class_t& c = classes.emplace_back();
	c.name = name;
	by_name_[name] = &c;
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
