#include "sources.hpp"
#include "classic/db/read.hpp"
#include <set>
#include <typeinf.hpp>

namespace classic {

namespace {

using names_t = std::set<qstring>;
using offsets_t = std::map<qstring, sval_t>;

struct layout_t {
	class_t* cls;
	tinfo_t type;
	udt_type_data_t members;
};

bool read_layout(class_t& c, layout_t* out) {
	out->cls = &c;
	return out->type.get_named_type(get_idati(), c.name.c_str()) &&
		   out->type.is_struct() && out->type.get_size() != BADSIZE &&
		   out->type.get_udt_details(&out->members) && !out->members.empty();
}

offsets_t type_bases(const layout_t& l) {
	offsets_t out;
	for (const udm_t& m : l.members) {
		qstring name;
		if (m.is_baseclass() && !m.is_virtbase() && m.type.get_type_name(&name))
			out[name] = sval_t(m.offset / 8);
	}
	return out;
}

offsets_t rtti_bases(const class_t& c) {
	offsets_t out;
	for (const base_t& b : c.bases)
		if (!b.is_virtual) out[b.name] = b.offset;
	return out;
}

/** @brief Whether the type can be of the class found in the binary */
bool fits(const layout_t& l) {
	const class_t& c = *l.cls;
	const asize_t size = l.type.get_size();
	if (c.size != 0 && c.size != size) return false;

	const udm_t& first = l.members[0];
	for (const vtable_t& vt : c.vtables) {
		if (vt.offset != UNKNOWN_OFFSET &&
			asize_t(vt.offset + ptr_size()) > size)
			return false;
		// a vptr, or the base that has it
		if (vt.offset == 0 && !(first.offset == 0 && (first.is_baseclass() ||
														 first.type.is_ptr())))
			return false;
	}

	if ((c.evidence & EV_RTTI) == 0) return true;
	const offsets_t bases = type_bases(l);
	// a type made by hand may have the members of the bases instead
	const bool is_local = get_type_ordinal(get_idati(), c.name.c_str()) != 0;
	return (bases.empty() && is_local) || bases == rtti_bases(c);
}

/** @brief If a base isn't where the RTTI says, the one before it has the wrong
 * size too */
void reject_bases(const layout_t& l, names_t& bad) {
	const offsets_t real = rtti_bases(*l.cls);
	const qstring* previous = nullptr;
	for (const udm_t& m : l.members) {
		qstring name;
		if (!m.is_baseclass() || !m.type.get_type_name(&name)) continue;
		auto it = real.find(name);
		if (it == real.end()) return;
		if (it->second != sval_t(m.offset / 8)) {
			if (previous != nullptr) bad.insert(*previous);
			return;
		}
		previous = &it->first;
	}
}

/** @brief Whether @p type is, or has inside, one of the @p bad types */
bool contains(tinfo_t type, const names_t& bad, std::map<qstring, bool>& seen) {
	while (type.is_array())
		type = type.get_array_element();
	udt_type_data_t members;
	if (!type.is_udt() || !type.get_udt_details(&members)) return false;

	qstring name;
	if (type.get_type_name(&name)) {
		if (bad.count(name) != 0) return true;
		if (auto it = seen.find(name); it != seen.end()) return it->second;
	}
	bool found = false;
	for (const udm_t& m : members)
		found = found || contains(m.type, bad, seen);
	if (!name.empty()) seen[name] = found;
	return found;
}

} // namespace

void scan_types(class_list_t& out) {
	std::vector<layout_t> layouts;
	names_t bad;

	for (class_t& c : out.classes) {
		layout_t l;
		if (out.is_ambiguous(c.name) || !read_layout(c, &l)) continue;
		if (fits(l)) {
			layouts.push_back(l);
			continue;
		}
		bad.insert(c.name);
		reject_bases(l, bad);
	}

	std::map<qstring, bool> seen;
	for (const layout_t& l : layouts) {
		if (contains(l.type, bad, seen)) continue;
		l.cls->evidence |= EV_TYPE;
		l.cls->size = l.type.get_size();
	}
}

} // namespace classic
