/**
 * @file msvc.cpp
 * @brief MSVC RTTI
 *
 * The word before a vtable points to a complete object locator, which refers to
 * the type descriptor (it holds the name) and to the class hierarchy
 * descriptor, an array with every base. References are 32-bit: addresses on
 * x86, image offsets on 64-bit targets.
 */
#include "sources.hpp"
#include "classic/db/names.hpp"
#include "classic/db/read.hpp"
#include "classic/db/segments.hpp"
#include <algorithm>
#include <nalt.hpp>

namespace classic {

ea_t msvc_ref(ea_t field) {
	const uint32 v = get_dword(field);
	if (v == 0) return BADADDR;
	const ea_t ea = has_rvas() ? get_imagebase() + v : ea_t(v);
	return is_loaded(ea) ? ea : BADADDR;
}

pointer_range_t msvc_refs_to(const pointer_index_t& index, ea_t target) {
	return pointers_to(has_rvas() ? index.rva_to_data : index.to_data, target);
}

qstring msvc_class_name(ea_t td) {
	// { type_info vptr, a cached name, char name[] }
	const ea_t name = td + 2 * ptr_size();
	if (td == BADADDR || !is_loaded(name) || get_byte(name) != '.')
		return qstring();

	qstring raw;
	if (!read_ascii(name, &raw)) return qstring();
	if (!raw.starts_with(".?AV") && !raw.starts_with(".?AU")) return qstring();

	qstring out = demangle(qstring("??_R0") + raw.substr(1) + "@8");
	const size_t end = out.find(" `RTTI");
	// IDA can't read some names, but all of them end like this
	if (end == qstring::npos) return raw.last() == '@' ? raw : qstring();
	out.resize(end);
	return out;
}

bool is_msvc(const class_list_t& list) {
	return std::any_of(
		list.classes.begin(), list.classes.end(), [](const class_t& c) {
			return c.typeinfo != BADADDR &&
				   !msvc_class_name(c.typeinfo).empty();
		});
}

namespace {

bool is_hierarchy(ea_t ea) {
	if (ea == BADADDR || get_dword(ea) != 0) return false;

	const uint32 count = get_dword(ea + 8);
	return count != 0 && count <= MAX_BASES;
}

/** @brief Complete object locator */
struct locator_t {
	sval_t offset;	/**< Of the subobject the vtable is for */
	ea_t hierarchy; /**< Class hierarchy descriptor */
};

bool read_locator(ea_t ea, ea_t td, locator_t* out) {
	if (!is_loaded(ea) || get_dword(ea) != (has_rvas() ? 1 : 0)) return false;
	if (msvc_ref(ea + 12) != td) return false;
	if (has_rvas() && msvc_ref(ea + 20) != ea) return false; // points to itself

	out->offset = get_dword(ea + 4);
	out->hierarchy = msvc_ref(ea + 16);
	return is_hierarchy(out->hierarchy);
}

/** @brief Class hierarchy descriptors by type descriptor */
using hierarchies_t = std::map<ea_t, ea_t>;

/**
 * @brief Adds the hierarchies of the bases in @p hierarchy. A class that is
 * only used as a base has no vtable that leads to its own
 */
void add_base_hierarchies(ea_t hierarchy, hierarchies_t& out) {
	constexpr uint32 HAS_HIERARCHY = 0x40;
	const uint32 count = get_dword(hierarchy + 8);
	const ea_t array = msvc_ref(hierarchy + 12);
	if (array == BADADDR) return;

	for (uint32 i = 1; i < count; i++) {
		const ea_t d = msvc_ref(array + 4 * i);
		if (d == BADADDR) return;

		if ((get_dword(d + 20) & HAS_HIERARCHY) == 0) continue;

		const ea_t h = msvc_ref(d + 24);
		if (is_hierarchy(h)) out.emplace(msvc_ref(d), h);
	}
}

std::vector<base_t> read_bases(ea_t hierarchy) {
	std::vector<base_t> out;
	const uint32 count = get_dword(hierarchy + 8);
	const ea_t array = msvc_ref(hierarchy + 12);
	if (array == BADADDR) return out;

	// The class itself, then the tree of its bases in pre-order. Skipping the
	// bases contained in each one leaves the direct ones
	for (uint32 i = 1; i < count;) {
		const ea_t d = msvc_ref(array + 4 * i);
		if (d == BADADDR) break;

		base_t b;
		b.typeinfo = msvc_ref(d);
		b.name = msvc_class_name(b.typeinfo);
		if (b.name.empty()) break;
		// The offset of a virtual base is in a vbtable, which isn't referenced
		b.is_virtual = get_dword(d + 12) != uint32(-1);
		b.offset = b.is_virtual ? UNKNOWN_OFFSET : sval_t(get_dword(d + 8));
		out.push_back(b);
		i += 1 + get_dword(d + 4);
	}
	return out;
}

} // namespace

void scan_msvc(const pointer_index_t& index, class_list_t& out) {
	hierarchies_t of_bases;
	ea_t last = BADADDR;
	for (const pointer_t& p : has_rvas() ? index.rva_to_data : index.to_data) {
		const ea_t td = p.target;
		if (td == last) continue;
		last = td;

		const qstring name = msvc_class_name(td);
		if (name.empty()) continue;
		class_t& c = out.add(td, name);
		c.evidence |= EV_RTTI;

		for (const pointer_t& ref : msvc_refs_to(index, td)) {
			const ea_t col = ref.at - 12;
			locator_t loc;
			if (!read_locator(col, td, &loc)) continue;
			if (c.bases.empty()) c.bases = read_bases(loc.hierarchy);
			add_base_hierarchies(loc.hierarchy, of_bases);

			for (const pointer_t& v : pointers_to(index.to_data, col)) {
				vtable_t vt;
				vt.ea = v.at + ptr_size();
				vt.offset = loc.offset;
				vt.slots = count_slots(vt.ea);
				if (vt.slots != 0) c.add_vtable(vt);
			}
		}
	}

	for (const auto& [td, hierarchy] : of_bases)
		if (class_t* c = out.find(td); c != nullptr && c->bases.empty())
			c->bases = read_bases(hierarchy);
}

} // namespace classic
