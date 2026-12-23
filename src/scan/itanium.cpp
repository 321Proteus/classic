/**
 * @file itanium.cpp
 * @brief Itanium C++ ABI RTTI
 *
 * A typeinfo is `{ vptr, name* }` and, depending on its own class:
 * - `__class_type_info`: nothing, no bases
 * - `__si_class_type_info`: `typeinfo*` of the only base, at offset 0
 * - `__vmi_class_type_info`: `flags, count, { typeinfo*, offset_flags }[]`
 *
 * A vtable has the typeinfo and offset-to-top right before its address point.
 */
#include "sources.hpp"
#include "db/names.hpp"
#include "db/read.hpp"
#include "db/segments.hpp"
#include <name.hpp>

namespace classic {

namespace {

constexpr sval_t MAX_OBJECT_SIZE = 0x1000000;

/** @brief Address of the name in the typeinfo @p ti */
ea_t name_of(ea_t ti) {
	const ea_t p = read_ptr(ti + ptr_size());
	return is_loaded(p) ? p : untag(p);
}

/** @brief Name of the class with the typeinfo @p ti, or empty */
qstring class_name(ea_t ti) {
	if (!is_loaded(ti)) return qstring();

	// Its vptr goes to a vtable of the C++ runtime, two words past the symbol.
	// That may be past the segment if it is imported, so look at the symbol
	const ea_t vt = read_ptr(ti) - 2 * ptr_size();
	if (!is_extern(vt) && !is_data_seg(getseg(vt))) return qstring();

	qstring raw;
	if (!read_ascii(name_of(ti), &raw)) return qstring();
	if (raw[0] == '*') raw.remove(0, 1); // GCC: a class local to its file
	// a name, or one in a namespace, in std:: or in a function
	if (!qisdigit(raw[0]) && strchr("NSZ", raw[0]) == nullptr) return qstring();
	return demangle(qstring("_Z") + raw);
}

/** @brief Name of the class if its typeinfo is imported, or empty */
qstring imported_name(ea_t ti) {
	if (!is_extern(ti)) return qstring();
	const char prefix[] = "`typeinfo for'";
	qstring n = demangle(get_name(ti));
	if (!n.starts_with(prefix)) return qstring();
	n.remove(0, sizeof(prefix) - 1);
	return n;
}

qstring any_class_name(ea_t ti) {
	const qstring n = class_name(ti);
	return n.empty() ? imported_name(ti) : n;
}

enum class kind_t { NO_BASES, ONE_BASE, MANY_BASES };

struct vmi_t {
	uint32 count;
	ea_t bases;
};

vmi_t read_vmi(ea_t ti) {
	const ea_t ea = ti + 2 * ptr_size();
	return { get_dword(ea + 4), ea + 8 };
}

bool is_vmi(ea_t ti) {
	const vmi_t v = read_vmi(ti);
	if (v.count == 0 || v.count > MAX_BASES) return false;
	for (uint32 i = 0; i < v.count; i++)
		if (any_class_name(read_ptr(v.bases + i * 2 * ptr_size())).empty())
			return false;
	return true;
}

kind_t typeinfo_kind(ea_t ti) {
	// the vptr is two words past the symbol
	const qstring vt = get_name(read_ptr(ti) - 2 * ptr_size());
	if (vt.find("__vmi_class_type_info") != qstring::npos)
		return kind_t::MANY_BASES;
	if (vt.find("__si_class_type_info") != qstring::npos)
		return kind_t::ONE_BASE;
	if (vt.find("__class_type_info") != qstring::npos) return kind_t::NO_BASES;

	// a statically linked runtime without symbols
	if (is_vmi(ti)) return kind_t::MANY_BASES;
	if (!any_class_name(read_ptr(ti + 2 * ptr_size())).empty())
		return kind_t::ONE_BASE;
	return kind_t::NO_BASES;
}

std::vector<base_t> read_bases(ea_t ti) {
	std::vector<base_t> out;
	auto add = [&](ea_t base_ti, sval_t offset, bool is_virtual) {
		const qstring name = any_class_name(base_ti);
		if (!name.empty()) out.push_back({ name, base_ti, offset, is_virtual });
	};

	switch (typeinfo_kind(ti)) {
	case kind_t::NO_BASES: break;
	case kind_t::ONE_BASE: add(read_ptr(ti + 2 * ptr_size()), 0, false); break;
	case kind_t::MANY_BASES: {
		const vmi_t v = read_vmi(ti);
		for (uint32 i = 0; i < v.count && i < MAX_BASES; i++) {
			const ea_t e = v.bases + i * 2 * ptr_size();
			const sval_t flags = read_sptr(e + ptr_size());
			// for a virtual base, where in the vtable the offset is
			add(read_ptr(e), flags >> 8, (flags & 1) != 0);
		}
		break;
	}
	}
	return out;
}

/** @brief Reads the vtable whose typeinfo field is at @p ti_field */
bool read_vtable(ea_t ti_field, vtable_t* out) {
	const sval_t to_top = read_sptr(ti_field - ptr_size());
	if (to_top > 0 || to_top < -MAX_OBJECT_SIZE || to_top % ptr_size() != 0)
		return false;

	out->ea = ti_field + ptr_size();
	out->offset = -to_top;
	out->slots = count_slots(out->ea);
	return out->slots != 0;
}

/** @brief Whether another symbol starts at @p ea. IDA labels the vtables inside
 * one symbol too, as `_ZTV..._1` */
bool is_symbol_start(ea_t ea) {
	if (!has_any_name(get_flags(ea))) return false;
	const qstring n = get_name(ea);
	const size_t z = n.find("_Z");
	if (z > 1) return false; // Mach-O has one more underscore

	size_t digits = n.length();
	while (digits > 0 && qisdigit(n[digits - 1]))
		digits--;
	const bool numbered =
		digits > 0 && digits < n.length() && n[digits - 1] == '_';
	return !(numbered && n.find("_ZTV") == z);
}

} // namespace

std::vector<vtable_t> itanium_vtables_at(ea_t start) {
	std::vector<vtable_t> out;
	const int psz = ptr_size();
	ea_t typeinfo = BADADDR; // the same in all of them, 0 without RTTI

	for (ea_t ea = start; ea == start || !is_symbol_start(ea); ea += psz) {
		if (!is_loaded(ea + 2 * psz)) break;
		const ea_t ti = read_ptr(ea + psz);
		if (typeinfo != BADADDR && ti != typeinfo) continue;

		vtable_t vt;
		if (!read_vtable(ea + psz, &vt)) continue;
		typeinfo = ti;
		out.push_back(vt);
		ea = vt.ea + (vt.slots - 1) * psz;
	}
	return out;
}

void scan_itanium(const pointer_index_t& index, class_list_t& out) {
	std::vector<class_t*> found;

	// a typeinfo is found by its pointer to the name
	for (const pointer_t& p : index.to_data) {
		const ea_t ti = p.at - ptr_size();
		const qstring name = class_name(ti);
		if (name.empty()) continue;

		class_t& c = out.add(ti, name);
		c.evidence |= EV_RTTI;
		c.bases = read_bases(ti);
		found.push_back(&c);
	}

	for (class_t* c : found) {
		vtable_t vt;
		for (const pointer_t& p : pointers_to(index.to_data, c->typeinfo))
			if (read_vtable(p.at, &vt)) c->add_vtable(vt);

		for (const base_t& b : c->bases)
			if (is_extern(b.typeinfo)) {
				class_t& base = out.add(b.typeinfo, b.name);
				base.evidence |= EV_RTTI;
				base.imported = true;
			}
	}
}

void finish_itanium(class_list_t& out) {
	for (class_t& c : out.classes) {
		// Every set of vtables has one for offset 0. With several sets, the
		// others are for building objects of derived classes
		int sets = 0;
		for (const vtable_t& vt : c.vtables)
			if (vt.offset == 0 && vt.kind == vtable_kind_t::OWN) sets++;
		if (sets > 1)
			for (vtable_t& vt : c.vtables)
				if (vt.kind == vtable_kind_t::OWN)
					vt.kind = vtable_kind_t::AMBIGUOUS;

		const vtable_t* vt = c.primary_vtable();
		for (base_t& b : c.bases) {
			if (!b.is_virtual || b.offset == UNKNOWN_OFFSET) continue;
			b.offset =
				vt != nullptr ? read_sptr(vt->ea + b.offset) : UNKNOWN_OFFSET;
		}
	}
}

} // namespace classic
