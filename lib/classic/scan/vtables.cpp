/**
 * @file vtables.cpp
 * @brief Vtable extents, and vtables without RTTI
 */
#include "sources.hpp"
#include "classic/db/read.hpp"
#include "classic/db/segments.hpp"
#include <range.hpp>
#include <xref.hpp>

namespace classic {

size_t count_slots(ea_t ea) {
	const int psz = ptr_size();
	size_t n = 0;

	// an abstract class may have null destructors
	if (read_ptr(ea) == 0 && read_ptr(ea + psz) == 0 &&
		is_func_target(read_ptr(ea + 2 * psz)))
		n = 2;

	for (;; n++) {
		const ea_t slot = ea + n * psz;
		if (!is_loaded(slot) || !is_func_target(read_ptr(slot))) return n;
		// something else starts here
		if (n != 0 && has_xref(get_flags(slot))) return n;

		if (is_extern(read_ptr(slot)) && is_itanium_typeinfo(slot)) return n;
	}
}

namespace {

bool used_by_code(ea_t ea) {
	xrefblk_t xb;
	for (bool ok = xb.first_to(ea, XREF_DATA); ok; ok = xb.next_to())
		if (is_code(get_flags(xb.from))) return true;
	return false;
}

/** @brief Whether the two words before @p ea fit an Itanium vtable without
 * RTTI: offset-to-top and a null typeinfo */
bool has_itanium_header(ea_t ea) {
	const int psz = ptr_size();
	if (!is_loaded(ea - 2 * psz) || read_ptr(ea - psz) != 0) return false;
	const sval_t to_top = read_sptr(ea - 2 * psz);
	if (to_top < 0) return to_top > -0x100000 && to_top % psz == 0;
	// zeros are common: something has to refer to it
	return to_top == 0 &&
		   (has_xref(get_flags(ea)) || has_xref(get_flags(ea - 2 * psz)));
}

} // namespace

void scan_candidates(const pointer_index_t& index, class_list_t& out) {
	rangeset_t known;
	for (const class_t& c : out.classes)
		for (const vtable_t& vt : c.vtables)
			known.add(vt.ea, vt.ea + vt.slots * ptr_size());

	ea_t end = 0; // of the last table
	for (const ea_t ea : index.to_code) {
		if (ea < end) continue;
		const size_t slots = count_slots(ea);
		end = ea + slots * ptr_size();
		if (slots == 0 || known.contains(ea)) continue;

		const bool itanium = has_itanium_header(ea);
		if (!itanium && (slots < 2 || !used_by_code(ea))) continue;

		vtable_t vt;
		vt.ea = ea;
		vt.slots = slots;
		if (itanium) vt.offset = -read_sptr(ea - 2 * ptr_size());
		out.candidates.push_back(vt);
	}
}

} // namespace classic
