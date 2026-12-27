#include "scan.hpp"
#include "library.hpp"
#include "sources.hpp"
#include "classic/util/log.hpp"

namespace classic {

namespace {

/** @brief Marks the methods several classes have */
void mark_shared(class_list_t& out) {
	std::map<ea_t, int> uses;
	for (const class_t& c : out.classes) {
		for (const method_t& m : c.methods)
			uses[m.ea]++;
	}

	for (class_t& c : out.classes) {
		for (method_t& m : c.methods)
			m.shared = uses[m.ea] > 1;
	}
}

} // namespace

class_list_t scan() {
	show_wait_box("HIDECANCEL\nClassic: scanning for C++ classes");
	const uint64 start = get_nsec_stamp();

	pointer_index_t index;
	index.build();

	class_list_t out;
	scan_itanium(index, out);
	scan_msvc(index, out);
	scan_msvc_throws(index, out);
	scan_symbols(out);
	finish_itanium(out);
	scan_code(out);
	mark_shared(out);
	scan_types(out);
	scan_candidates(index, out);

	hide_wait_box();

	size_t vtables = 0;
	for (const class_t& c : out.classes)
		vtables += c.vtables.size();
	cl_log("%u classes, %u vtables, %u vtable candidates (%.2f s)",
		unsigned(out.classes.size()), unsigned(vtables),
		unsigned(out.candidates.size()),
		double(get_nsec_stamp() - start) / 1e9);
	return out;
}

namespace {

qstring offset_text(sval_t offset) {
	qstring s = "?";
	if (offset != UNKNOWN_OFFSET) s.sprnt("%" FMT_EA "d", offset);
	return s;
}

void print_vtable(const char* cls, const vtable_t& vt) {
	static const char* const KINDS[] = { "own", "construction", "ambiguous" };
	msg("vtable\t%s\t%" FMT_EA "x\t%s\t%u\t%s\n", cls, vt.ea,
		offset_text(vt.offset).c_str(), unsigned(vt.slots),
		KINDS[int(vt.kind)]);
}

} // namespace

void print_report(const class_list_t& list) {
	static const char* const METHODS[] = { "method", "ctor", "dtor",
		"ctor or dtor" };

	for (const class_t& c : list.classes) {
		const char* name = c.name.c_str();
		msg("class\t%s\t%" FMT_EA "u\t%s\t%s\n", name, c.size,
			c.imported ? "imported" : "defined",
			evidence_text(c.evidence).c_str());
		for (const base_t& b : c.bases)
			msg("base\t%s\t%s\t%s\t%s\n", name, b.name.c_str(),
				offset_text(b.offset).c_str(),
				b.is_virtual ? "virtual" : "direct");
		for (const vtable_t& vt : c.vtables)
			print_vtable(name, vt);
		for (const method_t& m : c.methods)
			msg("%s\t%s\t%" FMT_EA "x\t%s\t%s\t%s\t%s\n", METHODS[int(m.kind)],
				name, m.ea, m.name.c_str(), m.shared ? "shared" : "own",
				m.from_code ? "code" : "name", m.sure ? "sure" : "");
	}
	for (const vtable_t& vt : list.candidates)
		print_vtable("", vt);
	for (const auto& [c, reason] : find_library(list, load_settings()))
		msg("library\t%s\t%s\n", c->name.c_str(), reason.c_str());
}

} // namespace classic
