#include "method_names.hpp"
#include "classic/db/names.hpp"
#include "classic/db/read.hpp"
#include "classic/util/log.hpp"
#include <funcs.hpp>
#include <kernwin.hpp>
#include <name.hpp>
#include <cstring>

namespace classic {

namespace {

/** @brief The name in the RTTI of @p c, already mangled, or empty */
qstring rtti_name(const class_t& c) {
	qstring raw;
	if (c.typeinfo == BADADDR || !is_loaded(c.typeinfo)) return raw;
	// MSVC: the text is in the descriptor. Itanium: a pointer to it is
	if (read_ascii(c.typeinfo + 2 * ptr_size(), &raw) && raw.starts_with(".?A"))
		return raw;

	const ea_t name = read_ptr(c.typeinfo + ptr_size());
	if (!read_ascii(is_loaded(name) ? name : untag(name), &raw)) return "";
	if (raw[0] == '*') raw.remove(0, 1); // GCC: a class local to its file
	return raw;
}

/** @brief `.?AVB@a@@` to `??1B@a@@UEAA@XZ` */
qstring msvc_name(const qstring& rtti, const method_t& m) {
	const bool ctor = m.kind == method_kind_t::CTOR;
	const bool deleting = m.variant == variant_t::DELETING;

	qstring out = ctor ? "??0" : deleting ? "??_G" : "??1";
	out += rtti.c_str() + strlen(".?AV");
	out += ctor ? "QEAA@ZZ" : deleting ? "UEAAPEAXI@Z" : "UEAA@XZ";
	return out;
}

/** @brief `N1a1BE` to `_ZN1a1BD1Ev` */
qstring itanium_name(const qstring& rtti, const method_t& m) {
	qstring out = "_ZN";
	if (rtti[0] == 'N') out += rtti.substr(1, rtti.length() - 1);
	else
		out += rtti;

	const bool ctor = m.kind == method_kind_t::CTOR;
	out += ctor ? 'C' : 'D';
	switch (m.variant) {
	case variant_t::COMPLETE: out += '1'; break;
	case variant_t::BASE:	  out += '2'; break;
	case variant_t::DELETING: out += '0'; break;
	}
	out += ctor ? "Ez" : "Ev";
	return out;
}

/** @brief The mangled name of @p m, or empty if IDA couldn't read it. The
 * arguments of constructors aren't known, so they are `...` */
qstring method_name(const qstring& rtti, const method_t& m) {
	if (rtti.empty()) return rtti;
	const qstring name =
		rtti[0] == '.' ? msvc_name(rtti, m) : itanium_name(rtti, m);
	return demangle(name).empty() ? qstring() : name;
}

/** @brief Whether @p ea has a name given by an earlier call. IDA's automatic
 * names aren't mangled */
bool is_ours(ea_t ea) {
	const qstring name = get_name(ea);
	return has_auto_name(get_flags(ea)) &&
		   (name.starts_with("?") || name.starts_with("_Z"));
}

void remove_names() {
	for (size_t i = 0; i < get_func_qty(); i++)
		if (const ea_t ea = getn_func(i)->start_ea; is_ours(ea))
			set_name(ea, "", SN_NOWARN);
}

} // namespace

void name_methods(const class_list_t& list) {
	size_t named = 0, unsure = 0, failed = 0;
	remove_names();

	for (const class_t& c : list.classes) {
		const qstring rtti = rtti_name(c);
		for (const method_t& m : c.methods) {
			if (!m.from_code) continue;
			if (!m.sure || m.shared) {
				unsure++;
				continue;
			}

			const func_t* f = get_func(m.ea);
			if (f == nullptr || f->start_ea != m.ea ||
				!has_dummy_name(get_flags(m.ea)))
				continue;
			// SN_FORCE adds a number if there are several
			const qstring name = method_name(rtti, m);
			if (!name.empty() &&
				set_name(m.ea, name.c_str(),
					SN_NOWARN | SN_NOCHECK | SN_FORCE | SN_AUTO))
				named++;
			else
				failed++;
		}
	}

	cl_log("%u constructors and destructors named, %u left because they are "
		   "unsure or shared, %u because of their class name",
		unsigned(named), unsigned(unsure), unsigned(failed));
	request_refresh(IWID_NAMES | IWID_FUNCS | IWID_DISASM);
}

} // namespace classic
