#include "mangle.hpp"
#include "classic/db/names.hpp"
#include "classic/db/read.hpp"
#include <cstring>

namespace classic {

namespace {

/** @brief The name in the RTTI of @p c, already mangled, or empty */
qstring rtti_name(const class_t& c) {
	qstring raw;
	if (c.typeinfo == BADADDR || !is_loaded(c.typeinfo)) return raw;

	if (read_ascii(c.typeinfo + 2 * ptr_size(), &raw) && raw.starts_with(".?A"))
		return raw;

	const ea_t name = read_ptr(c.typeinfo + ptr_size());
	if (!read_ascii(is_loaded(name) ? name : untag(name), &raw)) return "";
	if (raw[0] == '*') raw.remove(0, 1); // GCC: a class local to its file
	return raw;
}

/** @brief `virtual`, or `[thunk]: virtual ... adjustor{8}`. Empty if there is
 * no such thunk */
qstring msvc_access(sval_t adjust) {
	if (adjust == 0) return "U";
	if (adjust > 0) return "";

	// numbers up to 10 are a digit, others hexadecimal with A for 0
	uval_t n = uval_t(-adjust);
	qstring digits;

	if (n <= 10) digits.append(char('0' + n - 1));
	else {
		for (; n != 0; n >>= 4)
			digits.insert(0, char('A' + (n & 15)));
		digits.append('@');
	}

	return qstring("W") + digits;
}

/** @brief `.?AVB@a@@` to `??1B@a@@UEAA@XZ` */
qstring msvc_name(const qstring& rtti, const function_name_t& f) {
	const char* cls = rtti.c_str() + strlen(".?AV");
	if (f.kind == method_kind_t::CTOR) return qstring("??0") + cls + "QEAA@ZZ";

	const qstring access = msvc_access(f.adjust);
	if (access.empty()) return "";
	if (f.kind == method_kind_t::METHOD)
		return qstring("?") + f.method + "@" + cls + access + "EAA@ZZ";
	if (f.variant == variant_t::DELETING)
		return qstring("??_G") + cls + access + "EAAPEAXI@Z";
	return qstring("??1") + cls + access + "EAA@XZ";
}

/** @brief `C1`, `D0`, or `4name` */
qstring itanium_member(const function_name_t& f) {
	qstring out;
	if (f.kind == method_kind_t::METHOD) {
		out.sprnt("%u%s", unsigned(f.method.length()), f.method.c_str());
		return out;
	}
	out = f.kind == method_kind_t::CTOR ? "C" : "D";
	switch (f.variant) {
	case variant_t::COMPLETE: out += '1'; break;
	case variant_t::BASE:	  out += '2'; break;
	case variant_t::DELETING: out += '0'; break;
	}
	return out;
}

/** @brief `N1a1BE` to `N1a1B`: what the names of members start with, or empty
 */
qstring itanium_scope(const class_t& c, const qstring& rtti) {
	if (rtti[0] == 'N') return rtti.substr(0, rtti.length() - 1);
	if (rtti[0] != 'Z') return qstring("N") + rtti;

	// local to a function: `Z1fvE1B` to `Z1fvEN1B`. The function may have any
	// number of E, so see what the name reads like
	for (size_t i = rtti.length() - 1; i-- > 0;) {
		if (rtti[i] != 'E') continue;

		qstring scope = rtti;
		scope.insert(i + 1, 'N');
		qstring cls, name;
		if (split_scope(
				demangle(qstring("_Z") + scope + "1fEv"), &cls, &name) &&
			cls == c.name)
			return scope;
	}

	return "";
}

/** @brief `N1a1BE` to `_ZN1a1BD1Ev` */
qstring itanium_name(
	const class_t& c, const qstring& rtti, const function_name_t& f) {
	const qstring scope = itanium_scope(c, rtti);
	if (scope.empty()) return "";

	const char* args = f.kind == method_kind_t::DTOR ? "Ev" : "Ez";
	const qstring out = scope + itanium_member(f) + args;
	if (f.adjust == 0) return qstring("_Z") + out;

	qstring thunk;
	thunk.sprnt("_ZTh%s%" FMT_EA "u_", f.adjust < 0 ? "n" : "",
		f.adjust < 0 ? uval_t(-f.adjust) : uval_t(f.adjust));
	return thunk + out;
}

} // namespace

qstring mangle(const class_t& c, const function_name_t& f) {
	const qstring rtti = rtti_name(c);
	if (rtti.empty()) return rtti;

	const qstring out =
		rtti[0] == '.' ? msvc_name(rtti, f) : itanium_name(c, rtti, f);

	return demangle(out).empty() ? qstring() : out;
}

qstring mangle_vtable(
	const class_t& c, const std::vector<const class_t*>& bases) {
	const qstring rtti = rtti_name(c);
	if (!rtti.starts_with(".?A")) return "";

	qstring out = qstring("??_7") + (rtti.c_str() + strlen(".?AV")) + "6B";
	for (const class_t* base : bases) {
		const qstring name = rtti_name(*base);
		if (!name.starts_with(".?A")) return "";
		out += name.c_str() + strlen(".?AV");
	}
	out += "@";

	const qstring text = demangle(out);
	if (text.find(c.name + "::`vftable'") == qstring::npos) return "";
	for (const class_t* base : bases)
		if (text.find(qstring("`") + base->name + "'") == qstring::npos)
			return "";

	return out;
}

qstring mangle_vtable(const class_t& c, sval_t offset) {
	const qstring rtti = rtti_name(c);
	if (rtti.empty() || rtti[0] == '.') return "";
	const qstring scope = itanium_scope(c, rtti);
	if (scope.empty()) return "";

	qstring member = "vftable";
	if (offset != 0) member.cat_sprnt("_%04" FMT_EA "X", offset);
	qstring out;
	out.sprnt(
		"_Z%s%u%sE", scope.c_str(), unsigned(member.length()), member.c_str());

	return demangle(out).empty() ? qstring() : out;
}

} // namespace classic
