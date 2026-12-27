#include "prototypes.hpp"
#include "classic/db/read.hpp"
#include "classic/scan/code/trace.hpp"
#include <algorithm>
#include <funcs.hpp>

namespace classic {

namespace {

/** @brief The type of the slot in the class of @p m, or in the closest base */
tinfo_t find_type(const virtual_method_t& m) {
	if (!m.slot) return {};
	for (const vtable_node_t* n = m.node;

		n != nullptr && *m.slot < n->slots.size(); n = n->parent) {
		if (const tinfo_t& type = n->slots[*m.slot].type.function;
			!type.empty())
			return type;
	}

	return {};
}

/**
 * @brief Makes the address an object is returned at an argument. C++ passes it
 * for objects of any size if they have a destructor, but IDA only for large
 * ones
 */
bool return_by_address(func_type_data_t& f, ea_t ea, bool msvc) {
	if (!f.rettype.is_udt()) return true;
	if (PH.id != PLFM_386) return false; // no arg

	size_t position = 1; // after `this`
	if (!msvc) {
		if (!inf_is_64bit()) return false;

		if (f.rettype.get_size() > size_t(2 * ptr_size())) return true;
		func_t* func = get_func(ea);

		if (func == nullptr || !trace_function(func, {}).returns_object)
			return false;

		position = 0;
	}

	funcarg_t result;
	result.name = "result";
	result.type.create_ptr(f.rettype);
	f.rettype = result.type;
	f.insert(f.begin() + position, result);
	f.flags &= ~FTI_ARGLOCS;

	return true;
}

} // namespace

tinfo_t make_prototype(
	ea_t ea, const virtual_method_t& m, const tinfo_t& self, bool msvc) {
	func_type_data_t f;
	const tinfo_t type = find_type(m);

	// a deleting destructor has an argument that isn't in the type
	if (m.slot && m.get_slot()->type.method == DESTRUCTOR) return {};
	if (type.empty() || !type.get_func_details(&f)) return {};
	// 32-bit Windows: `this` is in ecx, or on the stack in COM interfaces
	if (msvc && !inf_is_64bit() && f.get_cc() != CM_CC_THISCALL &&
		f.get_cc() != CM_CC_STDCALL)
		return {};
	// whether these are passed by address depends on the class too
	if (std::any_of(f.begin(), f.end(),
			[](const funcarg_t& a) { return a.type.is_udt(); }))
		return {};

	f[0].type = self;
	f[0].name = "this";
	tinfo_t out;
	return return_by_address(f, ea, msvc) && out.create_func(f) ? out
																: tinfo_t();
}

} // namespace classic
