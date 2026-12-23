/**
 * @file msvc_throws.cpp
 * @brief MSVC throw information: `throw x` passes the runtime a ThrowInfo, with
 * the destructor of the object and the types it can be caught as, its own first
 *
 * - ThrowInfo: `attributes, destructor, forward compat, CatchableTypeArray`
 * - CatchableTypeArray: `count, CatchableType[]`
 * - CatchableType: `properties, type descriptor, { mdisp, pdisp, vdisp }, size,
 *   copy constructor`
 */
#include "sources.hpp"
#include "db/names.hpp"
#include "db/read.hpp"
#include "db/segments.hpp"

namespace classic {

namespace {

constexpr uint32 MAX_CATCHABLE = 64;
constexpr uint32 MAX_ATTRIBUTES = 0x1F;

/** @brief A reference that may be null, but otherwise has to be to code */
bool is_func_or_null(ea_t field) {
	return get_dword(field) == 0 || is_func_target(msvc_ref(field));
}

bool is_catchable_type(ea_t ea) {
	return is_loaded(ea) && get_dword(ea) <= MAX_ATTRIBUTES &&
		   get_dword(ea + 20) != 0 && is_func_or_null(ea + 24);
}

/**
 * @brief Finds the ThrowInfo of the class caught as @p type first: thrown as
 * itself, not as something derived from it
 */
ea_t find_throw_info(const pointer_index_t& index, ea_t type) {
	for (const pointer_t& entry : msvc_refs_to(index, type)) {
		const ea_t array = entry.at - 4;
		const uint32 count = get_dword(array);
		if (count == 0 || count > MAX_CATCHABLE) continue;

		for (const pointer_t& ref : msvc_refs_to(index, array)) {
			const ea_t info = ref.at - 12;
			if (is_loaded(info) && get_dword(info) <= MAX_ATTRIBUTES &&
				is_func_or_null(info + 4))
				return info;
		}
	}
	return BADADDR;
}

void add_method(class_t& c, ea_t field, method_kind_t kind) {
	const ea_t ea = msvc_ref(field);
	if (ea == BADADDR) return;
	const qstring name = ctor_name(c.name);
	c.methods.push_back(
		{ ea, kind == method_kind_t::DTOR ? qstring("~") + name : name, kind });
}

} // namespace

void scan_msvc_throws(const pointer_index_t& index, class_list_t& out) {
	for (class_t& c : out.classes) {
		if (msvc_class_name(c.typeinfo).empty()) continue;

		for (const pointer_t& ref : msvc_refs_to(index, c.typeinfo)) {
			const ea_t type = ref.at - 4;
			if (!is_catchable_type(type)) continue;
			const ea_t info = find_throw_info(index, type);
			if (info == BADADDR) continue;

			c.evidence |= EV_THROW;
			c.size = get_dword(type + 20);
			add_method(c, type + 24, method_kind_t::CTOR);
			add_method(c, info + 4, method_kind_t::DTOR);
			break;
		}
	}
}

} // namespace classic
