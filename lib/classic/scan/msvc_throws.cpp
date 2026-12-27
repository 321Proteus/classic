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
#include "classic/db/names.hpp"
#include "classic/db/read.hpp"
#include "classic/db/segments.hpp"
#include <algorithm>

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
 * @param out_array the CatchableTypeArray
 */
ea_t find_throw_info(const pointer_index_t& index, ea_t type, ea_t* out_array) {
	for (const pointer_t& entry : msvc_refs_to(index, type)) {
		const ea_t array = entry.at - 4;
		const uint32 count = get_dword(array);
		if (count == 0 || count > MAX_CATCHABLE) continue;

		for (const pointer_t& ref : msvc_refs_to(index, array)) {
			const ea_t info = ref.at - 12;
			if (is_loaded(info) && get_dword(info) <= MAX_ATTRIBUTES &&
				is_func_or_null(info + 4)) {
				*out_array = array;
				return info;
			}
		}
	}
	return BADADDR;
}

void add_method(class_t& c, ea_t field, method_kind_t kind) {
	const ea_t ea = msvc_ref(field);
	if (ea == BADADDR) return;
	auto same = [&](const method_t& m) { return m.ea == ea; };
	if (std::any_of(c.methods.begin(), c.methods.end(), same)) return;
	const qstring name = ctor_name(c.name);
	c.methods.push_back(
		{ ea, kind == method_kind_t::DTOR ? qstring("~") + name : name, kind });
}

void add_catchable_type(class_list_t& out, ea_t type) {
	if (!is_catchable_type(type)) return;
	class_t* c = out.find(msvc_ref(type + 4));
	if (c == nullptr) return;
	c->evidence |= EV_THROW;
	c->size = get_dword(type + 20);
	add_method(*c, type + 24, method_kind_t::CTOR);
}

} // namespace

void scan_msvc_throws(const pointer_index_t& index, class_list_t& out) {
	for (class_t& c : out.classes) {
		if (msvc_class_name(c.typeinfo).empty()) continue;

		for (const pointer_t& ref : msvc_refs_to(index, c.typeinfo)) {
			const ea_t type = ref.at - 4;
			if (!is_catchable_type(type)) continue;
			ea_t array;
			const ea_t info = find_throw_info(index, type, &array);
			if (info == BADADDR) continue;

			add_method(c, info + 4, method_kind_t::DTOR);
			// itself, then the bases it can be caught as
			const uint32 count = get_dword(array);
			for (uint32 i = 0; i < count; i++)
				add_catchable_type(out, msvc_ref(array + 4 + 4 * i));

			// The only way to know the bases of a class without a vtable. If
			// there are more, some may be bases of the others
			const ea_t base = count == 2 ? msvc_ref(array + 8) : BADADDR;
			if (c.bases.empty() && is_catchable_type(base)) {
				const ea_t td = msvc_ref(base + 4);
				const bool is_virtual = get_dword(base + 12) != uint32(-1);
				const qstring name = msvc_class_name(td);

				if (!name.empty())
					c.bases.push_back({ name, td,
						is_virtual ? UNKNOWN_OFFSET
								   : sval_t(get_dword(base + 8)),
						is_virtual });
			}

			break;
		}
	}
}

} // namespace classic
