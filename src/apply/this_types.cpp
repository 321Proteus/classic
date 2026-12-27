#include "this_types.hpp"
#include "class_types.hpp"
#include "db/names.hpp"
#include "db/read.hpp"
#include "scan/code/trace.hpp"
#include "scan/sources.hpp"
#include "util/log.hpp"
#include <algorithm>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <intel.hpp>
#include <name.hpp>

namespace classic {

namespace {

/** @brief The class of the object each function is called on, null if there are
 * several: the linker merges functions with the same code */
using owners_t = std::map<ea_t, const class_t*>;

void add_owner(owners_t& owners, ea_t ea, const class_t* cls) {
	const auto [it, is_new] = owners.emplace(ea, cls);
	if (!is_new && it->second != cls) it->second = nullptr;
}

owners_t find_owners(const class_list_t& list, const vtable_tree_t& vtables) {
	owners_t out;
	for (const auto& [key, node] : vtables.nodes()) {
		if (node.ea == BADADDR) continue;
		for (size_t i = 0; i < node.slots.size(); i++) {
			const vtable_node_t& from = node.implementer(i);
			// those of other subobjects get a pointer into the object
			add_owner(
				out, node.slots[i], from.offset == 0 ? from.cls : nullptr);
		}
	}
	for (const class_t& c : list.classes) {
		for (const method_t& m : c.methods) {
			if (m.kind == method_kind_t::METHOD || !m.from_code) continue;
			if (m.sure && !m.shared) out.emplace(m.ea, &c);
		}
	}
	return out;
}

/** @brief Whether the binary names the function: IDA knows `this` then */
bool has_symbol(ea_t ea) {
	return !has_auto_name(get_flags(ea)) && !demangle(get_name(ea)).empty();
}

/** @brief The variable for the first argument */
lvar_locator_t first_argument(ea_t function) {
	const int reg = inf_get_filetype() == f_PE ? R_cx : R_di;
	vdloc_t location;
	location.set_reg1(reg2mreg(reg));
	return lvar_locator_t(location, function);
}

bool is_typed(ea_t function, const lvar_locator_t& variable) {
	lvar_uservec_t saved;
	if (!restore_user_lvar_settings(&saved, function)) return false;
	return std::any_of(saved.lvvec.begin(), saved.lvvec.end(),
		[&](const lvar_saved_info_t& v) {
			return v.ll == variable && !v.type.empty();
		});
}

} // namespace

void set_this_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes) {
	if (!is_x64() || !init_hexrays_plugin()) return;

	const bool msvc = is_msvc(list);
	size_t typed = 0, shared = 0;
	for (const auto& [ea, cls] : find_owners(list, vtables)) {
		if (cls == nullptr) {
			shared++;
			continue;
		}
		func_t* f = get_func(ea);
		if (classes.count(cls) == 0 || f == nullptr || f->start_ea != ea ||
			(f->flags & (FUNC_LIB | FUNC_THUNK)) != 0 || is_userti(ea) ||
			has_symbol(ea))
			continue;
		// Itanium: what returns an object by value gets the address for it
		// first, and returns that
		if (!msvc && trace_function(f, {}).returns_this) continue;

		lvar_saved_info_t info;
		info.ll = first_argument(ea);
		info.name = "this";
		tinfo_t type;
		if (is_typed(ea, info.ll) ||
			!type.get_named_type(get_idati(), type_name(*cls).c_str()) ||
			type.is_forward_decl())
			continue;
		info.type.create_ptr(type);
		if (modify_user_lvar_info(ea, MLI_NAME | MLI_TYPE, info)) typed++;
	}
	cl_log("`this` typed in %u methods, %u more belong to several classes",
		unsigned(typed), unsigned(shared));
}

} // namespace classic
