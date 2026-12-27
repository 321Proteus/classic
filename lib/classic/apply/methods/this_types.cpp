#include "this_types.hpp"
#include "classic/apply/class_types.hpp"
#include "classic/db/names.hpp"
#include "classic/db/read.hpp"
#include "classic/scan/code/trace.hpp"
#include "classic/scan/sources.hpp"
#include "classic/util/log.hpp"
#include "prototypes.hpp"
#include <algorithm>
#include <deque>
#include <funcs.hpp>
#include <hexrays.hpp>
#include <intel.hpp>
#include <memory>
#include <name.hpp>
#include <optional>

namespace classic {

namespace {

/** @brief Whether the binary names the function: IDA knows `this` then */
bool has_symbol(ea_t ea) {
	return !has_auto_name(get_flags(ea)) && !demangle(get_name(ea)).empty();
}

/** @brief The register with `this`, or none if it is on the stack */
std::optional<int> this_register() {
	constexpr int X0 = 129; // R0 is 0
	if (PH.id == PLFM_ARM) return inf_is_64bit() ? X0 : 0;
	if (inf_get_filetype() == f_PE) return R_cx;
	return inf_is_64bit() ? std::optional<int>(R_di) : std::nullopt;
}

/** @brief Where the decompiler has `this` */
std::optional<vdloc_t> this_location(func_t* f) {
	vdloc_t out;
	if (const std::optional<int> reg = this_register()) {
		out.set_reg1(reg2mreg(*reg));
		return out;
	}

	hexrays_failure_t failure;
	const std::unique_ptr<mba_t> code(gen_microcode(
		mba_ranges_t(f), &failure, nullptr, DECOMP_NO_WAIT, MMAT_GENERATED));
	if (code == nullptr) return {};

	out.set_stkoff(code->inargoff);
	return out;
}

/** @brief Whether the first argument may be the address for an object the
 * method returns. 32-bit ARM code doesn't tell it from `this` */
bool may_return_object(func_t* f) {
	const trace_t t = trace_function(f, {});
	return t.returns_object || (is_arm32() && t.returns_this());
}

bool is_typed(ea_t function, const lvar_locator_t& variable) {
	lvar_uservec_t saved;
	if (!restore_user_lvar_settings(&saved, function)) return false;
	return std::any_of(saved.lvvec.begin(), saved.lvvec.end(),
		[&](const lvar_saved_info_t& v) {
			return v.ll == variable && !v.type.empty();
		});
}

/** @brief `this` of @p m, or empty if its class has no type */
tinfo_t this_type(const virtual_method_t& m) {
	tinfo_t cls;
	if (!cls.get_named_type(get_idati(), type_name(*m.node->cls).c_str()) ||
		cls.is_forward_decl())
		return {};

	ptr_type_data_t ptr;
	ptr.obj_type = cls;
	if (!m.gets_object) { // it points inside the object
		ptr.parent = cls;
		ptr.delta = int32(m.node->offset);
		ptr.taptr_bits |= TAPTR_SHIFTED;
	}

	tinfo_t out;
	out.create_ptr(ptr);
	return out;
}

/** @brief Sets the type of `this` only: the decompiler finds the others */
bool set_this(func_t* f, const tinfo_t& type) {
	const std::optional<vdloc_t> location = this_location(f);
	if (!location) return false;
	lvar_saved_info_t info;

	info.ll = lvar_locator_t(*location, f->start_ea);
	info.name = "this";
	info.type = type;

	return !is_typed(f->start_ea, info.ll) &&
		   modify_user_lvar_info(f->start_ea, MLI_NAME | MLI_TYPE, info);
}

} // namespace

void set_this_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes) {
	if (!can_trace() || !init_hexrays_plugin()) return;

	const bool msvc = is_msvc(list);
	std::map<ea_t, virtual_method_t> methods =
		find_virtual_methods(vtables, msvc);

	// constructors and destructors return nothing or `this`
	std::set<ea_t> special;
	std::deque<vtable_node_t> objects;
	for (const class_t& c : list.classes) {
		for (const method_t& m : c.methods) {
			if (m.kind == method_kind_t::METHOD || !m.sure) continue;
			special.insert(m.ea);
			if (!m.from_code || m.shared || methods.count(m.ea) != 0) continue;
			objects.push_back({ &c, 0 });
			methods.emplace(m.ea, virtual_method_t{ &objects.back(), {} });
		}
	}

	size_t typed = 0, whole = 0;
	for (const auto& [ea, m] : methods) {
		func_t* f = get_func(ea);
		if (classes.count(m.node->cls) == 0 || m.is_thunk || f == nullptr ||
			f->start_ea != ea || (f->flags & (FUNC_LIB | FUNC_THUNK)) != 0 ||
			is_userti(ea) || has_symbol(ea))
			continue;
		const tinfo_t self = this_type(m);
		if (self.empty()) continue;

		if (special.count(ea) == 0) {
			const tinfo_t type = make_prototype(ea, m, self, msvc);
			if (!type.empty() && apply_tinfo(ea, type, TINFO_DEFINITE)) {
				whole++;
				continue;
			}
			if (!msvc && may_return_object(f)) continue;
		}
		if (set_this(f, self)) typed++;
	}
	cl_log("%u methods got a prototype, and %u only the type of this",
		unsigned(whole), unsigned(typed));
}

} // namespace classic
