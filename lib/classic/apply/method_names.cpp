#include "method_names.hpp"
#include "classic/scan/sources.hpp"
#include "classic/util/log.hpp"
#include "classic/util/refresh.hpp"
#include "methods/mangle.hpp"
#include "methods/virtual_methods.hpp"
#include <funcs.hpp>
#include <kernwin.hpp>
#include <name.hpp>

namespace classic {

namespace {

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

class namer_t {
public:
	size_t failed = 0;

	/** @brief Names the function at @p ea if it has no name */
	bool set(ea_t ea, const class_t& c, const function_name_t& name) {
		const func_t* f = get_func(ea);
		if (f == nullptr || f->start_ea != ea || !has_dummy_name(get_flags(ea)))
			return false;

		const qstring mangled = mangle(c, name);
		// SN_FORCE adds a number if there are several
		if (!mangled.empty() &&
			set_name(ea, mangled.c_str(),
				SN_NOWARN | SN_NOCHECK | SN_FORCE | SN_AUTO))
			return true;

		failed++;

		return false;
	}
};

/** @brief What to call the function @p m is about */
function_name_t virtual_name(const virtual_method_t& m) {
	const slot_t& slot = *m.get_slot();
	function_name_t out;
	if (m.is_thunk) out.adjust = slot.adjust;
	out.method = slot.type.method;

	if (out.method == DESTRUCTOR) {
		out.kind = method_kind_t::DTOR;

		// Itanium vtables have two, the second one frees the memory. MSVC ones
		// have only that
		const std::vector<slot_t>& slots = m.node->slots;
		const size_t next = *m.slot + 1;
		if (next >= slots.size() || slots[next].type.method != DESTRUCTOR)
			out.variant = variant_t::DELETING;

	} else if (out.method.empty()) {
		if (m.node->offset == 0) out.method = slot.name;
		else
			out.method.sprnt(
				"method_%" FMT_EA "X_%u", m.node->offset, unsigned(*m.slot));
	}

	return out;
}

} // namespace

void name_methods(const class_list_t& list) {
	remove_names();

	namer_t namer;
	size_t special = 0, methods = 0, unsure = 0;
	std::set<ea_t> others;
	std::set<ea_t> pending;

	for (const class_t& c : list.classes) {
		for (const method_t& m : c.methods) {
			if (!m.from_code) continue;

			if (!m.sure || m.shared) {
				(m.shared ? others : pending).insert(m.ea);
				continue;
			}
			others.insert(m.ea);
			if (namer.set(m.ea, c, { m.kind, "", m.variant })) special++;
		}
	}

	const vtable_tree_t vtables(list);
	for (const auto& [ea, m] : find_virtual_methods(vtables, is_msvc(list))) {
		if (!m.slot || others.count(ea) != 0) continue;
		const function_name_t name = virtual_name(m);
		// it stores a vtable, so it isn't likely to be anything else
		if (pending.count(ea) != 0 && name.kind != method_kind_t::DTOR)
			continue;
		pending.erase(ea);
		if (namer.set(ea, *m.node->cls, name))
			(name.kind == method_kind_t::DTOR ? special : methods)++;
	}
	unsure = pending.size();

	cl_log("%u constructors and destructors and %u virtual methods named, %u "
		   "left because they are unsure, %u because of their class name",
		unsigned(special), unsigned(methods), unsigned(unsure),
		unsigned(namer.failed));
	refresh_windows({ BWN_NAMES, BWN_FUNCS, BWN_DISASM });
}

} // namespace classic
