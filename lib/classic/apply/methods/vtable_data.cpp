#include "vtable_data.hpp"
#include "classic/apply/class_types.hpp"
#include "classic/db/read.hpp"
#include "classic/scan/sources.hpp"
#include "classic/util/log.hpp"
#include "mangle.hpp"
#include <algorithm>
#include <cstring>
#include <map>
#include <name.hpp>
#include <optional>
#include <typeinf.hpp>

namespace classic {

namespace {

/** @brief A vtable pointer in an object, and how MSVC tells it from others */
struct vptr_t {
	sval_t offset;
	/** The bases in the name of the vtable: {for `Base'} */
	std::vector<const class_t*> bases;
	const class_t* next; /**< Added to the name if it isn't unique */
};

/**
 * @brief Names vtables like MSVC: by the base each is for, but only if the
 * class has several. A derived class keeps the names of its base, and adds a
 * base to those that would be the same
 */
class vptr_names_t {
public:
	vptr_names_t(const class_list_t& list, const vtable_tree_t& vtables)
		: list_(list), vtables_(vtables) {}

	/** @brief The bases in the name of the vtable of @p cls at @p offset, or
	 * nothing if that isn't clear */
	std::optional<std::vector<const class_t*>> find(
		const class_t& cls, sval_t offset) {
		// where virtual bases are isn't known
		if (list_.has_virtual_bases(cls)) return {};

		std::optional<std::vector<const class_t*>> out;
		for (const vptr_t& p : vptrs_of(cls)) {
			if (p.offset != offset) continue;
			if (out) return {};
			out = p.bases;
		}
		return out;
	}

private:
	const class_list_t& list_;
	const vtable_tree_t& vtables_;
	std::map<const class_t*, std::vector<vptr_t>> known_;

	const std::vector<vptr_t>& vptrs_of(const class_t& cls);
	static void make_unique(std::vector<vptr_t>& vptrs);
};

const std::vector<vptr_t>& vptr_names_t::vptrs_of(const class_t& cls) {
	const auto [it, is_new] = known_.try_emplace(&cls);
	if (!is_new) return it->second; // broken RTTI may loop

	std::vector<vptr_t> out;
	for (const base_t& b : cls.bases) {
		const class_t* base = list_.find_base(b);
		if (base == nullptr || b.offset == UNKNOWN_OFFSET) continue;
		for (vptr_t p : vptrs_of(*base)) {
			p.offset += b.offset;
			if (p.bases.empty() || p.bases.back() != base) p.next = base;
			out.push_back(p);
		}
	}

	const bool in_base = std::any_of(
		out.begin(), out.end(), [](const vptr_t& p) { return p.offset == 0; });
	if (!in_base && vtables_.find(&cls, 0) != nullptr)
		out.push_back({ 0, {}, &cls });

	make_unique(out);
	return it->second = out;
}

void vptr_names_t::make_unique(std::vector<vptr_t>& vptrs) {
	for (bool changed = true; changed;) {
		changed = false;

		std::map<std::vector<const class_t*>, int> uses;
		for (const vptr_t& p : vptrs)
			uses[p.bases]++;

		for (vptr_t& p : vptrs) {
			if (p.next == nullptr || uses[p.bases] == 1) continue;
			p.bases.push_back(p.next);
			p.next = nullptr;
			changed = true;
		}
	}
}

/** @brief Whether @p name is what IDA calls a vtable if the name from the RTTI
 * is taken: `??_7A@@6B@_0`. It can't be demangled */
bool is_numbered(const qstring& name) {
	const size_t end = name.rfind('_');
	return name.starts_with("??_7") && end != qstring::npos &&
		   end + 1 < name.length() && name[end - 1] == '@' &&
		   strspn(&name[end + 1], "0123456789") == name.length() - end - 1;
}

enum class result_t { DONE, KEPT, FAILED };

result_t set_vtable_name(ea_t ea, const qstring& name) {
	const bool is_free = !has_user_name(get_flags(ea));
	if (!is_free && !is_numbered(get_name(ea))) return result_t::KEPT;
	if (name.empty()) return result_t::FAILED;
	// of another class with the same name: a number is all there is
	if (!is_free && get_name_ea(BADADDR, name.c_str()) != BADADDR)
		return result_t::KEPT;

	// SN_FORCE adds a number if there are several
	const int flags = SN_NOWARN | SN_NOCHECK | SN_FORCE | SN_AUTO;
	return set_name(ea, name.c_str(), flags) ? result_t::DONE
											 : result_t::FAILED;
}

/** @brief Whether something in the @p size bytes at @p ea is typed or named */
bool is_in_use(ea_t ea, asize_t size) {
	tinfo_t type;
	const flags64_t flags = get_flags(ea);

	if (is_tail(flags) || is_struct(flags)) return true;

	// a deleted type leaves a reference to nothing
	if (get_tinfo(&type, ea) && type.get_realtype() != BT_UNK) return true;

	for (asize_t i = ptr_size(); i < size; i += ptr_size())
		if (has_user_name(get_flags(ea + i))) return true;
	return false;
}

result_t set_vtable_type(const vtable_node_t& node) {
	const asize_t size = node.slots.size() * ptr_size();
	tinfo_t type;
	// one from a library may be of another version of the class
	if (!type.get_named_type(get_idati(), vtable_type_name(node).c_str()) ||
		!type.is_struct() || type.get_size() != size)
		return result_t::FAILED;

	if (is_in_use(node.ea, size)) return result_t::KEPT;

	return apply_tinfo(node.ea, type, TINFO_DEFINITE) ? result_t::DONE
													  : result_t::FAILED;
}

} // namespace

void set_vtable_types(const class_list_t& list, const vtable_tree_t& vtables,
	const std::set<const class_t*>& classes) {
	std::map<ea_t, int> uses;
	for (const auto& [key, node] : vtables.nodes())
		uses[node.ea]++;

	const bool msvc = is_msvc(list);
	vptr_names_t vptrs(list, vtables);
	size_t typed = 0, named = 0, no_type = 0, no_name = 0;

	for (const auto& [key, node] : vtables.nodes()) {
		const class_t& c = *node.cls;
		if (classes.count(&c) == 0 || list.is_ambiguous(c.name) ||
			node.ea == BADADDR || node.slots.empty() || uses[node.ea] > 1)
			continue;

		const result_t type = set_vtable_type(node);
		typed += type == result_t::DONE;
		no_type += type == result_t::FAILED;

		qstring name;
		if (!msvc) name = mangle_vtable(c, node.offset);
		else if (const auto bases = vptrs.find(c, node.offset))
			name = mangle_vtable(c, *bases);

		const result_t result = set_vtable_name(node.ea, name);
		named += result == result_t::DONE;
		no_name += result == result_t::FAILED;
	}

	cl_log("%u vtables got a type and %u a name, %u have no type that fits, %u "
		   "no clear name",
		unsigned(typed), unsigned(named), unsigned(no_type), unsigned(no_name));
}

} // namespace classic
