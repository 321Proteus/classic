#include "virtual_methods.hpp"
#include <algorithm>
#include <set>

namespace classic {

namespace {

/** @brief The slots one function is in */
struct uses_t {
	std::vector<virtual_method_t> all;

	void add(const virtual_method_t& m) {
		for (const virtual_method_t& other : all)
			if (other.node == m.node && other.slot == m.slot) return;
		all.push_back(m);
	}

	/** @brief What the function is for, or nothing if that isn't clear */
	std::optional<virtual_method_t> get() const;
};

std::optional<virtual_method_t> uses_t::get() const {
	virtual_method_t out = all.front();
	for (const virtual_method_t& m : all)
		if (m.node->cls != out.node->cls || m.is_thunk != out.is_thunk ||
			m.gets_object != out.gets_object ||
			(!m.gets_object && m.node != out.node))
			return {};
	if (all.size() == 1) return out;

	// the slots are of one method if they have one name at most. Prefer the
	// first vtable
	std::set<qstring> names;
	size_t unnamed = 0;
	const virtual_method_t* best = nullptr;
	for (const virtual_method_t& m : all) {
		const qstring& name = m.get_slot()->type.method;
		if (name.empty()) {
			unnamed++;
			continue;
		}
		names.insert(name);
		if (best == nullptr || m.node->offset < best->node->offset) best = &m;
	}
	if (names.size() == 1 && unnamed == 0) return *best;
	out.slot.reset();
	return out;
}

} // namespace

std::map<ea_t, virtual_method_t> find_virtual_methods(
	const vtable_tree_t& vtables, bool msvc) {
	std::map<ea_t, uses_t> uses;
	for (const auto& [key, node] : vtables.nodes()) {
		if (node.ea == BADADDR) continue;

		for (size_t i = 0; i < node.slots.size(); i++) {
			const slot_t& slot = node.slots[i];
			const vtable_node_t& from = node.implementer(i);
			virtual_method_t m{ &from, i };
			m.is_thunk = slot.target != BADADDR;
			m.gets_object = from.offset == 0;
			uses[slot.ea].add(m);

			if (!m.is_thunk || slot.adjust != -from.offset) continue;
			m.is_thunk = false;
			m.gets_object = true;
			uses[slot.target].add(m);
		}
	}

	std::map<ea_t, virtual_method_t> out;
	for (const auto& [ea, u] : uses) {
		const std::optional<virtual_method_t> m = u.get();
		// Itanium compilers always make thunks. This is something else
		if (m && (msvc || m->gets_object || m->is_thunk)) out.emplace(ea, *m);
	}

	return out;
}

} // namespace classic
