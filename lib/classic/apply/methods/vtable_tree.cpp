#include "vtable_tree.hpp"
#include "classic/apply/class_types.hpp"
#include "classic/db/names.hpp"
#include "classic/db/segments.hpp"
#include "classic/scan/code/trace.hpp"
#include "classic/scan/sources.hpp"
#include <algorithm>
#include <cctype>
#include <name.hpp>
#include <set>

namespace classic {

namespace {

bool is_identifier(const qstring& s) {
	auto is_valid = [](char c) { return isalnum(uchar(c)) || c == '_'; };
	return !s.empty() && !isdigit(uchar(s[0])) &&
		   std::all_of(s.c_str(), s.c_str() + s.length(), is_valid);
}

} // namespace

/** @brief The names functions have as methods of a class */
class function_names_t {
public:
	explicit function_names_t(const class_list_t& list) {
		for (const class_t& c : list.classes)
			for (const method_t& m : c.methods)
				methods_.emplace(m.ea, std::make_pair(&c, &m));
	}

	/**
	 * @brief The name of @p ea, or empty
	 * @param family the class with the vtable and its bases: the linker merges
	 * functions with the same code, so it may be the name of any other
	 */
	qstring get(ea_t ea, const std::set<const class_t*>& family) const {
		const auto [first, last] = methods_.equal_range(ea);
		for (auto it = first; it != last; ++it) {
			const auto& [cls, m] = it->second;
			if (family.count(cls) == 0) continue;
			if (m->kind == method_kind_t::DTOR && (m->sure || !m->from_code))
				return DESTRUCTOR;
			if (m->kind == method_kind_t::METHOD && is_identifier(m->name))
				return m->name;
		}

		// a plain one, by the user or another plugin
		qstring scope, name;
		if (has_auto_name(get_flags(ea)) ||
			!split_scope(get_name(ea), &scope, &name) ||
			is_dummy_method(name) || !is_identifier(name))
			return "";
		for (const class_t* cls : family)
			if (cls->name == scope)
				return name == qstring("_") + ctor_name(scope) ? DESTRUCTOR
															   : name;
		return "";
	}

private:
	std::multimap<ea_t, std::pair<const class_t*, const method_t*>> methods_;
};

namespace {

std::set<const class_t*> with_bases(
	const class_list_t& list, const class_t* cls) {
	std::set<const class_t*> out{ cls };
	std::vector<const class_t*> pending{ cls };
	while (!pending.empty()) {
		const class_t* c = pending.back();
		pending.pop_back();
		for (const base_t& b : c->bases)
			if (const class_t* p = list.find_base(b);
				p != nullptr && out.insert(p).second)
				pending.push_back(p);
	}
	return out;
}

/** @brief Makes the name of slot @p slot differ from those before */
void make_unique(std::vector<slot_t>& slots, size_t slot) {
	auto is_used = [&](const qstring& name) {
		return std::any_of(slots.begin(), slots.begin() + slot,
			[&](const slot_t& s) { return s.name == name; });
	};
	qstring& name = slots[slot].name;
	if (!is_used(name)) return;
	// Itanium vtables have two
	if (name == DESTRUCTOR) name = "deleting_destructor";
	if (is_used(name)) name.cat_sprnt("_%u", unsigned(slot)); // an overload
}

/** @brief Reads a slot of the subobject at @p offset */
slot_t read(ea_t ea, sval_t offset) {
	slot_t out;
	out.ea = read_slot(ea);
	func_t* f = offset == 0 || !can_trace() ? nullptr : get_func(out.ea);
	constexpr asize_t MAX_THUNK = 32;
	if (f == nullptr || f->start_ea != out.ea || f->size() > MAX_THUNK)
		return out;

	const std::vector<event_t> events = trace_function(f, {}).events;
	if (events.size() != 1 || events[0].kind != event_t::CALL) return out;
	const value_t& object = events[0].object;
	if (object.kind != value_t::ARG || object.id != 0 || object.off == 0)
		return out;
	out.target = events[0].target;
	out.adjust = object.off;
	return out;
}

} // namespace

const vtable_node_t& vtable_node_t::introducer(size_t slot) const {
	const vtable_node_t* n = this;
	while (n->parent != nullptr && slot < n->parent->slots.size())
		n = n->parent;
	return *n;
}

const vtable_node_t& vtable_node_t::implementer(size_t slot) const {
	const vtable_node_t* n = this;
	while (n->parent != nullptr && slot < n->parent->slots.size() &&
		   n->parent->slots[slot].ea == slots[slot].ea)
		n = n->parent;
	return *n;
}

vtable_tree_t::vtable_tree_t(const class_list_t& list) : list_(list) {
	for (const class_t& c : list.classes) {
		for (const vtable_t& vt : c.vtables) {
			if (vt.kind != vtable_kind_t::OWN || vt.offset == UNKNOWN_OFFSET)
				continue;
			vtable_node_t node{ &c, vt.offset };
			node.ea = vt.ea;
			for (size_t i = 0; i < vt.slots; i++)
				node.slots.push_back(read(vt.ea + i * ptr_size(), vt.offset));
			nodes_.emplace(std::make_pair(&c, vt.offset), node);
		}
	}
	add_missing();

	children_t children;
	for (auto& [key, node] : nodes_) {
		node.parent = find_parent(node);
		if (node.parent != nullptr) children.emplace(node.parent, &node);
	}
	for (auto& [key, node] : nodes_)
		guess_slots(node, children);

	check_thunks();
	const function_names_t functions(list_);
	read_types(functions);
	find_methods(functions);
	find_methods_by_thunks();
	name_slots();
}

const vtable_node_t* vtable_tree_t::find(
	const class_t* cls, sval_t offset) const {
	const auto it = nodes_.find({ cls, offset });
	return it == nodes_.end() ? nullptr : &it->second;
}

std::vector<const vtable_node_t*> vtable_tree_t::all_of(
	const class_t* cls) const {
	std::vector<const vtable_node_t*> out;
	for (auto it = nodes_.lower_bound({ cls, 0 });
		it != nodes_.end() && it->first.first == cls; ++it)
		out.push_back(&it->second);
	return out;
}

/** @brief Whether @p cls is known to have virtual methods at @p offset */
bool vtable_tree_t::is_polymorphic(const class_t& cls, sval_t offset) const {
	if (find(&cls, offset) != nullptr) return true;
	for (const vtable_t& vt : cls.vtables)
		if (vt.offset == offset) return true;
	return std::any_of(
		cls.bases.begin(), cls.bases.end(), [&](const base_t& b) {
			if (b.is_virtual || b.offset == UNKNOWN_OFFSET) return false;
			const class_t* base = list_.find_base(b);
			return base != nullptr && base != &cls &&
				   is_polymorphic(*base, offset - b.offset);
		});
}

/** @brief The direct base that @p offset is in, null if several may be */
static const base_t* base_at(const class_t& cls, sval_t offset) {
	const base_t* found = nullptr;
	bool is_only = false;
	for (const base_t& b : cls.bases) {
		if (b.is_virtual || b.offset == UNKNOWN_OFFSET || b.offset > offset)
			continue;
		if (found != nullptr && b.offset < found->offset) continue;
		is_only = found == nullptr || b.offset > found->offset;
		found = &b;
	}
	return is_only ? found : nullptr;
}

/**
 * @brief Adds the vtables that aren't in the binary: abstract classes often
 * have none, but those of derived classes start with the same slots
 */
void vtable_tree_t::add_missing() {
	const bool msvc = is_msvc(list_);
	std::vector<std::pair<const class_t*, sval_t>> pending;
	for (const auto& [key, node] : nodes_)
		pending.push_back(key);

	while (!pending.empty()) {
		const auto [cls, offset] = pending.back();
		pending.pop_back();

		const base_t* b = base_at(*cls, offset);
		const class_t* base = b == nullptr ? nullptr : list_.find_base(*b);
		// one that has vtables has none at this offset, unless it isn't clear
		// which are its own
		if (base == nullptr || std::any_of(base->vtables.begin(),
								   base->vtables.end(), [](const vtable_t& vt) {
									   return vt.kind == vtable_kind_t::OWN;
								   }))
			continue;
		const sval_t inside = offset - b->offset;
		// An empty base may be at the start of a class that has the first
		// virtual methods. MSVC puts it after the vtable pointer
		if (!msvc && offset == 0 && !is_polymorphic(*base, inside)) continue;

		const std::pair<const class_t*, sval_t> key{ base, inside };
		if (nodes_.emplace(key, vtable_node_t{ base, inside }).second)
			pending.push_back(key);
	}
}

const vtable_node_t* vtable_tree_t::find_parent(
	const vtable_node_t& node) const {
	for (const base_t& b : node.cls->bases) {
		if (b.is_virtual || b.offset == UNKNOWN_OFFSET) continue;
		const class_t* base = list_.find_base(b);
		if (base == nullptr || base == node.cls) continue;
		const vtable_node_t* p = find(base, node.offset - b.offset);
		// without a parent it is of a virtual base, which is elsewhere here
		if (p != nullptr && (p->offset == 0 || find_parent(*p) != nullptr))
			return p;
	}
	return nullptr;
}

/** @brief A vtable that isn't in the binary has at most the slots all derived
 * classes have, and a function several of them have is likely its own */
void vtable_tree_t::guess_slots(
	vtable_node_t& node, const children_t& children) {
	if (!node.slots.empty()) return;

	const auto [first, last] = children.equal_range(&node);
	for (auto it = first; it != last; ++it) {
		vtable_node_t& child =
			nodes_.at({ it->second->cls, it->second->offset });
		guess_slots(child, children);
		if (it == first) {
			node.slots = child.slots;
			continue;
		}
		node.slots.resize(std::min(node.slots.size(), child.slots.size()));
		for (size_t i = 0; i < node.slots.size(); i++)
			if (node.slots[i].ea != child.slots[i].ea) node.slots[i] = {};
	}
	if (std::distance(first, last) == 1)
		std::fill(node.slots.begin(), node.slots.end(), slot_t());
}

/** @brief Forgets the targets no vtable has: a method that only calls another
 * one looks like a thunk too */
void vtable_tree_t::check_thunks() {
	std::set<ea_t> methods;
	for (const auto& [key, node] : nodes_)
		for (const slot_t& slot : node.slots)
			methods.insert(slot.ea);
	// that of a base part isn't in a vtable
	for (const class_t& c : list_.classes)
		for (const method_t& m : c.methods)
			if (m.kind == method_kind_t::DTOR) methods.insert(m.ea);
	for (auto& [key, node] : nodes_) {
		for (slot_t& slot : node.slots) {
			if (methods.count(slot.target) != 0) continue;
			slot.target = BADADDR;
			slot.adjust = 0;
		}
	}
}

/** @brief Reads the types of vtables. One of another version of the class, or
 * where IDA lays it out differently than the compiler, has most likely another
 * number of slots */
void vtable_tree_t::read_types(const function_names_t& functions) {
	for (auto& [key, node] : nodes_) {
		std::vector<slot_type_t> types =
			read_slot_types(vtable_type_name(node));
		if (types.empty()) continue;
		const bool is_guess = node.ea == BADADDR;
		if (is_guess
				? types.size() > node.slots.size() || node.cls->bases.size() > 1
				: types.size() != node.slots.size())
			continue;

		const auto family = with_bases(list_, node.cls);
		bool fits = true;
		for (size_t i = 0; fits && i < types.size(); i++) {
			const qstring name = functions.get(node.slots[i].ea, family);
			fits = name.empty() ||
				   (name == DESTRUCTOR) == (types[i].method == DESTRUCTOR);
		}
		if (!fits) continue;
		node.slots.resize(types.size());
		for (size_t i = 0; i < types.size(); i++)
			node.slots[i].type = types[i];
	}
}

namespace {

/** @brief Names for slots. One in any class is that of all that have the slot
 */
class votes_t {
public:
	void add(const vtable_node_t& node, size_t slot, const qstring& name) {
		if (!name.empty()) votes_[{ &node.introducer(slot), slot }][name]++;
	}

	/** @brief The name most classes have for the slot, or empty
	 * @param all whether they have to agree */
	qstring winner(const vtable_node_t& node, size_t slot, bool all) const {
		qstring out;
		size_t most = 0;
		const auto it = votes_.find({ &node.introducer(slot), slot });
		if (it == votes_.end() || (all && it->second.size() > 1)) return out;
		for (const auto& [name, count] : it->second)
			if (count > most) {
				out = name;
				most = count;
			}
		return out;
	}

private:
	std::map<std::pair<const vtable_node_t*, size_t>, std::map<qstring, size_t>>
		votes_;
};

} // namespace

/** @brief Finds the methods of slots by types, or by names of functions */
void vtable_tree_t::find_methods(const function_names_t& functions) {
	votes_t by_type, by_function;
	for (const auto& [key, node] : nodes_) {
		const auto family = with_bases(list_, node.cls);
		for (size_t i = 0; i < node.slots.size(); i++) {
			const slot_t& slot = node.slots[i];
			by_type.add(node, i, slot.type.method);
			if (slot.ea == BADADDR) continue;
			qstring name = functions.get(slot.ea, family);
			if (name.empty() && slot.target != BADADDR)
				name = functions.get(slot.target, family);
			by_function.add(node, i, name);
		}
	}
	for (auto& [key, node] : nodes_) {
		for (size_t i = 0; i < node.slots.size(); i++) {
			qstring& method = node.slots[i].type.method;
			if (method.empty()) method = by_type.winner(node, i, true);
			if (method.empty()) method = by_function.winner(node, i, false);
		}
	}
}

/** @brief Itanium: a method that overrides one of a second base is in the first
 * vtable too, and the other one has a thunk to it */
void vtable_tree_t::find_methods_by_thunks() {
	std::map<ea_t, std::set<qstring>> targets;
	for (const auto& [key, node] : nodes_)
		for (const slot_t& slot : node.slots)
			if (slot.target != BADADDR && !slot.type.method.empty())
				targets[slot.target].insert(slot.type.method);

	votes_t votes;
	for (const auto& [key, node] : nodes_) {
		for (size_t i = 0; i < node.slots.size(); i++) {
			const auto it = targets.find(node.slots[i].ea);
			if (it != targets.end() && it->second.size() == 1)
				votes.add(node, i, *it->second.begin());
		}
	}
	for (auto& [key, node] : nodes_)
		for (size_t i = 0; i < node.slots.size(); i++)
			if (qstring& method = node.slots[i].type.method; method.empty())
				method = votes.winner(node, i, false);
}

void vtable_tree_t::name_slots() {
	for (auto& [key, node] : nodes_) {
		for (size_t i = 0; i < node.slots.size(); i++) {
			slot_t& slot = node.slots[i];
			slot.name = slot.type.method;
			if (slot.name.empty()) slot.name.sprnt("method_%u", unsigned(i));
			make_unique(node.slots, i);
		}
	}
}

} // namespace classic
