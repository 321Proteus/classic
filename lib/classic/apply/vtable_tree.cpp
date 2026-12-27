#include "vtable_tree.hpp"
#include "classic/db/names.hpp"
#include "classic/db/segments.hpp"
#include "classic/scan/sources.hpp"
#include <algorithm>
#include <cctype>
#include <name.hpp>
#include <set>

namespace classic {

namespace {

constexpr char DESTRUCTOR[] = "destructor";

bool is_identifier(const qstring& s) {
	auto is_valid = [](char c) { return isalnum(uchar(c)) || c == '_'; };
	return !s.empty() && !isdigit(uchar(s[0])) &&
		   std::all_of(s.begin(), s.end(), is_valid);
}

/** @brief Whether @p name is a dummy REverb gives: `vfunc12` */
bool is_dummy(const qstring& name) {
	constexpr char PREFIX[] = "vfunc";
	return name.starts_with(PREFIX) &&
		   isdigit(uchar(name.c_str()[sizeof(PREFIX) - 1]));
}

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
			!split_scope(get_name(ea), &scope, &name) || is_dummy(name) ||
			!is_identifier(name))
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

/** @brief Makes the name of @p slot differ from those of the slots before */
void make_unique(std::vector<qstring>& names, size_t slot) {
	auto is_used = [&](const qstring& name) {
		return std::find(names.begin(), names.begin() + slot, name) !=
			   names.begin() + slot;
	};
	qstring& name = names[slot];
	if (!is_used(name)) return;
	// Itanium vtables have two
	if (name == DESTRUCTOR) name = "deleting_destructor";
	if (is_used(name)) name.cat_sprnt("_%u", unsigned(slot)); // an overload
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
		   n->parent->slots[slot] == slots[slot])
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
				node.slots.push_back(read_slot(vt.ea + i * ptr_size()));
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
			if (node.slots[i] != child.slots[i]) node.slots[i] = BADADDR;
	}
	if (std::distance(first, last) == 1)
		std::fill(node.slots.begin(), node.slots.end(), BADADDR);
}

void vtable_tree_t::name_slots() {
	const function_names_t functions(list_);

	// a name in any class is the one of all that have the slot
	using votes_t = std::map<qstring, size_t>;
	std::map<std::pair<const vtable_node_t*, size_t>, votes_t> votes;
	for (const auto& [key, node] : nodes_) {
		const auto family = with_bases(list_, node.cls);
		for (size_t i = 0; i < node.slots.size(); i++) {
			if (node.slots[i] == BADADDR) continue;
			const qstring name = functions.get(node.slots[i], family);
			if (!name.empty()) votes[{ &node.introducer(i), i }][name]++;
		}
	}

	for (auto& [key, node] : nodes_) {
		for (size_t i = 0; i < node.slots.size(); i++) {
			qstring name;
			size_t most = 0;
			const auto it = votes.find({ &node.introducer(i), i });
			if (it != votes.end())
				for (const auto& [n, count] : it->second)
					if (count > most) {
						name = n;
						most = count;
					}
			if (name.empty()) name.sprnt("method_%u", unsigned(i));
			node.names.push_back(name);
			make_unique(node.names, i);
		}
	}
}

} // namespace classic
