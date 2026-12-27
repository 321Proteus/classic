#pragma once

/**
 * @file vtable_tree.hpp
 * @brief Which vtables override which, and the names of their slots
 */
#include "classic/scan/classes.hpp"

namespace classic {

/** @brief The virtual methods of the subobject of @p cls at @p offset */
struct vtable_node_t {
	const class_t* cls;
	sval_t offset;
	/** BADADDR if the binary has none, and it is known from derived classes */
	ea_t ea = BADADDR;
	/** The one of the base class it extends */
	const vtable_node_t* parent = nullptr;
	std::vector<ea_t> slots = {}; /**< BADADDR where the function isn't known */
	/** The same as in the base. `method_N` if nothing better is known */
	std::vector<qstring> names = {};

	/** @brief The vtable @p slot is from: of this class, or of a base */
	const vtable_node_t& introducer(size_t slot) const;
	/** @brief The topmost class that has this function in @p slot */
	const vtable_node_t& implementer(size_t slot) const;
};

class vtable_tree_t {
public:
	explicit vtable_tree_t(const class_list_t& list);

	/** @brief Null if there are no virtual methods at @p offset */
	const vtable_node_t* find(const class_t* cls, sval_t offset) const;
	/** @brief All the vtables of @p cls, by offset */
	std::vector<const vtable_node_t*> all_of(const class_t* cls) const;

	using nodes_t = std::map<std::pair<const class_t*, sval_t>, vtable_node_t>;
	const nodes_t& nodes() const { return nodes_; }

private:
	using children_t =
		std::multimap<const vtable_node_t*, const vtable_node_t*>;

	const class_list_t& list_;
	nodes_t nodes_;

	void add_missing();
	bool is_polymorphic(const class_t& cls, sval_t offset) const;
	const vtable_node_t* find_parent(const vtable_node_t& node) const;
	void guess_slots(vtable_node_t& node, const children_t& children);
	void name_slots();
};

} // namespace classic
