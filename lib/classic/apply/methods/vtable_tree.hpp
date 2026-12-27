#pragma once

/**
 * @file vtable_tree.hpp
 * @brief Which vtables override which, and the names of their slots
 */
#include "classic/scan/classes.hpp"
#include "slot_types.hpp"

namespace classic {

struct slot_t {
	ea_t ea = BADADDR; /**< BADADDR if the function isn't known */
	/** The method, if @p ea is a thunk that adds @p adjust to `this` first */
	ea_t target = BADADDR;
	sval_t adjust = 0;
	/** In the vtable type, the same as in the base. `method_N` if nothing
	 * better is known */
	qstring name = {};
	slot_type_t type = {}; /**< Its method is known if any class says it */
};

/** @brief The virtual methods of the subobject of @p cls at @p offset */
struct vtable_node_t {
	const class_t* cls;
	sval_t offset;
	/** BADADDR if the binary has none, and it is known from derived classes */
	ea_t ea = BADADDR;
	/** The one of the base class it extends */
	const vtable_node_t* parent = nullptr;
	std::vector<slot_t> slots = {};

	/** @brief The vtable @p slot is from: of this class, or of a base */
	const vtable_node_t& introducer(size_t slot) const;
	/** @brief The topmost class that has this function in @p slot */
	const vtable_node_t& implementer(size_t slot) const;
};

class function_names_t;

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
	void check_thunks();
	void read_types(const function_names_t& functions);
	void find_methods(const function_names_t& functions);
	void find_methods_by_thunks();
	void name_slots();
};

} // namespace classic
