#pragma once

/**
 * @file code.hpp
 * @brief The functions that store vtables in objects, and those that call them
 */
#include "classic/scan/classes.hpp"
#include "trace.hpp"
#include <set>

namespace classic {

/** @brief The C++ ABI of the binary */
struct abi_t {
	bool msvc;
	/** Constructors and destructors return `this`: MSVC, 32-bit ARM and Apple's
	 * ARM64. Only constructors and virtual destructors for MSVC */
	bool returns_this;
};
abi_t find_abi(const class_list_t& list);

/** @brief A function that stores a vtable at the start of `this`, what
 * constructors and destructors do */
struct candidate_t {
	const trace_t* trace;
	/** The classes of these vtables in the order of the stores, no repeats */
	std::vector<const class_t*> classes;
	size_t first_store, last_store; /**< Indexes of events in the trace */
	std::vector<ea_t> forwarders;	/**< Functions that only call this one */
};

class code_t {
public:
	code_t(const class_list_t& list, const abi_t& abi);

	const std::map<ea_t, trace_t>& traces() const { return traces_; }
	const std::map<ea_t, candidate_t>& candidates() const {
		return candidates_;
	}

	/** @brief The class with the vtable at @p ea */
	const class_t* class_of(ea_t ea) const { return vtables_.at(ea).cls; }
	/** @brief Whether the vtable at @p ea is the one of whole objects */
	bool is_primary(ea_t ea) const;
	/** @brief The function a call goes to, without thunks and forwarders */
	ea_t resolve(ea_t function) const;
	/** @brief The classes that have the function @p ea in a vtable */
	std::vector<const class_t*> slot_owners(ea_t ea) const;

	/** @brief Traces the functions that call @p function too
	 * @param only_virtual only those in vtables */
	void add_callers(ea_t function, bool only_virtual);

private:
	struct owner_t {
		const class_t* cls;
		sval_t offset;
	};

	const abi_t abi_;
	std::map<ea_t, owner_t> vtables_;
	std::vector<ea_t> vtable_eas_;
	std::multimap<ea_t, const class_t*> slots_;
	std::map<ea_t, trace_t> traces_;
	std::map<ea_t, candidate_t> candidates_;
	std::map<ea_t, ea_t> forwards_;

	void trace(ea_t function);
	void add_candidate(ea_t function);
	void trace_callers();
	std::set<ea_t> used_results() const;
	void follow_results();
	bool forwards_to(ea_t function, ea_t candidate) const;
};

} // namespace classic
