#include "ctors.hpp"
#include <algorithm>

namespace classic {

namespace {

enum class obj_gues_t { NONE, CTOR, DTOR, CONFLICT };

obj_gues_t merge(obj_gues_t a, obj_gues_t b) {
	if (a == obj_gues_t::NONE || a == b) return b;
	return b == obj_gues_t::NONE ? a : obj_gues_t::CONFLICT;
}

/** @brief What is known about a candidate */
struct clues_t {
	bool in_slot = false;	  /**< In a vtable: not a constructor */
	bool in_own_slot = false; /**< In one it stores, or a derived one */
	obj_gues_t strong = obj_gues_t::NONE;
	obj_gues_t callers = obj_gues_t::NONE; /**< Called by a known one, for a
										base or a member */
};

class finder_t {
public:
	finder_t(const class_list_t& list, const code_t& code,
		const allocators_t& memory, bool msvc)
		: list_(list), code_(code), memory_(memory), msvc_(msvc) {}

	ctors_t run();

private:
	const class_list_t& list_;
	const code_t& code_;
	const allocators_t& memory_;
	const bool msvc_;
	std::map<ea_t, clues_t> clues_;

	/** @brief One candidate calls another on its own object */
	struct link_t {
		ea_t from, to;
		obj_gues_t only; /**< What `from` has to be, NONE if anything */
	};
	std::vector<link_t> links_;

	bool is_base(const class_t* cls, const candidate_t& of) const {
		return std::any_of(of.classes.begin(), of.classes.end(),
			[&](const class_t* c) { return list_.derives_from(*cls, *c); });
	}

	void check_slots(ea_t ea, const candidate_t& c);
	void check_order(ea_t ea, const candidate_t& c);
	void check_calls(ea_t ea, const candidate_t& c);
	void check_caller(ea_t caller, const trace_t& t);
	void follow_links();
	bool returns_object(ea_t ea) const;
	const class_t* destroyed_class(ea_t ea, const class_t* stored) const;
	void add_deleting(ctors_t& out) const;
	obj_gues_t decide(ea_t ea) const;
};

void finder_t::check_slots(ea_t ea, const candidate_t& c) {
	clues_t& k = clues_[ea];
	for (const class_t* owner : code_.slot_owners(ea)) {
		k.in_slot = true;
		for (const class_t* cls : c.classes)
			if (owner == cls || list_.derives_from(*owner, *cls))
				k.in_own_slot = true;
	}
}

/** @brief An object is built from its first base to the most derived class, and
 * destroyed the other way round */
void finder_t::check_order(ea_t ea, const candidate_t& c) {
	if (c.classes.size() < 2) return;
	bool up = true, down = true;
	for (size_t i = 1; i < c.classes.size(); i++) {
		up &= list_.derives_from(*c.classes[i], *c.classes[i - 1]);
		down &= list_.derives_from(*c.classes[i - 1], *c.classes[i]);
	}
	if (up != down)
		clues_[ea].strong =
			merge(clues_[ea].strong, up ? obj_gues_t::CTOR : obj_gues_t::DTOR);
}

/** @brief The same with calls: a constructor calls the one of the base before
 * it stores the vtable, a destructor after */
void finder_t::check_calls(ea_t ea, const candidate_t& c) {
	obj_gues_t found = obj_gues_t::NONE;
	for (size_t i = 0; i < c.trace->events.size(); i++) {
		const event_t& e = c.trace->events[i];
		if (e.kind != event_t::CALL || e.object.kind != value_t::ARG ||
			e.object.id != 0)
			continue;
		const ea_t to = code_.resolve(e.target);
		if (e.object.off == 0 && i > c.last_store &&
			memory_.deletes.count(to) != 0)
			found = merge(found, obj_gues_t::DTOR);

		const auto callee = code_.candidates().find(to);
		if (callee == code_.candidates().end() || to == ea) continue;

		if (e.object.off > 0) links_.push_back({ ea, to, obj_gues_t::NONE });
		if (e.object.off != 0) continue;

		obj_gues_t kind = obj_gues_t::NONE;
		if (i < c.first_store && is_base(c.classes.front(), callee->second))
			kind = obj_gues_t::CTOR;
		if (i > c.last_store && is_base(c.classes.back(), callee->second))
			kind = obj_gues_t::DTOR;
		if (kind == obj_gues_t::NONE) continue;

		found = merge(found, kind);
		links_.push_back({ ea, to, kind });
	}
	if (found != obj_gues_t::CONFLICT)
		clues_[ea].strong = merge(clues_[ea].strong, found);
}

/** @brief What the object is when @p caller calls a candidate on it */
void finder_t::check_caller(ea_t caller, const trace_t& t) {
	std::set<ea_t> allocated;
	const std::vector<const class_t*> owners = code_.slot_owners(caller);

	for (const event_t& e : t.events) {
		if (e.kind != event_t::CALL) continue;

		const ea_t to = code_.resolve(e.target);
		if (memory_.news.count(to) != 0) allocated.insert(e.at);

		const auto callee = code_.candidates().find(to);
		if (callee == code_.candidates().end()) continue;
		clues_t& k = clues_[to];

		// just allocated
		if (e.object.kind == value_t::RESULT && e.object.off == 0 &&
			allocated.count(e.object.id) != 0)
			k.strong = merge(k.strong, obj_gues_t::CTOR);

		// A virtual method is called on an object that exists already. The
		// deleting destructor calls the real one
		if (e.object.is_this() && std::any_of(owners.begin(), owners.end(),
									  [&](const class_t* owner) {
										  const auto& classes =
											  callee->second.classes;
										  return classes.front() == owner;
									  }))
			k.strong = merge(k.strong, obj_gues_t::DTOR);
	}
}

/** @brief Constructors only call constructors of bases and members, and
 * destructors only destructors */
void finder_t::follow_links() {
	constexpr int MAX_ROUNDS = 8;

	for (int i = 0; i < MAX_ROUNDS; i++) {
		std::map<ea_t, obj_gues_t> found;
		for (const link_t& l : links_) {
			const obj_gues_t from = decide(l.from);
			if (from != obj_gues_t::CTOR && from != obj_gues_t::DTOR) continue;
			if (l.only != obj_gues_t::NONE && l.only != from) continue;
			obj_gues_t& to = found[l.to];
			to = merge(to, from);
		}

		bool changed = false;
		for (const auto& [ea, guess] : found) {
			changed |= clues_[ea].callers != guess;
			clues_[ea].callers = guess;
		}

		if (!changed) return;
	}
}

/** @brief Whether it returns an object by value: the caller passes the address,
 * as with `this`. Itanium constructors return nothing */
bool finder_t::returns_object(ea_t ea) const {
	const trace_t& t = code_.traces().at(ea);
	return !msvc_ && t.returns_this;
}

obj_gues_t finder_t::decide(ea_t ea) const {
	const clues_t& k = clues_.at(ea);
	const trace_t& t = code_.traces().at(ea);
	if (k.in_own_slot) return obj_gues_t::DTOR;
	if (returns_object(ea)) return obj_gues_t::NONE;

	obj_gues_t g = k.strong;
	if (g == obj_gues_t::NONE && k.callers != obj_gues_t::CONFLICT)
		g = k.callers;
	// MSVC constructors return `this`
	if (g == obj_gues_t::NONE && msvc_)
		g = t.returns_this ? obj_gues_t::CTOR : obj_gues_t::DTOR;
	if (g == obj_gues_t::NONE && t.uses_args) g = obj_gues_t::CTOR;
	return g == obj_gues_t::CTOR && k.in_slot ? obj_gues_t::NONE : g;
}

/**
 * @brief The class of the destructor @p ea. The compiler may drop the store of
 * its own vtable and keep the one of a base, but the vtable with it is right
 * @param stored the class of the first vtable it stores
 */
const class_t* finder_t::destroyed_class(ea_t ea, const class_t* stored) const {
	const std::vector<const class_t*> owners = code_.slot_owners(ea);
	for (const class_t* cls : owners) {
		auto fits = [&](const class_t* o) {
			return o == cls || list_.derives_from(*o, *cls);
		};
		if (std::all_of(owners.begin(), owners.end(), fits)) return cls;
	}

	return stored; // in none, or merged with those of other classes
}

/** @brief Adds the virtual destructors that only call the real one, and then
 * free the object */
void finder_t::add_deleting(ctors_t& out) const {
	ctors_t found;

	for (const auto& [ea, t] : code_.traces()) {
		if (out.count(ea) != 0 || code_.slot_owners(ea).empty()) continue;
		// a method that destroys its object isn't one: it returns something
		// else, or does more
		if (msvc_ ? !t.returns_this : t.events.size() != 2) continue;

		const class_t* cls = nullptr;
		for (const event_t& e : t.events) {
			if (e.kind != event_t::CALL || !e.object.is_this()) continue;

			const ea_t to = code_.resolve(e.target);
			const auto dtor = out.find(to);

			if (dtor != out.end() && dtor->second.kind == method_kind_t::DTOR)
				cls = dtor->second.cls;

			else if (cls != nullptr && memory_.deletes.count(to) != 0)
				found[ea] = { method_kind_t::DTOR, destroyed_class(ea, cls) };
		}
	}

	out.merge(found);
}

/** @brief Whether @p c is the wrapper of a callable. MSVC's std::function
 * builds it in its first bytes, so its own constructors look like those of the
 * wrapper
 */
bool is_function_wrapper(const class_t& c) {
	return c.name.starts_with("std::_Func_impl");
}

ctors_t finder_t::run() {
	for (const auto& [ea, c] : code_.candidates()) {
		check_slots(ea, c);
		check_order(ea, c);
		check_calls(ea, c);
	}
	for (const auto& [ea, t] : code_.traces())
		check_caller(ea, t);
	follow_links();

	ctors_t out;
	for (const auto& [ea, c] : code_.candidates()) {
		if (is_function_wrapper(*c.classes.back())) continue;

		const obj_gues_t guess = decide(ea);
		// some other method
		if (guess != obj_gues_t::CTOR && guess != obj_gues_t::DTOR &&
			(clues_[ea].in_slot || returns_object(ea)))
			continue;

		std::vector<ea_t> functions = c.forwarders;
		functions.push_back(ea);
		for (const ea_t f : functions) {
			if (guess == obj_gues_t::CTOR)
				out[f] = { method_kind_t::CTOR, c.classes.back() };
			else if (guess == obj_gues_t::DTOR)
				out[f] = { method_kind_t::DTOR,
					destroyed_class(f, c.classes.front()) };
			else
				out[f] = { method_kind_t::CTOR_OR_DTOR, c.classes.back() };
		}
	}
	add_deleting(out);
	return out;
}

} // namespace

ctors_t find_ctors(const class_list_t& list, const code_t& code,
	const allocators_t& memory, bool msvc) {
	return finder_t(list, code, memory, msvc).run();
}

} // namespace classic
