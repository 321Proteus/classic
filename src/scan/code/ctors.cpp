#include "ctors.hpp"
#include "db/read.hpp"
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
		const runtime_t& runtime, bool msvc)
		: list_(list), code_(code), runtime_(runtime), msvc_(msvc) {}

	ctors_t run();

private:
	const class_list_t& list_;
	const code_t& code_;
	const runtime_t& runtime_;
	const bool msvc_;
	std::map<ea_t, clues_t> clues_;

	/** @brief One candidate calls another on its own object */
	struct link_t {
		ea_t from, to;
		obj_gues_t only; /**< What `from` has to be, NONE if anything */
	};
	std::vector<link_t> links_;

	using owners_t = std::vector<const class_t*>;
	/** Classes whose virtual destructor only calls this function */
	std::map<ea_t, owners_t> destroyers_;

	bool is_base(const class_t* cls, const candidate_t& of) const {
		return std::any_of(of.classes.begin(), of.classes.end(),
			[&](const class_t* c) { return list_.derives_from(*cls, *c); });
	}

	void check_slots(ea_t ea, const candidate_t& c);
	void check_order(ea_t ea, const candidate_t& c);
	void check_calls(ea_t ea, const candidate_t& c);
	bool is_freed_next(const trace_t& t, size_t call) const;
	void check_caller(ea_t caller, const trace_t& t);
	void follow_links();
	bool returns_object(ea_t ea) const;
	bool only_destroys(ea_t ea, const trace_t& t) const;
	bool frees_object(const trace_t& t) const;
	bool is_first_to_free(ea_t ea) const;
	void find_destroyers();
	owners_t destroyed_classes(ea_t ea, const class_t* stored) const;
	void add_deleting(ctors_t& out) const;
	void add_thrown(ctors_t& out) const;
	bool is_sure(ea_t ea, const ctor_t& r) const;
	variant_t variant(ea_t ea, bool has_forwarders) const;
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
			runtime_.deletes.count(to) != 0)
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

/** @brief Whether the memory of the object of a call is freed right after it */
bool finder_t::is_freed_next(const trace_t& t, size_t call) const {
	for (size_t i = call + 1; i < t.events.size(); i++) {
		const event_t& e = t.events[i];
		if (e.object == t.events[call].object)
			return e.kind == event_t::CALL &&
				   runtime_.deletes.count(code_.resolve(e.target)) != 0;
	}
	return false;
}

/** @brief What the object is when @p caller calls a candidate on it */
void finder_t::check_caller(ea_t caller, const trace_t& t) {
	std::map<ea_t, bool> allocated; // by the call; whether an object is there
	const std::vector<const class_t*> owners = code_.slot_owners(caller);

	for (size_t i = 0; i < t.events.size(); i++) {
		const event_t& e = t.events[i];
		const auto object =
			e.object.kind == value_t::RESULT && e.object.off == 0
				? allocated.find(e.object.id)
				: allocated.end();
		if (e.kind == event_t::STORE) {
			// an inlined constructor
			if (object != allocated.end()) object->second = true;
			continue;
		}

		const ea_t to = code_.resolve(e.target);
		if (runtime_.news.count(to) != 0) allocated[e.at] = false;

		const auto callee = code_.candidates().find(to);
		if (callee == code_.candidates().end()) continue;
		clues_t& k = clues_[to];

		// the first call builds the object, and `delete` destroys it before it
		// frees the memory. Others may be constructors on another path
		if (object != allocated.end()) {
			if (!object->second) k.strong = merge(k.strong, obj_gues_t::CTOR);
			else if (is_freed_next(t, i))
				k.strong = merge(k.strong, obj_gues_t::DTOR);
			object->second = true;
		}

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
	// MSVC virtual destructors return `this`. Other methods may destroy their
	// object too, like release()
	if (k.in_slot && msvc_ && !t.returns_this) return obj_gues_t::NONE;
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

/** @brief Whether it passes `this` to `operator delete` */
bool finder_t::frees_object(const trace_t& t) const {
	return std::any_of(t.events.begin(), t.events.end(), [&](const event_t& e) {
		return e.kind == event_t::CALL && e.object.is_this() &&
			   runtime_.deletes.count(code_.resolve(e.target)) != 0;
	});
}

/** @brief Whether the virtual method @p ea does nothing but destroy its object.
 * Others that do it return something else, or do more */
bool finder_t::only_destroys(ea_t ea, const trace_t& t) const {
	return !code_.slot_owners(ea).empty() &&
		   (msvc_ ? t.returns_this : t.events.size() <= 2);
}

void finder_t::find_destroyers() {
	for (const auto& [ea, t] : code_.traces()) {
		if (code_.candidates().count(ea) != 0 || !only_destroys(ea, t))
			continue;
		for (const event_t& e : t.events) {
			if (e.kind != event_t::CALL || !e.object.is_this()) continue;

			const ea_t to = code_.resolve(e.target);
			if (code_.candidates().count(to) == 0) continue;

			const owners_t owners = code_.slot_owners(ea);
			owners_t& all = destroyers_[to];
			all.insert(all.end(), owners.begin(), owners.end());
		}
	}
}

/**
 * @brief The class of the destructor @p ea. The compiler may drop the store of
 * its own vtable and keep the one of a base, but the vtable with the destructor
 * is right. Several if the linker merged those of different classes
 * @param stored the class of the first vtable it stores
 */
finder_t::owners_t finder_t::destroyed_classes(
	ea_t ea, const class_t* stored) const {
	owners_t owners = code_.slot_owners(ea);
	if (owners.empty()) {
		const auto it = destroyers_.find(ea);
		if (it == destroyers_.end()) return { stored };
		// it may still be the one of the base, called by derived destructors,
		// unless that is another function
		const bool has_other = std::any_of(
			destroyers_.begin(), destroyers_.end(), [&](const auto& d) {
				return d.first != ea &&
					   std::find(d.second.begin(), d.second.end(), stored) !=
						   d.second.end();
			});
		if (!has_other) return { stored };

		owners = it->second;
		for (const class_t* o : owners)
			if (o != stored && !list_.derives_from(*o, *stored))
				return { stored };
	}

	// derived classes may use the destructor of their base
	owners_t out;
	for (const class_t* cls : owners) {
		const bool inherited =
			std::any_of(owners.begin(), owners.end(), [&](const class_t* o) {
				return o != cls && list_.derives_from(*cls, *o);
			});
		if (!inherited && std::find(out.begin(), out.end(), cls) == out.end())
			out.push_back(cls);
	}
	return out;
}

/**
 * @brief Whether no function before @p ea in its vtables frees the object.
 * Other methods may do nothing else either, such as those of std::function, but
 * destructors come first there
 */
bool finder_t::is_first_to_free(ea_t ea) const {
	for (const class_t* cls : code_.slot_owners(ea)) {
		for (const vtable_t& vt : cls->vtables) {
			for (size_t i = 0; i < vt.slots; i++) {
				const ea_t slot = read_ptr(vt.ea + i * ptr_size());
				if (slot == ea) break;
				const auto t = code_.traces().find(slot);
				if (t != code_.traces().end() && frees_object(t->second))
					return false;
			}
		}
	}
	return true;
}

/** @brief Adds the virtual destructors that don't store a vtable: they only
 * call the real one, or there is nothing to destroy, and free the object */
void finder_t::add_deleting(ctors_t& out) const {
	ctors_t found;

	for (const auto& [ea, t] : code_.traces()) {
		if (out.count(ea) != 0 || !only_destroys(ea, t)) continue;
		if (!msvc_ && !is_first_to_free(ea)) continue;

		const class_t* cls = nullptr;
		for (const event_t& e : t.events) {
			if (e.kind != event_t::CALL || !e.object.is_this()) continue;

			const ea_t to = code_.resolve(e.target);
			const auto dtor = out.find(to);

			if (dtor != out.end() && dtor->second.kind == method_kind_t::DTOR)
				cls = dtor->second.classes.front();

			else if (runtime_.deletes.count(to) != 0 &&
					 (cls != nullptr || msvc_ || t.events.size() == 1))
				found[ea] = { method_kind_t::DTOR, destroyed_classes(ea, cls),
					variant_t::DELETING, true };
		}
	}

	out.merge(found);
}

/** @brief Adds the destructors of thrown objects: the type is next to them */
void finder_t::add_thrown(ctors_t& out) const {
	std::map<ea_t, std::set<const class_t*>> found;

	for (const auto& [ea, t] : code_.traces()) {
		for (const event_t& e : t.events) {
			if (e.kind != event_t::CALL ||
				runtime_.throws.count(code_.resolve(e.target)) == 0 ||
				e.second.kind != value_t::CONST ||
				e.third.kind != value_t::CONST)
				continue;
			const func_t* f = get_func(e.third.off);
			const class_t* cls = list_.find(ea_t(e.second.off));
			if (f != nullptr && f->start_ea == ea_t(e.third.off) &&
				(f->flags & FUNC_THUNK) == 0 && cls != nullptr)
				found[f->start_ea].insert(cls);
		}
	}

	for (const auto& [ea, classes] : found) {
		ctor_t& r = out[ea];
		if (r.sure) continue;
		r.kind = method_kind_t::DTOR;
		r.classes.assign(classes.begin(), classes.end());
		r.sure = classes.size() == 1;
	}
}

/** @brief Whether something shows both what @p ea is and its class. What only
 * returns `this` may be a function that returns an object, and what only stores
 * a vtable may be the destructor of a derived class */
bool finder_t::is_sure(ea_t ea, const ctor_t& r) const {
	if (r.classes.size() != 1 || r.kind == method_kind_t::CTOR_OR_DTOR)
		return false;
	const clues_t& k = clues_.at(ea);
	if (r.kind == method_kind_t::CTOR)
		return k.strong == obj_gues_t::CTOR || k.callers == obj_gues_t::CTOR;

	const auto it = destroyers_.find(ea);
	return k.in_own_slot || (it != destroyers_.end() &&
								std::find(it->second.begin(), it->second.end(),
									r.classes.front()) != it->second.end());
}

variant_t finder_t::variant(ea_t ea, bool has_forwarders) const {
	const bool in_slot = !code_.slot_owners(ea).empty();
	const bool frees = frees_object(code_.traces().at(ea));
	if (in_slot && (msvc_ || frees)) return variant_t::DELETING;
	return has_forwarders ? variant_t::BASE : variant_t::COMPLETE;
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
	find_destroyers();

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
				out[f] = { method_kind_t::CTOR, { c.classes.back() } };
			else if (guess == obj_gues_t::DTOR)
				out[f] = { method_kind_t::DTOR,
					destroyed_classes(code_.slot_owners(f).empty() ? ea : f,
						c.classes.front()) };
			else
				out[f] = { method_kind_t::CTOR_OR_DTOR, { c.classes.back() } };
			out[f].variant = variant(f, f == ea && !c.forwarders.empty());
			// a derived destructor may do nothing but call the one of its base
			const bool may_be_derived = f != ea && guess == obj_gues_t::DTOR &&
										code_.slot_owners(f).empty();
			out[f].sure = !may_be_derived && is_sure(ea, out[f]);
		}
	}
	add_deleting(out);
	add_thrown(out);
	return out;
}

} // namespace

ctors_t find_ctors(const class_list_t& list, const code_t& code,
	const runtime_t& runtime, bool msvc) {
	return finder_t(list, code, runtime, msvc).run();
}

} // namespace classic
