/**
 * @file memory.cpp
 * @brief `operator new` and `operator delete`, and the class sizes they tell
 */
#include "ctors.hpp"
#include <name.hpp>

namespace classic {

namespace {

constexpr sval_t MAX_SIZE = 1 << 24;

/** @brief Whether the name of @p ea has the Itanium or the MSVC operator */
bool is_named(ea_t ea, const char* itanium, const char* msvc) {
	qstring name;
	get_name(&name, ea);
	return name.find(itanium) != qstring::npos ||
		   name.find(msvc) != qstring::npos;
}

/** @brief The function @p name of the runtime, and the stub that calls it.
 * Mach-O names have one more underscore, and IDA adds a prefix to imports */
std::set<ea_t> named(const char* name) {
	std::set<ea_t> out;
	for (const char* prefix : { "", "_", ".", "__imp_", "__imp__" })
		if (const ea_t ea =
				get_name_ea(BADADDR, (qstring(prefix) + name).c_str());
			ea != BADADDR)
			out.insert(ea);
	return out;
}

/** @brief How often functions are used like an operator */
using uses_t = std::map<ea_t, size_t>;

/** @brief The functions with the names, and those with many of the uses */
std::set<ea_t> pick(const uses_t& uses, const char* itanium, const char* msvc) {
	constexpr size_t MIN_USES = 3;
	size_t total = 0;
	for (const auto& [ea, n] : uses)
		total += n;

	std::set<ea_t> out;
	for (const auto& [ea, n] : uses)
		if ((n >= MIN_USES && n * 10 >= total) || is_named(ea, itanium, msvc))
			out.insert(ea);
	return out;
}

/** @brief The size of an object passed to a function, or 0 */
asize_t object_size(const value_t& size) {
	return size.kind == value_t::CONST && size.off > 0 && size.off < MAX_SIZE
			   ? asize_t(size.off)
			   : 0;
}

} // namespace

runtime_t find_runtime(const code_t& code) {
	uses_t news; // their result gets a vtable
	for (const auto& [ea, t] : code.traces()) {
		std::map<ea_t, ea_t> calls; // where -> function

		for (const event_t& e : t.events) {
			if (e.kind == event_t::CALL) {
				if (e.target == BADADDR || object_size(e.args[0]) == 0)
					continue;
				const ea_t to = code.resolve(e.target);
				calls[e.at] = to;
				news.emplace(to, 0);

			} else if (e.object.kind == value_t::RESULT && e.object.off == 0) {
				const auto call = calls.find(e.object.id);
				if (call == calls.end()) continue;

				news[call->second]++;
				calls.erase(call); // only the first store counts
			}
		}
	}

	// the last call of virtual destructors, with the object
	uses_t deletes;
	for (const auto& [ea, c] : code.candidates()) {
		const event_t& e = c.trace->events.back();
		if (e.kind != event_t::CALL || e.target == BADADDR ||
			!e.args[0].is_this() || code.slot_owners(ea).empty())
			continue;

		const ea_t to = code.resolve(e.target);
		if (code.candidates().count(to) == 0) deletes[to]++;
	}

	runtime_t out;
	out.news = pick(news, "_Znw", "??2@");
	out.news.merge(named("__cxa_allocate_exception"));
	out.deletes = pick(deletes, "_Zdl", "??3@");
	out.throws = named("__cxa_throw");
	return out;
}

std::map<const class_t*, asize_t> find_sizes(const class_list_t& list,
	const code_t& code, const ctors_t& ctors, const runtime_t& runtime) {
	using sizes_t = std::map<const class_t*, std::set<asize_t>>;
	sizes_t allocated, freed;

	// every class has its own deleting destructor. If they are merged, the
	// objects have the same size
	for (const auto& [ea, r] : ctors) {
		if (r.variant != variant_t::DELETING) continue;
		for (const event_t& e : code.traces().at(ea).events) {
			if (e.kind != event_t::CALL || !e.args[0].is_this() ||
				runtime.deletes.count(code.resolve(e.target)) == 0)
				continue;
			if (const asize_t size = object_size(e.args[1]); size != 0)
				for (const class_t* cls : code.slot_owners(ea))
					freed[cls].insert(size);
		}
	}

	for (const auto& [ea, t] : code.traces()) {
		struct object_t {
			asize_t size;
			const class_t* cls = nullptr; /**< The most derived so far */
			bool clear = true;
		};
		std::map<ea_t, object_t> objects; // by the address of the call to new
		for (const event_t& e : t.events) {
			const class_t* cls = nullptr;

			if (e.kind == event_t::CALL) {
				const ea_t to = code.resolve(e.target);
				if (const asize_t size = object_size(e.args[0]);
					size != 0 && runtime.news.count(to) != 0)
					objects[e.at].size = size;

				if (const auto it = ctors.find(to);
					it != ctors.end() && it->second.classes.size() == 1)
					cls = it->second.classes.front();

			} else if (code.is_primary(e.target))
				cls = code.class_of(e.target);

			if (cls == nullptr || e.object.kind != value_t::RESULT ||
				e.object.off != 0)
				continue;

			const auto it = objects.find(e.object.id);
			if (it == objects.end()) continue;
			object_t& o = it->second;

			// anything but a more derived class is something unexpected
			if (o.cls != nullptr && o.cls != cls &&
				!list.derives_from(*cls, *o.cls))
				o.clear = false;
			o.cls = cls;
		}

		for (const auto& [at, o] : objects)
			if (o.clear && o.cls != nullptr) allocated[o.cls].insert(o.size);
	}

	std::map<const class_t*, asize_t> out;
	for (const sizes_t* sizes : { &freed, &allocated }) // the first is safer
		for (const auto& [cls, s] : *sizes)
			if (s.size() == 1) out.emplace(cls, *s.begin());

	// The memory may be of a struct that starts with such an object. Then it is
	// larger than those of derived classes
	for (const class_t& c : list.classes) {
		const auto it = out.find(&c);
		const asize_t size = it != out.end() ? it->second : c.size;
		if (size == 0) continue;

		for (const base_t& b : c.bases) {
			const auto base = out.find(list.find_base(b));
			if (base != out.end() && base->second > size) out.erase(base);
		}
	}

	return out;
}

} // namespace classic
