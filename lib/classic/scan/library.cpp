#include "library.hpp"

namespace classic {

namespace {

bool is_template(const class_t& c) { return c.name.find('<') != qstring::npos; }

/**
 * @brief COM interfaces have a single base and end at IUnknown. Those with a
 * vtable are left out: they are classes that implement an interface
 */
bool is_com_interface(const class_list_t& list, const class_t& cls) {
	constexpr int MAX_DEPTH = 32; // broken RTTI may have a loop

	const class_t* c = &cls;
	for (int i = 0; c != nullptr && i < MAX_DEPTH; i++) {
		if (c->name == "IUnknown") return true;

		if (!c->vtables.empty() || c->bases.size() != 1 || is_template(*c))
			return false;

		c = list.find_base(c->bases[0]);
	}

	return false;
}

} // namespace

library_t find_library(const class_list_t& list, const settings_t& settings) {
	library_t out;
	std::vector<const class_t*> pending; // their bases aren't checked yet

	for (const class_t& c : list.classes) {
		if (is_listed(settings, c.name)) out[&c] = "in the list of libraries";
		else if (c.imported)
			out[&c] = "imported";
		else if (settings.hide_com && is_com_interface(list, c))
			out[&c] = "COM interface";
		else
			continue;
		pending.push_back(&c);
	}

	// Libraries don't derive from the program's classes, but their templates
	// can: Wrapper<MyClass>
	while (!pending.empty()) {
		const class_t* c = pending.back();
		pending.pop_back();
		if (is_template(*c)) continue;

		for (const base_t& b : c->bases) {
			const class_t* base = list.find_base(b);

			if (base == nullptr || out.count(base) != 0 ||
				is_com_interface(list, *base))
				continue;

			out[base].sprnt("base of %s", c->name.c_str());
			pending.push_back(base);
		}
	}
	return out;
}

} // namespace classic
