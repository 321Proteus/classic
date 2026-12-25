#include "ctors.hpp"
#include "db/names.hpp"
#include "scan/sources.hpp"
#include "util/log.hpp"
#include <algorithm>
#include <name.hpp>

namespace classic {

namespace {

/** @brief Whether the binary itself names @p ea. IDA's library names may be
 * wrong */
bool has_symbol(ea_t ea) {
	const func_t* f = get_func(ea);
	qstring name;
	return f != nullptr && (f->flags & FUNC_LIB) == 0 &&
		   !has_auto_name(get_flags(ea)) && get_name(&name, ea) > 0 &&
		   !demangle(name).empty();
}

bool is_msvc(const class_list_t& list) {
	return std::any_of(
		list.classes.begin(), list.classes.end(), [](const class_t& c) {
			return c.typeinfo != BADADDR &&
				   !msvc_class_name(c.typeinfo).empty();
		});
}

} // namespace

void scan_code(class_list_t& out) {
	if (!can_trace()) {
		cl_log("constructors: only x64 code is supported so far");
		return;
	}

	code_t code(out);
	const runtime_t runtime = find_runtime(code);
	for (const ea_t ea : runtime.deletes)
		code.add_callers(ea, true);
	for (const ea_t ea : runtime.throws)
		code.add_callers(ea, false);

	const ctors_t ctors = find_ctors(out, code, runtime, is_msvc(out));
	const auto sizes = find_sizes(out, code, ctors, runtime);

	size_t count[4] = {}, sized = 0;
	for (class_t& c : out.classes) {
		if (c.size != 0) continue;
		const auto it = sizes.find(&c);
		if (it == sizes.end()) continue;
		c.size = it->second;
		sized++;
	}

	std::map<const class_t*, class_t*> classes;
	for (class_t& c : out.classes)
		classes[&c] = &c;
	for (const auto& [ea, r] : ctors) {
		if (has_symbol(ea)) continue;
		for (const class_t* cls : r.classes) {
			class_t& c = *classes.at(cls);
			method_t m;
			m.ea = ea;
			m.kind = r.kind;
			m.from_code = true;
			m.variant = r.variant;
			m.sure = r.sure;
			m.name = ctor_name(c.name);
			if (r.kind == method_kind_t::DTOR) m.name.insert('~');
			if (r.kind == method_kind_t::CTOR_OR_DTOR)
				m.name.append(" or ~").append(ctor_name(c.name));
			c.methods.push_back(m);
		}
		count[int(r.kind)]++;
	}

	cl_log("%u constructors, %u destructors, %u of either kind, %u class sizes "
		   "from code (%u functions traced)",
		unsigned(count[int(method_kind_t::CTOR)]),
		unsigned(count[int(method_kind_t::DTOR)]),
		unsigned(count[int(method_kind_t::CTOR_OR_DTOR)]), unsigned(sized),
		unsigned(code.traces().size()));
}

} // namespace classic
