#include "slot_types.hpp"
#include "classic/db/read.hpp"
#include <cctype>
#include <cstring>
#include <set>

namespace classic {

namespace {

/** @brief Removes the number IDA adds to the names of overloads: `process_2` */
qstring without_number(const qstring& name, const std::set<qstring>& before) {
	const size_t end = name.rfind('_');
	if (end == qstring::npos || end == 0 || end + 1 == name.length())
		return name;

	for (size_t i = end + 1; i < name.length(); i++)
		if (!isdigit(uchar(name[i]))) return name;

	const qstring base = name.substr(0, end);
	return before.count(base) != 0 ? base : name;
}

/** @brief The function @p slot points to, if the type is a real one. In those
 * of Classic the arguments are missing */
tinfo_t function_type(const tinfo_t& slot) {
	const tinfo_t type = slot.get_pointed_object();
	func_type_data_t f;

	if (!type.get_func_details(&f) || f.empty() || f.is_vararg_cc() ||
		!f[0].type.is_ptr()) {
		return {};
	}

	return type;
}

} // namespace

bool is_dummy_method(const qstring& name) {
	for (const char* prefix : { "method_", "vfunc" }) {
		if (name.starts_with(prefix) &&
			isdigit(uchar(name.c_str()[strlen(prefix)])))
			return true;
	}

	return false;
}

std::vector<slot_type_t> read_slot_types(const qstring& name) {
	tinfo_t type;
	udt_type_data_t udt;
	if (!type.get_named_type(get_idati(), name.c_str()) ||
		!type.get_udt_details(&udt))
		return {};

	std::vector<slot_type_t> out;
	std::set<qstring> names;
	for (const udm_t& m : udt) {
		// anything else isn't a plain list of functions
		if (m.offset != out.size() * ptr_size() * 8 || !m.type.is_ptr())
			return {};

		slot_type_t slot;
		slot.method = without_number(m.name, names);
		// IDA's name of `~A` is `dtr_A`, that of the second one `dtr_A_2`
		if (slot.method.starts_with("dtr_") ||
			slot.method == "deleting_destructor")
			slot.method = DESTRUCTOR;
		else if (is_dummy_method(slot.method))
			slot.method.clear();

		slot.function = function_type(m.type);
		names.insert(m.name);
		out.push_back(slot);
	}

	return out;
}

} // namespace classic
