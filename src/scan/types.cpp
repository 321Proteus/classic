#include "sources.hpp"
#include <typeinf.hpp>

namespace classic {

void scan_types(class_list_t& out) {
	for (class_t& c : out.classes) {
		tinfo_t t;
		if (!t.get_named_type(get_idati(), c.name.c_str()) || !t.is_struct())
			continue;
		const size_t size = t.get_size();
		if (size == BADSIZE || size == 0) continue;

		c.evidence |= EV_TYPE;
		if (c.size == 0) c.size = size;
	}
}

} // namespace classic
