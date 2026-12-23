#include "names.hpp"
#include <demangle.hpp>
#include <name.hpp>
#include <cstring>

namespace classic {

qstring demangle(const qstring& mangled) {
	qstring out;
	if (demangle_name(&out, mangled.c_str(), MNG_NODEFINIT) <= 0) out.clear();
	return out;
}

bool split_scope(const qstring& name, qstring* scope, qstring* member) {
	const char* s = name.c_str();
	size_t split = 0;
	int depth = 0;

	for (size_t i = 0; s[i] != '\0'; i++) {
		if (s[i] == '<') depth++;
		else if (s[i] == '>')
			depth--;
		else if (depth == 0 && s[i] == ':' && s[i + 1] == ':') {
			split = i + 2;
			i++;
		}
		// the rest may have an unpaired bracket: operator<, operator->
		if (strncmp(&s[split], "operator", 8) == 0) break;
	}

	if (split < 3) return false;

	*scope = name.substr(0, split - 2);
	*member = name.substr(split);

	return true;
}

qstring ctor_name(const qstring& cls) {
	qstring scope, name;
	if (!split_scope(cls, &scope, &name)) name = cls;

	const size_t args = name.find('<');
	if (args != qstring::npos) name.resize(args);
	return name;
}

} // namespace classic
