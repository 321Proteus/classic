#include "names.hpp"
#include <demangle.hpp>
#include <name.hpp>
#include <cstring>

namespace classic {

namespace {

/** @brief Removes the argument list at the end of @p name */
void cut_args(qstring& name) {
	if (name.empty() || name.last() != ')') return;

	int depth = 0;
	for (size_t i = name.length(); i-- > 0;) {
		if (name[i] == ')') depth++;
		else if (name[i] == '(' && --depth == 0) {
			name.resize(i);
			return;
		}
	}
}

/**
 * MNG_NODEFINIT garbles MSVC names with a function in them, such as those of
 * lambdas, or fails. This is everything it hides, except for the arguments
 */
constexpr uint32 MSVC_FLAGS =
	MNG_SHORT_FORM & ~(MNG_SHORT_U | MNG_IGN_JMP | MNG_MOVE_JMP);

} // namespace

qstring demangle(const qstring& mangled, int32* type) {
	const bool msvc = !mangled.empty() && mangled[0] == '?';
	qstring in = mangled;
	// IDA can't read functions that return `auto`. Make it a class name: the
	// return type isn't shown anyway
	if (msvc && in.find("?A?<") != qstring::npos) in.replace("?A?", "?AV");

	qstring out;
	const uint32 flags = msvc ? MSVC_FLAGS : MNG_NODEFINIT;
	const int32 code = demangle_name(&out, in.c_str(), flags);
	if (code <= 0) return qstring();
	if (type != nullptr) *type = code;

	if (msvc) {
		cut_args(out);
		out.replace(",>", ">"); // an empty parameter pack
	}
	return out;
}

bool split_scope(const qstring& name, qstring* scope, qstring* member) {
	const char* s = name.c_str();
	size_t split = 0;
	int depth = 0;
	int quotes = 0; // MSVC: `a::f(int)'::`1'::B is local to a::f

	for (size_t i = 0; s[i] != '\0'; i++) {
		if (s[i] == '`') quotes++;
		else if (s[i] == '\'')
			quotes--;
		else if (quotes > 0)
			continue;
		else if (s[i] == '<')
			depth++;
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

bool is_in_scope(const qstring& name, const qstring& scope) {
	const char* n = name.c_str() + strspn(name.c_str(), "`");
	const char* s = scope.c_str() + strspn(scope.c_str(), "`");
	const size_t len = strlen(s);
	if (len == 0 || strncmp(n, s, len) != 0) return false;

	n += len;
	return *n == '\0' || *n == '<' || *n == '(' || strncmp(n, "::", 2) == 0;
}

qstring outer_scope(const qstring& name) {
	const char* n = name.c_str() + strspn(name.c_str(), "`");
	const size_t len = strcspn(n, ":<('");
	if (len == 0 || n[len] == '\'') return name;

	return qstring(n, len);
}

qstring ctor_name(const qstring& cls) {
	qstring scope, name;
	if (!split_scope(cls, &scope, &name)) name = cls;

	const size_t args = name.find('<');
	if (args != qstring::npos) name.resize(args);
	return name;
}

} // namespace classic
