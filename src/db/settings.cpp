#include "settings.hpp"
#include "names.hpp"
#include <algorithm>
#include <netnode.hpp>

namespace classic {

namespace {

constexpr char NODE[] = "$ classic settings";
constexpr nodeidx_t SHOW_LIBRARY = 0; // altval
constexpr uchar SCOPES = 'S';		  // blob, each name ends with a newline
constexpr char HEADER[] = "scopes\n"; // so that an empty list is saved too

} // namespace

bool is_library(const settings_t& settings, const qstring& cls) {
	auto has = [&](const qstring& scope) { return is_in_scope(cls, scope); };
	return std::any_of(
		settings.library_scopes.begin(), settings.library_scopes.end(), has);
}

settings_t load_settings() {
	settings_t s;
	netnode node(NODE);
	if (node == BADNODE) return s;

	s.show_library = node.altval(SHOW_LIBRARY) != 0;
	qstring text;
	if (node.getblob(&text, 0, SCOPES) <= 0) return s;

	s.library_scopes.clear();
	size_t start = sizeof(HEADER) - 1;
	for (size_t end; (end = text.find('\n', start)) != qstring::npos;
		start = end + 1) {
		s.library_scopes.push_back(text.substr(start, end));
	}

	return s;
}

void save_settings(const settings_t& settings) {
	netnode node;
	node.create(NODE);
	node.altset(SHOW_LIBRARY, settings.show_library);

	qstring text = HEADER;
	for (const qstring& scope : settings.library_scopes) {
		text.cat_sprnt("%s\n", scope.c_str());
	}

	node.setblob(text.c_str(), text.length() + 1, 0, SCOPES);
}

} // namespace classic
