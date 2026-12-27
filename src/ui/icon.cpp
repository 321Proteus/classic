#include "icon.hpp"
#include "classic/util/log.hpp"
#include "logo_svg.h" // generated from assets/logo.svg

namespace classic {

int plugin_icon() {
	// loaded once, for as long as IDA runs
	static const int icon = [] {
		const int id = load_custom_icon(LOGO_SVG, sizeof(LOGO_SVG) - 1, "svg");
		if (id <= 0) cl_log("Could not load the plugin icon");
		return id > 0 ? id : -1;
	}();
	return icon;
}

} // namespace classic
