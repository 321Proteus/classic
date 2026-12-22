#include "log.hpp"
#include <ida.hpp>
#include <idp.hpp>
#include <loader.hpp>

namespace {

/**
 * @brief The plugin's state for one database: IDA creates it when a database
 * is opened, and destroys it when the database is closed
 */
class classic_plugin_t : public plugmod_t {
public:
	classic_plugin_t() { cl_log("plugin initialized"); }

	bool idaapi run(size_t) override {
		cl_log("%d-bit database, image base %a", inf_is_64bit() ? 64 : 32,
			get_imagebase());
		return true;
	}
};

plugmod_t* idaapi init() { return new classic_plugin_t; }

} // namespace

plugin_t PLUGIN = {
	IDP_INTERFACE_VERSION,
	PLUGIN_MULTI,
	init,
	nullptr, // term and run must be null for PLUGIN_MULTI
	nullptr,
	"Classic - C++ object and class reconstruction",
	"",
	"Classic",
	"",
};
