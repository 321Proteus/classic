#include "classic/apply/class_types.hpp"
#include "classic/apply/method_names.hpp"
#include "classic/util/log.hpp"
#include "classic/scan/scan.hpp"
#include "ui/actions.hpp"
#include "ui/class_list.hpp"
#include <auto.hpp>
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
	classic_plugin_t() {
		classic::register_actions(this);
		cl_log("plugin initialized");
	}
	~classic_plugin_t() override { classic::unregister_actions(); }

	/** @param arg for scripts, instead of showing the classes: REPORT prints
	 * them, NAME names their constructors and destructors, TYPES creates the
	 * types of all */
	bool idaapi run(size_t arg) override {
		constexpr size_t REPORT = 1, NAME = 2, TYPES = 3;

		if (!auto_is_ok())
			cl_log("IDA is still analyzing the file, some classes may be "
				   "missing");

		classic::class_list_t list = classic::scan();
		if (arg == REPORT) classic::print_report(list);
		else if (arg == NAME)
			classic::name_methods(list);
		else if (arg == TYPES) {
			std::vector<const classic::class_t*> all;
			for (const classic::class_t& c : list.classes)
				all.push_back(&c);
			classic::create_class_types(list, all);
		} else
			classic::show_classes(std::move(list));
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
