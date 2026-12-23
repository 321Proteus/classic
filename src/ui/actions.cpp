#include "actions.hpp"
#include "class_list.hpp"
#include "db/settings.hpp"
#include "settings_form.hpp"

namespace classic {

namespace {

constexpr char SHOW_LIBRARY[] = "classic:show_library";
constexpr char SETTINGS[] = "classic:settings";

struct show_library_t : public action_handler_t {
	int idaapi activate(action_activation_ctx_t*) override {
		settings_t s = load_settings();
		s.show_library = !s.show_library;
		save_settings(s);
		refresh_classes();
		return 1;
	}

	action_state_t idaapi update(action_update_ctx_t*) override {
		update_action_checked(SHOW_LIBRARY, load_settings().show_library);
		return AST_ENABLE;
	}
};

struct settings_action_t : public action_handler_t {
	int idaapi activate(action_activation_ctx_t*) override {
		show_settings();
		return 1;
	}

	action_state_t idaapi update(action_update_ctx_t*) override {
		return AST_ENABLE_ALWAYS;
	}
};

show_library_t show_library;
settings_action_t settings_action;

} // namespace

void register_actions(plugmod_t* owner) {
	action_desc_t show = ACTION_DESC_LITERAL_PLUGMOD(SHOW_LIBRARY,
		"Show library classes", &show_library, owner, nullptr, nullptr, -1);
	show.flags |= ADF_CHECKABLE;
	register_action(show);
	register_action(ACTION_DESC_LITERAL_PLUGMOD(SETTINGS, "Settings...",
		&settings_action, owner, nullptr, nullptr, -1));
}

void unregister_actions() {
	unregister_action(SHOW_LIBRARY);
	unregister_action(SETTINGS);
}

void attach_class_actions(TWidget* widget) {
	attach_action_to_popup(widget, nullptr, SHOW_LIBRARY);
	attach_action_to_popup(widget, nullptr, SETTINGS);
}

} // namespace classic
