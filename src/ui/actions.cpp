#include "actions.hpp"
#include "apply/method_names.hpp"
#include "class_list.hpp"
#include "db/names.hpp"
#include "db/settings.hpp"
#include "settings_form.hpp"
#include <algorithm>

namespace classic {

namespace {

constexpr char SHOW_LIBRARY[] = "classic:show_library";
constexpr char MARK_LIBRARY[] = "classic:mark_library";
constexpr char NAME_METHODS[] = "classic:name_methods";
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

/** @brief Adds the namespace of the selected class to the libraries, or removes
 * it */
struct mark_library_t : public action_handler_t {
	int idaapi activate(action_activation_ctx_t* ctx) override {
		const qstring cls = selected_class(*ctx).name;
		if (cls.empty()) return 0;

		settings_t s = load_settings();
		std::vector<qstring>& scopes = s.library_scopes;
		if (is_listed(s, cls)) {
			auto has = [&](const qstring& scope) { return covers(scope, cls); };
			scopes.erase(std::remove_if(scopes.begin(), scopes.end(), has),
				scopes.end());
		} else
			scopes.push_back(outer_scope(cls));
		save_settings(s);
		refresh_classes();
		return 1;
	}

	action_state_t idaapi update(action_update_ctx_t* ctx) override {
		const selected_class_t cls = selected_class(*ctx);
		if (cls.name.empty()) return AST_DISABLE;

		const settings_t s = load_settings();
		qstring label;
		action_state_t state = AST_ENABLE;
		if (is_listed(s, cls.name)) {
			qstring listed;
			for (const qstring& scope : s.library_scopes) {
				if (!covers(scope, cls.name)) continue;

				if (!listed.empty()) listed += ", ";
				listed += scope;
			}

			label.sprnt("Don't treat %s as a library", listed.c_str());
		} else if (!cls.library.empty()) { // not from the list: only say why
			label.sprnt("Library class: %s", cls.library.c_str());
			state = AST_DISABLE;
		} else
			label.sprnt("Treat %s as a library", outer_scope(cls.name).c_str());
		update_action_label(MARK_LIBRARY, label.c_str());
		return state;
	}
};

struct name_methods_t : public action_handler_t {
	int idaapi activate(action_activation_ctx_t* ctx) override {
		const class_list_t* list = all_classes(*ctx);
		if (list == nullptr) return 0;
		name_methods(*list);
		return 1;
	}

	action_state_t idaapi update(action_update_ctx_t* ctx) override {
		return all_classes(*ctx) == nullptr ? AST_DISABLE_FOR_WIDGET
											: AST_ENABLE_FOR_WIDGET;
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
mark_library_t mark_library;
name_methods_t name_methods_action;
settings_action_t settings_action;

} // namespace

void register_actions(plugmod_t* owner) {
	action_desc_t show = ACTION_DESC_LITERAL_PLUGMOD(SHOW_LIBRARY,
		"Show library classes", &show_library, owner, nullptr, nullptr, -1);
	show.flags |= ADF_CHECKABLE;
	register_action(show);
	register_action(ACTION_DESC_LITERAL_PLUGMOD(MARK_LIBRARY,
		"Treat as a library", &mark_library, owner, nullptr, nullptr, -1));
	register_action(ACTION_DESC_LITERAL_PLUGMOD(NAME_METHODS,
		"Name constructors and destructors", &name_methods_action, owner,
		nullptr,
		"Name those with good evidence in all classes, preserving the already "
		"existing labels",
		-1));
	register_action(ACTION_DESC_LITERAL_PLUGMOD(SETTINGS, "Settings...",
		&settings_action, owner, nullptr, nullptr, -1));
}

void unregister_actions() {
	unregister_action(SHOW_LIBRARY);
	unregister_action(MARK_LIBRARY);
	unregister_action(NAME_METHODS);
	unregister_action(SETTINGS);
}

void attach_class_actions(TWidget* widget) {
	attach_action_to_popup(widget, nullptr, NAME_METHODS);
	attach_action_to_popup(widget, nullptr, MARK_LIBRARY);
	attach_action_to_popup(widget, nullptr, SHOW_LIBRARY);
	attach_action_to_popup(widget, nullptr, SETTINGS);
}

} // namespace classic
