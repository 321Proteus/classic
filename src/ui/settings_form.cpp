#include "settings_form.hpp"
#include "class_list.hpp"
#include "classic/db/settings.hpp"
#include <algorithm>
#include <kernwin.hpp>

namespace classic {

namespace {

constexpr int WIDTHS[] = { 40 };
constexpr const char* HEADER[] = { "Namespace, class or prefix*" };

/** @brief The list of library scopes in the form */
class scopes_chooser_t : public chooser_t {
public:
	explicit scopes_chooser_t(std::vector<qstring>& scopes)
		: chooser_t(CH_KEEP | CH_CAN_INS | CH_CAN_DEL | CH_CAN_EDIT |
						CH_NO_STATUS_BAR | CH_NO_FILTER,
			  qnumber(WIDTHS), WIDTHS, HEADER,
			  "Library namespaces and classes"),
		  scopes_(scopes) {
		icon = -1;
		popup_names[POPUP_INS] = "Add...";
		popup_names[POPUP_DEL] = "Remove";
		popup_names[POPUP_EDIT] = "Edit...";
	}

	size_t idaapi get_count() const override { return scopes_.size(); }

	void idaapi get_row(
		qstrvec_t* cols, int*, chooser_item_attrs_t*, size_t n) const override {
		(*cols)[0] = scopes_[n];
	}

	cbret_t idaapi ins(ssize_t) override {
		qstring scope;
		if (!ask(&scope)) return cbret_t();
		scopes_.push_back(scope);
		return cbret_t(scopes_.size() - 1);
	}

	cbret_t idaapi del(size_t n) override {
		scopes_.erase(scopes_.begin() + n);
		if (scopes_.empty()) return cbret_t(NO_SELECTION);
		return cbret_t(std::min(n, scopes_.size() - 1));
	}

	cbret_t idaapi edit(size_t n) override {
		qstring scope = scopes_[n];
		if (!ask(&scope)) return cbret_t();
		scopes_[n] = scope;
		return cbret_t(n);
	}

	cbret_t idaapi enter(size_t n) override { return edit(n); }

private:
	std::vector<qstring>& scopes_;

	/** @return false if there is nothing to change */
	bool ask(qstring* scope) const {
		// HIST_IDENT would refuse prefix* and templates
		if (!ask_str(scope, HIST_SRCH, "Library namespace, class or prefix*"))
			return false;
		scope->trim2();
		while (scope->ends_with(":"))
			scope->remove_last();
		return !scope->empty() && std::find(scopes_.begin(), scopes_.end(),
									  *scope) == scopes_.end();
	}
};

constexpr int LIST_FIELD = 1;

void update_list(form_actions_t& fa, const chooser_t::cbret_t& result) {
	if (result.changed == chooser_base_t::NOTHING_CHANGED) return;
	fa.refresh_field(LIST_FIELD);
	sizevec_t selection;
	if (result.idx >= 0) selection.push_back(result.idx);
	fa.set_chooser_value(LIST_FIELD, &selection);
}

int idaapi on_add(int, form_actions_t& fa) {
	auto* list = static_cast<scopes_chooser_t*>(fa.get_ud());
	update_list(fa, list->ins(chooser_base_t::NO_SELECTION));
	return 0;
}

int idaapi on_remove(int, form_actions_t& fa) {
	auto* list = static_cast<scopes_chooser_t*>(fa.get_ud());
	sizevec_t selection;
	if (fa.get_chooser_value(LIST_FIELD, &selection) && !selection.empty() &&
		selection[0] < list->get_count())
		update_list(fa, list->del(selection[0]));
	return 0;
}

} // namespace

void show_settings() {
	static const char FORM[] =
		"Classes\n"
		"\n"
		"%*\n"
		"Library namespaces and classes:\n"
		"<:E1::40::>\n"
		"<#Add a namespace, a class or a prefix such as _ck*#+:B2:0:::>"
		"<#Remove the selected one#-:B3:0:::>\n"
		"<Treat COM interfaces as library classes:C4>\n"
		"<Show library classes in the list:C5>6>\n"
		"\n";

	settings_t s = load_settings();
	scopes_chooser_t list(s.library_scopes);
	sizevec_t selection;
	selection.push_back(0);
	constexpr ushort HIDE_COM = 1, SHOW_LIBRARY = 2;
	ushort flags = 0;
	if (s.hide_com) flags |= HIDE_COM;
	if (s.show_library) flags |= SHOW_LIBRARY;

	if (ask_form(FORM, &list, &list, &selection, on_add, on_remove, &flags) !=
		ASKBTN_YES)
		return;
	s.hide_com = (flags & HIDE_COM) != 0;
	s.show_library = (flags & SHOW_LIBRARY) != 0;
	save_settings(s);
	refresh_classes();
}

} // namespace classic
