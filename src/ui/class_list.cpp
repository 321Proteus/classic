#include "class_list.hpp"
#include "actions.hpp"
#include "icon.hpp"
#include "classic/scan/library.hpp"
#include "classic/util/log.hpp"
#include <algorithm>
#include <kernwin.hpp>

namespace classic {

namespace {

constexpr char TITLE[] = "Classic: classes";
constexpr int WIDTHS[] = { 40, 40, CHCOL_DEC | 7, CHCOL_DEC | 7, CHCOL_DEC | 5,
	CHCOL_DEC | 5, CHCOL_DEC | 7, 14, CHCOL_EA | 16 };
constexpr const char* HEADER[] = { "Class", "Bases", "Size", "Vtables", "Ctors",
	"Dtors", "Methods", "Known from", "Address" };
constexpr bgcolor_t LIBRARY_COLOR = 0xFFFFCC;

struct row_t {
	qstrvec_t cells;
	ea_t ea;
	const class_t* cls = nullptr; /**< Null for a candidate */
};

qstring number(size_t n) {
	qstring s;
	if (n != 0) s.sprnt("%" FMT_Z, n);
	return s;
}

qstring address(ea_t ea) {
	qstring s;
	if (ea != BADADDR) s.sprnt("%a", ea);
	return s;
}

size_t count(const class_t& c, method_kind_t kind) {
	return std::count_if(c.methods.begin(), c.methods.end(),
		[&](const method_t& m) { return m.kind == kind; });
}

row_t class_row(const class_t& c) {
	qstring bases;
	for (const base_t& b : c.bases) {
		if (!bases.empty()) bases += ", ";
		if (b.is_virtual) bases += "virtual ";
		bases += b.name;
		if (b.offset != 0 && b.offset != UNKNOWN_OFFSET)
			bases.cat_sprnt(" +0x%" FMT_EA "x", b.offset);
	}

	qstring name = c.name;
	if (c.imported) name += " (imported)";

	// the vtable is the most useful place to go to
	ea_t ea = c.typeinfo;
	if (const vtable_t* vt = c.primary_vtable()) ea = vt->ea;
	else if (!c.vtables.empty())
		ea = c.vtables[0].ea;
	else if (ea == BADADDR && !c.methods.empty())
		ea = c.methods[0].ea;

	row_t r;
	r.ea = ea;
	r.cls = &c;
	for (const qstring& s : { name, bases, number(c.size),
			 number(c.vtables.size()), number(count(c, method_kind_t::CTOR)),
			 number(count(c, method_kind_t::DTOR)), number(c.methods.size()),
			 evidence_text(c.evidence), address(ea) })
		r.cells.push_back(s);
	return r;
}

row_t candidate_row(const vtable_t& vt) {
	row_t r;
	r.ea = vt.ea;
	qstring name;
	name.sprnt("(candidate, %" FMT_Z " slots)", vt.slots);
	for (const qstring& s : { name, qstring(), qstring(), number(1), qstring(),
			 qstring(), qstring(), qstring("layout only"), address(vt.ea) })
		r.cells.push_back(s);
	return r;
}

/** @brief IDA deletes it when its window is closed */
class class_chooser_t : public chooser_multi_t {
public:
	explicit class_chooser_t(class_list_t list)
		: chooser_multi_t(
			  CH_CAN_REFRESH, qnumber(WIDTHS), WIDTHS, HEADER, TITLE),
		  list_(std::move(list)) {
		icon = plugin_icon();
		for (const class_t& c : list_.classes)
			rows_.push_back(class_row(c));
		for (const vtable_t& vt : list_.candidates)
			rows_.push_back(candidate_row(vt));
		filter();
	}

	size_t idaapi get_count() const override { return shown_.size(); }

	void idaapi get_row(qstrvec_t* cols, int*, chooser_item_attrs_t* attrs,
		size_t n) const override {
		*cols = row(n).cells;
		if (library_.count(row(n).cls) != 0) attrs->color = LIBRARY_COLOR;
	}

	ea_t idaapi get_ea(size_t n) const override { return row(n).ea; }

	cbres_t idaapi enter(sizevec_t* selection) override {
		if (!selection->empty() && row((*selection)[0]).ea != BADADDR)
			jumpto(row((*selection)[0]).ea);
		return NOTHING_CHANGED;
	}

	cbres_t idaapi refresh(sizevec_t* selection) override {
		std::vector<size_t> selected;
		for (const size_t n : *selection)
			if (n < shown_.size()) selected.push_back(shown_[n]);
		filter();

		// the same classes, or the next ones if they are hidden now
		selection->clear();
		for (const size_t r : selected) {
			const auto it = std::lower_bound(shown_.begin(), shown_.end(), r);
			if (it != shown_.end()) selection->add_unique(it - shown_.begin());
		}
		return ALL_CHANGED;
	}

	const class_list_t& classes() const { return list_; }

	/** @brief Null for a candidate */
	const class_t* class_at(size_t n) const { return row(n).cls; }

	selected_class_t get_class(size_t n) const {
		const class_t* c = row(n).cls;
		if (c == nullptr) return {};
		const auto it = library_.find(c);
		return { c->name, it == library_.end() ? qstring() : it->second };
	}

private:
	class_list_t list_;
	library_t library_;
	std::vector<row_t> rows_;
	std::vector<size_t> shown_; /**< Indexes in rows_ */

	const row_t& row(size_t n) const { return rows_[shown_[n]]; }

	void filter() {
		const settings_t s = load_settings();
		library_ = find_library(list_, s);
		shown_.clear();
		for (size_t i = 0; i < rows_.size(); i++) {
			if (s.show_library || library_.count(rows_[i].cls) == 0)
				shown_.push_back(i);
		}
		if (const size_t hidden = rows_.size() - shown_.size(); hidden != 0)
			cl_log("%u library classes hidden", unsigned(hidden));
	}
};

} // namespace

void show_classes(class_list_t list) {
	close_chooser(TITLE); // choose() would only bring the old one up
	(new class_chooser_t(std::move(list)))->choose();
	attach_class_actions(find_widget(TITLE));
}

void refresh_classes() { refresh_chooser(TITLE); }

namespace {

const class_chooser_t* chooser_of(const action_ctx_base_t& ctx) {
	return ctx.widget_title == TITLE
			   ? static_cast<const class_chooser_t*>(ctx.chooser)
			   : nullptr;
}

} // namespace

const class_list_t* all_classes(const action_ctx_base_t& ctx) {
	const class_chooser_t* list = chooser_of(ctx);
	return list == nullptr ? nullptr : &list->classes();
}

std::vector<const class_t*> selected_classes(const action_ctx_base_t& ctx) {
	std::vector<const class_t*> out;
	const class_chooser_t* list = chooser_of(ctx);
	if (list == nullptr) return out;

	for (const size_t n : ctx.chooser_selection)
		if (n < list->get_count() && list->class_at(n) != nullptr)
			out.push_back(list->class_at(n));
	return out;
}

selected_class_t selected_class(const action_ctx_base_t& ctx) {
	const class_chooser_t* list = chooser_of(ctx);
	if (list == nullptr || ctx.chooser_selection.size() != 1) return {};

	const size_t n = ctx.chooser_selection[0];
	return n < list->get_count() ? list->get_class(n) : selected_class_t();
}

} // namespace classic
