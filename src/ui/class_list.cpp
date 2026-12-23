#include "class_list.hpp"
#include "icon.hpp"
#include <kernwin.hpp>

namespace classic {

namespace {

constexpr char TITLE[] = "Classic: classes";
constexpr int WIDTHS[] = { 40, 40, CHCOL_DEC | 7, CHCOL_DEC | 7, CHCOL_DEC | 7,
	14, CHCOL_EA | 16 };
constexpr const char* HEADER[] = { "Class", "Bases", "Size", "Vtables",
	"Methods", "Known from", "Address" };

struct row_t {
	qstrvec_t cells;
	ea_t ea;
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
	for (const qstring& s :
		{ name, bases, number(c.size), number(c.vtables.size()),
			number(c.methods.size()), evidence_text(c.evidence), address(ea) })
		r.cells.push_back(s);
	return r;
}

row_t candidate_row(const vtable_t& vt) {
	row_t r;
	r.ea = vt.ea;
	qstring name;
	name.sprnt("(candidate, %" FMT_Z " slots)", vt.slots);
	for (const qstring& s : { name, qstring(), qstring(), number(1), qstring(),
			 qstring("layout only"), address(vt.ea) })
		r.cells.push_back(s);
	return r;
}

/** @brief IDA deletes it when its window is closed */
class class_chooser_t : public chooser_t {
public:
	explicit class_chooser_t(const class_list_t& list)
		: chooser_t(CH_CAN_REFRESH, qnumber(WIDTHS), WIDTHS, HEADER, TITLE) {
		icon = plugin_icon();
		for (const class_t& c : list.classes)
			rows_.push_back(class_row(c));
		for (const vtable_t& vt : list.candidates)
			rows_.push_back(candidate_row(vt));
	}

	size_t idaapi get_count() const override { return rows_.size(); }

	void idaapi get_row(
		qstrvec_t* cols, int*, chooser_item_attrs_t*, size_t n) const override {
		*cols = rows_[n].cells;
	}

	ea_t idaapi get_ea(size_t n) const override { return rows_[n].ea; }

	cbret_t idaapi enter(size_t n) override {
		if (rows_[n].ea != BADADDR) jumpto(rows_[n].ea);
		return cbret_t();
	}

private:
	std::vector<row_t> rows_;
};

} // namespace

void show_classes(const class_list_t& list) {
	close_chooser(TITLE); // choose() would only bring the old one up
	(new class_chooser_t(list))->choose();
}

} // namespace classic
