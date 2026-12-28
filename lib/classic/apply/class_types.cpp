#include "class_types.hpp"
#include "classic/db/read.hpp"
#include "classic/scan/library.hpp"
#include "classic/scan/sources.hpp"
#include "fields.hpp"
#include "methods/this_types.hpp"
#include "methods/vtable_data.hpp"
#include "classic/util/log.hpp"
#include "classic/util/refresh.hpp"
#include <algorithm>
#include <dirtree.hpp>
#include <kernwin.hpp>
#include <name.hpp>
#include <typeinf.hpp>

namespace classic {

namespace {

constexpr char FOLDER[] = "/Classic";
constexpr char LIBRARY_FOLDER[] = "/Classic/Libraries";

/** @brief Gets a type unless it is only declared */
bool get_type(const qstring& name, tinfo_t* out) {
	return out->get_named_type(get_idati(), name.c_str()) &&
		   !out->is_forward_decl() && out->get_size() != BADSIZE;
}

void add_member(udt_type_data_t& udt, const qstring& name, const tinfo_t& type,
	asize_t offset, uint32 flags = 0) {
	udm_t& m = udt.push_back();
	m.name = name;
	m.type = type;
	m.offset = uint64(offset) * 8;
	m.size = uint64(type.get_size()) * 8;
	m.tafld_bits = flags;
}

qstring field_name(asize_t offset) {
	qstring name;
	name.sprnt("field_%" FMT_EA "X", offset);
	return name;
}

/** @brief Fills the space between @p from and @p to with bytes */
void add_bytes(udt_type_data_t& udt, asize_t from, asize_t to) {
	if (from >= to) return;
	tinfo_t bytes;
	bytes.create_array(tinfo_t(BT_INT8 | BTMT_CHAR), uint32(to - from));
	qstring name;
	name.sprnt("gap%" FMT_EA "X", from);
	add_member(udt, name, bytes, from);
}

/** @brief Moves types from the top folder into @p path */
void move_types(const std::vector<uint32>& ordinals, const char* path) {
	dirtree_t* tree = get_std_dirtree(DIRTREE_LOCAL_TYPES);
	if (tree == nullptr || ordinals.empty()) return;

	tree->mkdir(path); // may exist
	tree->chdir("/");
	for (const uint32 ordinal : ordinals)
		tree->unlink(inode_t(ordinal));
	if (tree->chdir(path) == DTE_OK)
		for (const uint32 ordinal : ordinals)
			tree->link(inode_t(ordinal));
	tree->chdir("/");
}

class builder_t {
public:
	builder_t(const class_list_t& list, const vtable_tree_t& vtables)
		: list_(list), vtables_(vtables), fields_(find_fields(list, vtables)),
		  library_(find_library(list, load_settings())) {
		for (const class_t& c : list.classes)
			add_limits(c);
	}

	/** @brief Makes the type of @p c, and those of its bases before
	 * @return the size it has as a base, 0 if there is no type */
	asize_t build(const class_t& c);

	/** @brief The classes that were built with bbases and members */
	std::set<const class_t*> built() const {
		std::set<const class_t*> out;
		for (const auto& [c, size] : sizes_)
			out.insert(c);
		return out;
	}

	void finish() const {
		move_types(own_, FOLDER);
		move_types(libraries_, LIBRARY_FOLDER);
		cl_log("%u class types created, %u already there, %u failed, %u bases "
			   "left out because they don't fit",
			unsigned(created_), unsigned(existing_), unsigned(failed_),
			unsigned(misfits_));
	}

private:
	const class_list_t& list_;
	const vtable_tree_t& vtables_;
	const std::map<const class_t*, fields_t> fields_;
	const library_t library_;
	std::map<const class_t*, asize_t> sizes_;
	/** The space classes have as a base. It may be smaller than an object:
	 * the class of the whole object places the virtual bases */
	std::map<const class_t*, asize_t> limits_;
	std::vector<uint32> own_, libraries_; /**< Ordinals of the new types */
	size_t created_ = 0, existing_ = 0, failed_ = 0, misfits_ = 0;

	void add_limits(const class_t& c);
	bool save(const class_t& c, const qstring& name, udt_type_data_t& udt);
	void declare(const qstring& name) const;
	asize_t size_as_base(const tinfo_t& type) const;
	void add_values(udt_type_data_t& udt, const fields_t& fields, asize_t& from,
		asize_t to) const;
	void add_fields(udt_type_data_t& udt, const fields_t& fields, asize_t& from,
		asize_t to);
	void add_members(const class_t& c, udt_type_data_t& udt, asize_t end);
	void build_vtable(const vtable_node_t& node);
};

/** @brief Limits the bases of @p c to the space up to the next base, or the end
 */
void builder_t::add_limits(const class_t& c) {
	for (const base_t& b : c.bases) {
		const class_t* base = list_.find_base(b);
		if (b.is_virtual || b.offset == UNKNOWN_OFFSET || base == nullptr)
			continue;
		asize_t& space = limits_.emplace(base, BADSIZE).first->second;
		if (sval_t(c.size) > b.offset)
			space = std::min(space, c.size - b.offset);
		for (const base_t& next : c.bases)
			if (next.offset != UNKNOWN_OFFSET && next.offset > b.offset)
				space = std::min(space, asize_t(next.offset - b.offset));
	}
}

/** @brief Where the members of a class derived from @p type start. That may be
 * in the padding at its end, by the rules of the database's compiler */
asize_t builder_t::size_as_base(const tinfo_t& type) const {
	udt_type_data_t udt;
	udt.taudt_bits |= TAUDT_CPPOBJ;
	add_member(udt, "base", type, 0, TAFLD_BASECLASS);
	add_member(udt, "next", tinfo_t(BT_INT8 | BTMT_CHAR), type.get_size());
	tinfo_t derived;
	udt_type_data_t placed;
	return derived.create_udt(udt) && derived.get_udt_details(&placed) &&
				   placed.size() == 2
			   ? asize_t(placed[1].offset / 8)
			   : type.get_size();
}

/** @brief Declares a class, for types that point to it */
void builder_t::declare(const qstring& name) const {
	tinfo_t type;
	if (!type.get_named_type(get_idati(), name.c_str()))
		type.create_forward_decl(get_idati(), BTF_STRUCT, name.c_str());
}

bool builder_t::save(
	const class_t& c, const qstring& name, udt_type_data_t& udt) {
	const udt_type_data_t wanted = udt;
	tinfo_t type;
	bool ok = type.create_udt(udt);
	// IDA places the members itself
	udt_type_data_t got;
	ok = ok && type.get_udt_details(&got) && got.size() == wanted.size();
	for (size_t i = 0; ok && i < got.size(); i++)
		ok = got[i].offset == wanted[i].offset;
	ok = ok &&
		 type.set_named_type(get_idati(), name.c_str(), NTF_REPLACE) == TERR_OK;
	if (!ok) {
		failed_++;
		return false;
	}
	const uint32 ordinal = get_type_ordinal(get_idati(), name.c_str());
	(library_.count(&c) != 0 ? libraries_ : own_).push_back(ordinal);
	return true;
}

/** @brief Adds the numbers and pointers between @p from and @p to, and bytes
 * for the space before each
 * @param from moves to the end of the last one */
void builder_t::add_values(udt_type_data_t& udt, const fields_t& fields,
	asize_t& from, asize_t to) const {
	const auto& values = fields.values;

	for (auto it = values.lower_bound(from); it != values.end(); it++) {
		auto [offset, type] = *it;
		const asize_t end = offset + type.get_size();
		if (end > to) break;

		const auto pointer = fields.pointers.find(offset);
		if (pointer != fields.pointers.end() &&
			!list_.is_ambiguous(pointer->second->name)) {
			const qstring object = type_name(*pointer->second);

			declare(object);
			type.get_named_type(get_idati(), object.c_str());
			type.create_ptr(type);
		}

		add_bytes(udt, from, offset);
		add_member(udt, field_name(offset), type, offset);
		from = end;
	}
}

/** @brief Adds whole objects too, except for those that don't fit */
void builder_t::add_fields(
	udt_type_data_t& udt, const fields_t& fields, asize_t& from, asize_t to) {
	for (const auto& [offset, cls] : fields.objects) {
		if (offset < from || offset >= to || build(*cls) == 0) continue;

		tinfo_t type;
		if (!get_type(type_name(*cls), &type) ||
			offset % type.get_alignment() != 0 || type.get_size() > to - offset)
			continue;

		add_values(udt, fields, from, offset);
		add_bytes(udt, from, offset);
		add_member(udt, field_name(offset), type, offset);
		from = offset + type.get_size();
	}

	add_values(udt, fields, from, to);
}

/** @brief Adds the direct bases, and the fields between them. Virtual ones
 * aren't part of a class: where they are depends on the class of the whole
 * object
 * @param end of the members in @p udt */
void builder_t::add_members(
	const class_t& c, udt_type_data_t& udt, asize_t end) {
	asize_t space = c.size != 0 ? c.size : BADSIZE;
	if (const auto it = limits_.find(&c); it != limits_.end())
		space = std::min(space, it->second);
	fields_t fields;
	if (const auto it = fields_.find(&c); it != fields_.end())
		fields = it->second;

	struct part_t {
		asize_t offset, size;
		const class_t* cls;
	};
	std::vector<part_t> parts;
	for (const base_t& b : c.bases) {
		if (b.is_virtual || b.offset == UNKNOWN_OFFSET || b.offset < 0)
			continue;
		const class_t* base = list_.find_base(b);
		if (base == nullptr) continue;
		if (const asize_t size = build(*base); size != 0)
			parts.push_back({ asize_t(b.offset), size, base });
	}
	std::stable_sort(parts.begin(), parts.end(),
		[](const part_t& a, const part_t& b) { return a.offset < b.offset; });

	for (size_t i = 0; i < parts.size(); i++) {
		const part_t& p = parts[i];
		asize_t limit = space;
		if (i + 1 < parts.size()) limit = std::min(limit, parts[i + 1].offset);
		if (p.offset < end || p.offset + p.size > limit) {
			if (p.size > 1) misfits_++; // an empty class takes no space
			continue;
		}
		add_fields(udt, fields, end, p.offset);
		add_bytes(udt, end, p.offset);
		tinfo_t type;
		type.get_named_type(get_idati(), type_name(*p.cls).c_str());
		qstring name;
		name.sprnt("baseclass_%" FMT_EA "X", p.offset);
		add_member(udt, name, type, p.offset, TAFLD_BASECLASS);
		end = p.offset + p.size;
	}
	add_fields(udt, fields, end, space);
	if (c.size != 0) add_bytes(udt, end, space);
}

void builder_t::build_vtable(const vtable_node_t& node) {
	const qstring name = vtable_type_name(node);
	tinfo_t type;
	if (get_type(name, &type)) return;

	// what the methods get is a pointer to the subobject
	const vtable_node_t* part = &node;
	while (part->offset != 0 && part->parent != nullptr)
		part = part->parent;
	tinfo_t this_type(BT_VOID);
	if (part->offset == 0) {
		const qstring object = type_name(*part->cls);
		declare(object);
		this_type.get_named_type(get_idati(), object.c_str());
	}
	this_type.create_ptr(this_type);

	const bool is_64bit = inf_is_64bit();
	func_type_data_t f;
	f.rettype = tinfo_t(is_64bit ? BT_INT64 : BT_INT32);
	f.set_cc(CM_CC_UNKNOWN);
	// The number of arguments isn't known. With `...` the decompiler finds
	// them at each call, but only x64 passes them like any others
	if (is_x64()) {
		f.set_cc(CM_CC_ELLIPSIS);
		funcarg_t& arg = f.push_back();
		arg.name = "this";
		arg.type = this_type;
	}
	tinfo_t slot;
	slot.create_func(f);
	slot.create_ptr(slot);

	udt_type_data_t udt;
	udt.taudt_bits |= TAUDT_VFTABLE;
	for (size_t i = 0; i < node.slots.size(); i++)
		add_member(udt, node.slots[i].name, slot, i * ptr_size());
	if (save(*node.cls, name, udt) && node.ea != BADADDR)
		set_vftable_ea(get_type_ordinal(get_idati(), name.c_str()), node.ea);
}

asize_t builder_t::build(const class_t& c) {
	const auto [it, is_new] = sizes_.emplace(&c, 0); // broken RTTI may loop
	if (!is_new) return it->second;
	asize_t& size = it->second;
	if (list_.is_ambiguous(c.name)) return 0;

	const qstring name = type_name(c);
	tinfo_t type;
	if (get_type(name, &type)) {
		existing_++;
		return size = size_as_base(type);
	}

	udt_type_data_t udt;
	add_members(c, udt, 0);
	// the pointer to the vtable may be in the base at the start
	const vtable_node_t* vtable = vtables_.find(&c, 0);
	const bool in_base = !udt.empty() && udt[0].is_baseclass() &&
						 (udt[0].type.has_vftable() ||
							 (vtable != nullptr && vtable->parent != nullptr));
	if (vtable != nullptr && !in_base) {
		udt.clear();
		const qstring vtable_name = vtable_type_name(*vtable);
		declare(vtable_name);
		tinfo_t ptr;
		ptr.get_named_type(get_idati(), vtable_name.c_str());
		ptr.create_ptr(ptr);
		add_member(udt, VTBL_MEMNAME, ptr, 0, TAFLD_VFTABLE);
		add_members(c, udt, ptr_size());
	}
	udt.taudt_bits |= TAUDT_CPPOBJ;
	if (udt.empty()) return 0; // nothing is known about it

	declare(name);
	for (const vtable_node_t* node : vtables_.all_of(&c))
		build_vtable(*node);
	if (!save(c, name, udt) || !get_type(name, &type)) return 0;
	created_++;
	return size = size_as_base(type);
}

} // namespace

qstring type_name(const class_t& c) {
	qstring name = c.name;
	for (const char* s : { "(anonymous namespace)", "`anonymous namespace'" })
		name.replace(s, "_anonymous_namespace_");
	validate_name(&name, VNT_TYPE);
	return name;
}

qstring vtable_type_name(const vtable_node_t& node) {
	qstring name = type_name(*node.cls);
	if (node.offset != 0) name.cat_sprnt("_%04" FMT_EA "X", node.offset);
	return name + VTBL_SUFFIX;
}

void create_class_types(
	const class_list_t& list, const std::vector<const class_t*>& classes) {
	show_wait_box("HIDECANCEL\nClassic: creating class types");
	begin_type_updating(UTP_STRUCT);

	const vtable_tree_t vtables(list);
	builder_t builder(list, vtables);
	for (const class_t* c : classes)
		builder.build(*c);
	builder.finish();

	end_type_updating(UTP_STRUCT);
	set_vtable_types(list, vtables, builder.built());
	set_this_types(list, vtables, { classes.begin(), classes.end() });
	hide_wait_box();
	refresh_windows({ BWN_TILS, BWN_PSEUDOCODE, BWN_NAMES, BWN_DISASM });
}

} // namespace classic
