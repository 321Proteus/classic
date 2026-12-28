#pragma once

/**
 * @file segments.hpp
 * @brief What kind of segment an address is in
 */
#include <pro.h>
#include <funcs.hpp>
#include <idp.hpp>
#include <segment.hpp>
#include "read.hpp"

namespace classic {

/**
 * @brief Whether @p s is a table of pointers for the loader: the ELF and Mach-O
 * GOT, and the functions to run at start and exit
 */
inline bool is_loader_table(const segment_t* s) {
	static const char* const SECTIONS[] = {
		".got",
		".got.plt",
		".init_array",
		".fini_array",
		"__got",
		"__auth_got",
		"__la_symbol_ptr",
		"__nl_symbol_ptr",
		"__mod_init_func",
		"__mod_term_func",
	};

	qstring name;
	get_segm_name(&name, s);
	for (const char* n : SECTIONS)
		if (name == n) return true;

	return false;
}

/**
 * @brief Whether @p s holds initialized data: constants, vtables, RTTI
 *
 * Mach-O `__TEXT` data sections are executable too, so permissions only
 * decide when the segment type says nothing
 */
inline bool is_data_seg(const segment_t* s) {
	if (s == nullptr) return false;
	switch (s->type) {
	case SEG_CODE:
	case SEG_XTRN:
	case SEG_BSS:  return false;
	case SEG_NORM: return (s->perm & SEGPERM_EXEC) == 0;
	default:	   return true;
	}
}

inline bool is_extern(ea_t ea) {
	const segment_t* s = getseg(ea);
	return s != nullptr && s->type == SEG_XTRN;
}

/** @brief Where the function @p f jumps to if it does nothing else, or BADADDR
 */
inline ea_t thunk_target(func_t* f) {
	if ((f->flags & FUNC_THUNK) == 0) return BADADDR;
	ea_t ptr;
#if IDA_SDK_VERSION >= 940
	func_entry_info_t fi;
	if (!get_func_entry_info(&fi, f->start_ea)) return BADADDR;
	return calc_thunk_function_target(&fi, &ptr);
#else
	return calc_thunk_func_target(f, &ptr);
#endif
}

/** @brief Whether the function @p f only jumps to an imported one */
inline bool is_import_thunk(func_t* f) { return is_extern(thunk_target(f)); }

/** @brief Where the code a pointer refers to is: the ones to Thumb code are odd
 */
inline ea_t code_address(ea_t p) { return is_arm32() ? p & ~ea_t(1) : p; }

/** @brief Reads a vtable slot */
inline ea_t read_slot(ea_t ea) { return code_address(read_ptr(ea)); }

/** @brief Whether @p ea can be what a vtable slot points to */
inline bool is_func_target(ea_t ea) {
	ea = code_address(ea);
	// ELF libraries start at address 0, so a null pointer looks valid
	const segment_t* s = ea == 0 ? nullptr : getseg(ea);
	if (s == nullptr) return false;

	if (s->type == SEG_XTRN) return true; // an imported method

	return !is_data_seg(s) && is_loaded(ea);
}

} // namespace classic
