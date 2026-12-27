#pragma once

/**
 * @file read.hpp
 * @brief Small database readers
 */
#include <pro.h>
#include <bytes.hpp>
#include <ida.hpp>
#include <idp.hpp>

namespace classic {

/** @brief Pointer size of the database, 4 or 8 */
inline int ptr_size() { return inf_is_64bit() ? 8 : 4; }

/** @brief Whether the database has 64-bit Intel code */
inline bool is_x64() { return PH.id == PLFM_386 && inf_is_64bit(); }

/** @brief Whether the idb has 32-bit ARM code */
inline bool is_arm32() { return PH.id == PLFM_ARM && !inf_is_64bit(); }

inline ea_t read_ptr(ea_t ea) {
	return ptr_size() == 8 ? ea_t(get_qword(ea)) : ea_t(get_dword(ea));
}

/**
 * @brief Clears the top bit of a 64-bit pointer. Apple's arm64 ABI sets it in
 * typeinfos, for class names that may be in several libraries
 */
inline ea_t untag(ea_t p) {
	return ptr_size() == 8 ? ea_t(uint64(p) & ~(uint64(1) << 63)) : p;
}

/** @brief Reads a pointer-sized signed number */
inline sval_t read_sptr(ea_t ea) {
	return ptr_size() == 8 ? sval_t(int64(get_qword(ea)))
						   : sval_t(int32(get_dword(ea)));
}

/**
 * @brief Reads a NUL-terminated printable ASCII string
 * @return false if it is empty, too long, or has other characters
 */
inline bool read_ascii(ea_t ea, qstring* out, size_t max_len = 4096) {
	out->clear();
	for (size_t i = 0; i < max_len && is_loaded(ea + i); i++) {
		const uchar c = get_byte(ea + i);
		if (c == 0) return !out->empty();
		if (c < 0x20 || c >= 0x7F) return false;

		out->append(char(c));
	}

	return false;
}

} // namespace classic
