#pragma once

/**
 * @file pointers.hpp
 * @brief Index of the pointers stored in the data segments
 */
#include <pro.h>
#include <vector>

namespace classic {

/** @brief A pointer to @p target, stored at @p at */
struct pointer_t {
	ea_t target;
	ea_t at;

	bool operator<(const pointer_t& r) const {
		return target != r.target ? target < r.target : at < r.at;
	}
};

/** @brief Pointers sorted by target */
using pointers_t = std::vector<pointer_t>;

/** @brief The pointers to one target, for range-based for */
struct pointer_range_t {
	pointers_t::const_iterator first, last;
	pointers_t::const_iterator begin() const { return first; }
	pointers_t::const_iterator end() const { return last; }
};

/** @brief Finds the pointers to @p target */
pointer_range_t pointers_to(const pointers_t& pointers, ea_t target);

/**
 * @brief Every pointer stored in the data segments. Read once, in place of IDA
 * xrefs, which don't exist for data that wasn't analyzed
 */
struct pointer_index_t {
	pointers_t to_data;		   /**< Pointers to data */
	pointers_t rva_to_data;	   /**< 64-bit PE: 32-bit image offsets of data */
	std::vector<ea_t> to_code; /**< Where code pointers are, ascending */

	void build();
};

/** @brief 64-bit PE files store most of the RTTI as 32-bit image offsets */
bool has_rvas();

} // namespace classic
