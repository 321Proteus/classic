#pragma once

/**
 * @file hash.hpp
 * @brief String hashing
 */

/**
 * @brief Generate a compile time string constant hash, for switching over
 * strings
 * Source: https://stackoverflow.com/questions/16388510
 */
constexpr unsigned int str_cth(const char* str, int h = 0) {
	return !str[h] ? 5381 : (str_cth(str, h + 1) * 33) ^ str[h];
}
