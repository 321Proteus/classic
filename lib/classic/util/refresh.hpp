#pragma once

/**
 * @file refresh.hpp
 * @brief Redraws IDA's windows
 */
#include <pro.h>
#include <kernwin.hpp>
#include <initializer_list>

namespace classic {

/**
 * @brief Redraws the windows of these types
 * @param windows `BWN_` numbers. The `IWID_` masks are 128-bit since SDK 9.3,
 * which MSVC needs another library for
 */
inline void refresh_windows(std::initializer_list<int> windows) {
	uint64 mask = 0;
	for (const int w : windows)
		mask |= uint64(1) << w;
#if IDA_SDK_VERSION >= 930
	mark_builtin_widgets(mask);
#else
	request_refresh(mask);
#endif
}

} // namespace classic
