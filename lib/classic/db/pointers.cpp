#include "pointers.hpp"
#include "read.hpp"
#include "segments.hpp"
#include <algorithm>
#include <cstring>
#include <nalt.hpp>

namespace classic {

bool has_rvas() { return inf_is_64bit() && inf_get_filetype() == f_PE; }

pointer_range_t pointers_to(const pointers_t& pointers, ea_t target) {
	auto first = std::lower_bound(
		pointers.begin(), pointers.end(), pointer_t{ target, 0 });
	auto last = first;
	while (last != pointers.end() && last->target == target)
		++last;
	return { first, last };
}

namespace {

enum class target_t { NONE, DATA, CODE };

/**
 * @brief Classifies addresses. Neighbouring pointers mostly go to the same
 * segment, so the last one is tried first
 */
class classifier_t {
public:
	target_t operator()(ea_t ea) {
		if (!last_.contains(ea)) {
			const segment_t* s = getseg(ea);
			if (s == nullptr) return target_t::NONE;
			last_ = *s;
			kind_ = is_data_seg(s)		 ? target_t::DATA
					: is_func_target(ea) ? target_t::CODE
										 : target_t::NONE;
		}
		return kind_;
	}

private:
	range_t last_{ 0, 0 };
	target_t kind_ = target_t::NONE;
};

template <class T> T load(const bytevec_t& buf, size_t i) {
	T v;
	memcpy(&v, &buf[i], sizeof(v));
	return v;
}

} // namespace

void pointer_index_t::build() {
	to_data.clear();
	rva_to_data.clear();
	to_code.clear();

	const size_t psz = ptr_size();
	const bool rvas = has_rvas();
	const ea_t base = get_imagebase();
	classifier_t classify, classify_rva;

	for (segment_t* s = get_first_seg(); s != nullptr;
		s = get_next_seg(s->start_ea)) {
		if (!is_data_seg(s) || is_loader_table(s)) continue;

		bytevec_t buf;
		buf.resize(s->size());
		if (get_bytes(buf.begin(), buf.size(), s->start_ea, GMB_READALL) <= 0)
			continue;

		for (size_t i = align_up(s->start_ea, 4) - s->start_ea;
			i + 4 <= buf.size(); i += 4) {
			const ea_t at = s->start_ea + i;

			if (rvas) {
				const uint32 rva = load<uint32>(buf, i);
				if (rva != 0 && classify_rva(base + rva) == target_t::DATA)
					rva_to_data.push_back({ base + rva, at });
			}

			if (at % psz != 0 || i + psz > buf.size()) continue;
			ea_t p = psz == 8 ? ea_t(load<uint64>(buf, i))
							  : ea_t(load<uint32>(buf, i));
			if (p == 0) continue;
			target_t kind = classify(p);
			if (kind == target_t::NONE && untag(p) != p) {
				p = untag(p);
				kind = classify(p);
			}
			if (kind == target_t::DATA) to_data.push_back({ p, at });
			if (kind == target_t::CODE) to_code.push_back(at);
		}
	}

	std::sort(to_data.begin(), to_data.end());
	std::sort(rva_to_data.begin(), rva_to_data.end());
}

} // namespace classic
