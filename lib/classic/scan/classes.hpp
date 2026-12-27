#pragma once

/**
 * @file classes.hpp
 * @brief classes, their bases, vtables and methods found by a scan
 */
#include <pro.h>
#include <deque>
#include <map>
#include <set>
#include <vector>

namespace classic {

/** @brief An offset that isn't stored in the binary */
constexpr sval_t UNKNOWN_OFFSET = sval_t(uval_t(1) << (sizeof(uval_t) * 8 - 1));

/** @brief A direct base */
struct base_t {
	qstring name;
	ea_t typeinfo = BADADDR;
	sval_t offset = 0; /**< In the derived object, or UNKNOWN_OFFSET */
	bool is_virtual = false;
};

enum class vtable_kind_t {
	OWN,
	/** Used only while an object of a derived class is being built */
	CONSTRUCTION,
	/** One of several for the same subobject: only one is the class's own, the
	 * others are construction vtables */
	AMBIGUOUS,
};

struct vtable_t {
	ea_t ea = BADADDR; /**< Address point: what objects point to */
	sval_t offset = 0; /**< Offset of the subobject it is for */
	size_t slots = 0;
	vtable_kind_t kind = vtable_kind_t::OWN;
};

enum class method_kind_t {
	METHOD,
	CTOR,
	DTOR,
	CTOR_OR_DTOR, /**< It sets the vtable, but the rest isn't clear */
};

/** @brief Compilers make several functions of one constructor or destructor */
enum class variant_t {
	COMPLETE, /**< For whole objects */
	BASE,	  /**< Itanium: for the part of a derived object */
	DELETING, /**< A destructor that frees the memory too */
};

struct method_t {
	ea_t ea = BADADDR;
	qstring name; /**< Without the class */
	method_kind_t kind = method_kind_t::METHOD;
	/** Other classes have it too: the linker merges functions with the same
	 * code */
	bool shared = false;
	bool from_code = false; /**< Not a name: what the function does */

	// of constructors and destructors from code
	variant_t variant = variant_t::COMPLETE;
	bool sure = false; /**< The kind and the class have good evidence */
};

/** @brief Where a class is known from, a set of flags */
enum evidence_t : uint32 {
	EV_RTTI = 1,
	EV_SYMBOL = 2,	 /**< A name in the database */
	EV_THROW = 4,	 /**< MSVC throw information */
	EV_TYPE = 8,	 /**< A type that fits what the binary says */
	EV_LIBRARY = 16, /**< A function IDA recognized as a library one */
};

struct class_t {
	qstring name;
	ea_t typeinfo = BADADDR; /**< Itanium typeinfo or MSVC type descriptor */
	uint32 evidence = 0;
	bool imported = false; /**< Defined in another library */
	asize_t size = 0;	   /**< Of an object, 0 if unknown */
	std::vector<base_t> bases;
	std::vector<vtable_t> vtables;
	std::vector<method_t> methods;

	/** @brief Adds a vtable unless it is already known */
	void add_vtable(const vtable_t& vt);
	/** @brief The vtable of the whole object, null if unknown or ambiguous */
	const vtable_t* primary_vtable() const;
};

/** @brief The result of a scan */
class class_list_t {
public:
	class_list_t() = default;
	// a copy's maps would point to the classes of the original
	class_list_t(class_list_t&&) = default;
	class_list_t& operator=(class_list_t&&) = default;

	std::deque<class_t> classes;	  /**< Adding one keeps references valid */
	std::vector<vtable_t> candidates; /**< Look like vtables, no class known */

	/** @brief Finds the class with this typeinfo, or adds it */
	class_t& add(ea_t typeinfo, const qstring& name);
	/** @brief Finds a class by name, or adds it */
	class_t& add(const qstring& name);
	/** @brief Adds a class even if there is one with this name */
	class_t& add_another(const qstring& name);

	class_t* find(ea_t typeinfo);
	const class_t* find(ea_t typeinfo) const;
	/** @brief Null too if several classes have the name, such as those in the
	 * anonymous namespaces of different files */
	class_t* find(const qstring& name);
	bool is_ambiguous(const qstring& name) const;
	/** @brief Whether @p base is an ancestor of @p cls */
	bool derives_from(const class_t& cls, const class_t& base) const;
	/** @brief Whether @p cls or an ancestor has a virtual base */
	bool has_virtual_bases(const class_t& cls) const;
	/** @brief The class @p base refers to, null if unknown */
	const class_t* find_base(const base_t& base) const;

private:
	std::set<const class_t*> ancestors(const class_t& cls) const;

	std::map<ea_t, class_t*> by_typeinfo_;
	std::map<qstring, class_t*> by_name_; /**< Null if ambiguous */
};

/** @brief `RTTI, symbol` */
qstring evidence_text(uint32 evidence);

} // namespace classic
