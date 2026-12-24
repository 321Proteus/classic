target_sources(classic PRIVATE
    classes.cpp
    classes.hpp
    itanium.cpp
    library.cpp
    library.hpp
    msvc.cpp
    msvc_throws.cpp
    scan.cpp
    scan.hpp
    sources.hpp
    symbols.cpp
    types.cpp
    vtables.cpp
)

add_subdirectory(code)
