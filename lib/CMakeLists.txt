# Everything but the user interface, for the plugin and for other plugins. They
# need find_package(idasdk) first, then:
#   add_subdirectory(classic/lib)
#   target_link_libraries(<plugin> PRIVATE classic::core)
add_library(classic_core STATIC)
add_library(classic::core ALIAS classic_core)

target_include_directories(classic_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(classic_core PUBLIC idasdk::plugin)

set_target_properties(classic_core PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
)

# What the SDK headers need
add_library(classic_options INTERFACE)
if (MSVC)
    target_compile_options(classic_options INTERFACE /w)
else()
    target_compile_options(classic_options INTERFACE
        -w "SHELL:-include type_traits" "SHELL:-Wno-format")
endif()
target_link_libraries(classic_core PRIVATE classic_options)

add_subdirectory(classic)
