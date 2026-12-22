cmake_minimum_required(VERSION 3.25)

if (NOT DEFINED IDASDK AND DEFINED ENV{IDASDK})
    set(IDASDK "$ENV{IDASDK}")
endif()
 
if (NOT DEFINED IDASDK)
    message(SEND_ERROR "IDASDK is not set (pass -DIDASDK=... or set the \
        environment variable). Please point it at your IDA SDK root directory.")
elseif (EXISTS "${IDASDK}/cmake/idasdk_init.cmake")
    # IDA SDK 9.4+ ships its own CMake layout
    include("${IDASDK}/cmake/idasdk_init.cmake")
elseif (EXISTS "${IDASDK}/ida-cmake/bootstrap.cmake")
    # Older SDKs: github.com/allthingsida/ida-cmake cloned into the SDK root
    include("${IDASDK}/ida-cmake/bootstrap.cmake")
else()
    message(SEND_ERROR "No CMake layout found in ${IDASDK}: expected \
        cmake/idasdk_init.cmake (SDK 9.4+) or ida-cmake/bootstrap.cmake.")
endif()

project(classic CXX)

find_package(idasdk REQUIRED)

ida_add_plugin(classic SOURCES ${CMAKE_SOURCE_DIR}/src/main.cpp)
target_include_directories(classic PRIVATE ${CMAKE_SOURCE_DIR}/src)

set_target_properties(classic PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
)

if (NOT MSVC)
    target_compile_options(classic PRIVATE "SHELL:-include type_traits")

    add_library(classic_warnings INTERFACE)
    target_compile_options(classic_warnings INTERFACE "SHELL:-Wno-format")
    target_link_libraries(classic PRIVATE classic_warnings)
endif()

get_target_property(CLASSIC_PLUGINS_DIR classic LIBRARY_OUTPUT_DIRECTORY)
set_target_properties(classic PROPERTIES
    LIBRARY_OUTPUT_DIRECTORY $<1:${CLASSIC_PLUGINS_DIR}/classic>
    RUNTIME_OUTPUT_DIRECTORY $<1:${CLASSIC_PLUGINS_DIR}/classic>
)

add_custom_command(TARGET classic POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        ${CMAKE_SOURCE_DIR}/ida-plugin.json $<TARGET_FILE_DIR:classic>
    VERBATIM
)

add_subdirectory(src)

if (UNIX AND NOT APPLE)
    target_link_options(classic PRIVATE -Wl,--no-undefined)
endif()
