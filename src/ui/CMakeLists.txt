target_sources(classic PRIVATE
    actions.cpp
    actions.hpp
    class_list.cpp
    class_list.hpp
    icon.cpp
    icon.hpp
    settings_form.cpp
    settings_form.hpp
)

# assets/logo.svg as the string LOGO_SVG
set(LOGO ${CMAKE_SOURCE_DIR}/assets/logo.svg)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${LOGO})
file(READ ${LOGO} LOGO_TEXT)
file(CONFIGURE OUTPUT ${CMAKE_BINARY_DIR}/generated/logo_svg.h
    CONTENT "static const char LOGO_SVG[] = R\"SVG(@LOGO_TEXT@)SVG\";\n" @ONLY)
target_include_directories(classic PRIVATE ${CMAKE_BINARY_DIR}/generated)
