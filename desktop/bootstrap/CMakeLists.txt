cmake_minimum_required(VERSION 3.20)

if(NOT WIN32)
    return()
endif()
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(piv_age_bootstrap LANGUAGES CXX RC)
endif()
enable_language(RC)

get_filename_component(BRIDGE_ICON "${CMAKE_CURRENT_SOURCE_DIR}/../../integrations/veracrypt/assets/vault.ico" ABSOLUTE)
set(BRIDGE_MANIFEST "${CMAKE_CURRENT_SOURCE_DIR}/bootstrap.manifest")
configure_file(bootstrap.rc.in "${CMAKE_CURRENT_BINARY_DIR}/bootstrap.rc" @ONLY)
add_executable(piv-age-bootstrap WIN32 bootstrap.cpp "${CMAKE_CURRENT_BINARY_DIR}/bootstrap.rc")
target_compile_features(piv-age-bootstrap PRIVATE cxx_std_20)
target_link_libraries(piv-age-bootstrap PRIVATE user32)
set_target_properties(piv-age-bootstrap PROPERTIES
    OUTPUT_NAME "Open Vault"
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
if(MSVC)
    target_compile_options(piv-age-bootstrap PRIVATE /W4 /permissive- /utf-8)
    # The explicit resource supplies the asInvoker manifest.
    target_link_options(piv-age-bootstrap PRIVATE /MANIFEST:NO)
else()
    target_compile_options(piv-age-bootstrap PRIVATE -Wall -Wextra -Wpedantic)
    target_link_options(piv-age-bootstrap PRIVATE -municode -static)
endif()
