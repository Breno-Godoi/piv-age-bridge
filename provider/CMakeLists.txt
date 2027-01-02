cmake_minimum_required(VERSION 3.20)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(piv_age_provider LANGUAGES CXX)
    include(CTest)
endif()

find_package(Threads REQUIRED)

add_library(piv-age-pkcs11 SHARED provider.cpp helper_process.cpp json.cpp pin_channel.cpp)
if(WIN32)
    target_sources(piv-age-pkcs11 PRIVATE provider.def)
endif()
target_compile_features(piv-age-pkcs11 PRIVATE cxx_std_20)
target_link_libraries(piv-age-pkcs11 PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
set_target_properties(piv-age-pkcs11 PROPERTIES
    PREFIX ""
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
if(MSVC)
    target_compile_options(piv-age-pkcs11 PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(piv-age-pkcs11 PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
