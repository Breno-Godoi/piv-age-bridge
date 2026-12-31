add_executable(provider-fake-helper fake_helper.cpp)
add_executable(provider-smoke smoke.cpp)
add_executable(provider-boundaries boundaries.cpp ../helper_process.cpp ../json.cpp)
foreach(target provider-fake-helper provider-smoke provider-boundaries)
    target_compile_features(${target} PRIVATE cxx_std_20)
    set_target_properties(${target} PROPERTIES MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endforeach()
target_link_libraries(provider-smoke PRIVATE ${CMAKE_DL_LIBS})
target_link_libraries(provider-boundaries PRIVATE Threads::Threads ${CMAKE_DL_LIBS})
add_test(NAME provider-smoke
    COMMAND provider-smoke $<TARGET_FILE:piv-age-pkcs11> $<TARGET_FILE:provider-fake-helper>)
add_test(NAME provider-boundaries
    COMMAND provider-boundaries $<TARGET_FILE:provider-fake-helper>)
