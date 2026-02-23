# ── Hook DLL ──────────────────────────────────────────────────────────────
# 64-bit: cmake -B build64 -A x64    → bin/Release/64.dll
# 32-bit: cmake -B build32 -A Win32  → bin/Release/32.dll

add_library(hookdll SHARED
    dllmain.cpp
    hooks.cpp
    log.cpp
)

# ── Detours ───────────────────────────────────────────────────────────────
if(DETOURS_ROOT)
    if(CMAKE_SIZEOF_VOID_P EQUAL 8)
        set(_det_lib "${DETOURS_ROOT}/lib.X64/detours.lib")
    else()
        set(_det_lib "${DETOURS_ROOT}/lib.X86/detours.lib")
    endif()
    target_include_directories(hookdll PRIVATE "${DETOURS_ROOT}/include")
    target_link_libraries(hookdll PRIVATE "${_det_lib}")
else()
    # vcpkg installs detours without a CMake config file, so use find_path/find_library.
    find_path(DETOURS_INCLUDE_DIR NAMES detours/detours.h REQUIRED)
    find_library(DETOURS_LIBRARY NAMES detours REQUIRED)
    target_include_directories(hookdll PRIVATE "${DETOURS_INCLUDE_DIR}")
    target_link_libraries(hookdll PRIVATE "${DETOURS_LIBRARY}")
endif()


target_include_directories(hookdll PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/shared"
)

target_link_libraries(hookdll PRIVATE
    advapi32
    bcrypt
    winhttp
    user32
    shell32
)

target_compile_definitions(hookdll PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_compile_options(hookdll PRIVATE
    /W4
    /WX-
    /MP
    $<$<CONFIG:Release>:/O2 /GL>
    $<$<CONFIG:Debug>:/Od /Zi>
)

target_link_options(hookdll PRIVATE
    $<$<CONFIG:Release>:/LTCG>
    /SUBSYSTEM:WINDOWS
)

# Output name is derived from pointer width: 64.dll (x64) or 32.dll (x86)
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_target_properties(hookdll PROPERTIES OUTPUT_NAME "64")
else()
    set_target_properties(hookdll PROPERTIES OUTPUT_NAME "32")
endif()

set_target_properties(hookdll PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
