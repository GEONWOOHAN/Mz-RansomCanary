# ── Hook DLL ──────────────────────────────────────────────────────────────
# 64-bit (64.dll) 과 32-bit (32.dll) 두 개를 빌드해야 합니다.
#
# 64-bit: cmake -B build64 -A x64  → dll/64.dll
# 32-bit: cmake -B build32 -A Win32 → dll/32.dll
#
# 두 아키텍처를 단일 cmake --build로 생성하려면 Visual Studio generator의
# multi-arch 기능을 사용하거나 위처럼 별도 빌드 디렉터리를 사용하세요.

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
    target_link_libraries(hookdll PRIVATE detours::detours)   # vcpkg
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

# 아키텍처에 따라 출력 이름 결정: 64.dll 또는 32.dll
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set_target_properties(hookdll PROPERTIES OUTPUT_NAME "64")
else()
    set_target_properties(hookdll PROPERTIES OUTPUT_NAME "32")
endif()

set_target_properties(hookdll PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
