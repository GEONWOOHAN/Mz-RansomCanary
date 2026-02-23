cmake_minimum_required(VERSION 3.20)
project(MZRansomwareDetection LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Detours ───────────────────────────────────────────────────────────────
# Option A: vcpkg  →  pass -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
# Option B: manual →  -DDETOURS_ROOT=<dir>  (dir must contain include/ and lib/ or lib.X64/)
set(DETOURS_ROOT "" CACHE PATH "Detours installation root (manual, leave empty for vcpkg)")

if(DETOURS_ROOT)
    set(DETOURS_INCLUDE "${DETOURS_ROOT}/include")
    # Support both vcpkg-style 'lib' and Detours-source-style 'lib.X64'
    if(EXISTS "${DETOURS_ROOT}/lib.X64/detours.lib")
        set(DETOURS_LIB "${DETOURS_ROOT}/lib.X64/detours.lib")
    elseif(EXISTS "${DETOURS_ROOT}/lib/detours.lib")
        set(DETOURS_LIB "${DETOURS_ROOT}/lib/detours.lib")
    else()
        message(FATAL_ERROR "detours.lib not found under ${DETOURS_ROOT}/lib or ${DETOURS_ROOT}/lib.X64")
    endif()
else()
    # Auto-select x86 or x64 vcpkg triplet based on target architecture
    if(CMAKE_SIZEOF_VOID_P EQUAL 4)
        set(_VCPKG_TRIPLET "x86-windows")
    else()
        set(_VCPKG_TRIPLET "x64-windows")
    endif()
    find_path(DETOURS_INCLUDE_DIRS "detours/detours.h"
        HINTS "C:/vcpkg/installed/${_VCPKG_TRIPLET}/include"
              "C:/vcpkg/packages/detours_${_VCPKG_TRIPLET}/include")
    find_library(DETOURS_LIBRARY detours REQUIRED
        HINTS "C:/vcpkg/installed/${_VCPKG_TRIPLET}/lib"
              "C:/vcpkg/packages/detours_${_VCPKG_TRIPLET}/lib")
endif()

# ── FindWDK ────────────────────────────────────────────────────────────────
# Place FindWDK.cmake in cmake/ (https://github.com/SergiusTheBest/FindWDK)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# ── Targets ───────────────────────────────────────────────────────────────
add_subdirectory(monitor)
add_subdirectory(dll)
add_subdirectory(driver)
