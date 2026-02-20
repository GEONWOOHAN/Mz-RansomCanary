cmake_minimum_required(VERSION 3.20)
project(MZRansomwareDetection LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Detours ───────────────────────────────────────────────────────────────
# Option A: vcpkg  →  pass -DCMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake
# Option B: manual →  set DETOURS_ROOT to the directory containing include/detours.h
set(DETOURS_ROOT "" CACHE PATH "Detours installation root (manual, leave empty for vcpkg)")

if(DETOURS_ROOT)
    set(DETOURS_INCLUDE "${DETOURS_ROOT}/include")
    set(DETOURS_LIB_DIR "${DETOURS_ROOT}/lib.X64")   # lib.X86 for 32-bit builds
    set(DETOURS_LIB     "${DETOURS_LIB_DIR}/detours.lib")
else()
    find_path(DETOURS_INCLUDE_DIRS "detours/detours.h")
    find_library(DETOURS_LIBRARY detours REQUIRED)
endif()

# ── FindWDK ────────────────────────────────────────────────────────────────
# Place FindWDK.cmake in cmake/ (https://github.com/SergiusTheBest/FindWDK)
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

# ── Targets ───────────────────────────────────────────────────────────────
add_subdirectory(monitor)
add_subdirectory(dll)
add_subdirectory(driver)
