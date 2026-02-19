cmake_minimum_required(VERSION 3.20)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED True)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION TRUE)

project(
    canary-driver
    LANGUAGES CXX
    VERSION 0.1.0
    DESCRIPTION "Canary-file-based ransomware detection via Windows minifilter"
    HOMEPAGE_URL https://github.com/calladoum-elastic/canary-driver
)

set(PROJECT_AUTHOR "Christophe Alladoum")
set(PROJECT_LICENSE "Elastic License 2.0")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

set_property(GLOBAL PROPERTY USE_FOLDERS ON)

message(STATUS "Locating Windows Driver Kit")
find_package(WDK REQUIRED)

add_subdirectory(Common)
add_subdirectory(MiniFilter)
add_subdirectory(CanaryMonitor)
