project(CanaryMonitor LANGUAGES CXX VERSION 0.1.0)

message(STATUS "Configuring '${PROJECT_NAME}'")

include(FetchContent)
set(FAST_BUILD OFF)
set(WIL_BUILD_PACKAGING OFF)
set(WIL_BUILD_TESTS OFF)

FetchContent_Declare(
    WIL
    URL https://github.com/microsoft/wil/archive/refs/tags/v1.0.231028.1.zip
    URL_HASH MD5=48f04bde1b5d745ee2f6dedc9040fba7
)
FetchContent_MakeAvailable(WIL)

set(MONITOR_VERSION_MAJOR ${PROJECT_VERSION_MAJOR} CACHE INTERNAL "MONITOR_VERSION_MAJOR")
set(MONITOR_VERSION_MINOR ${PROJECT_VERSION_MINOR} CACHE INTERNAL "MONITOR_VERSION_MINOR")
set(MONITOR_VERSION_PATCH ${PROJECT_VERSION_PATCH} CACHE INTERNAL "MONITOR_VERSION_PATCH")

set(MONITOR_RC_FILE ${CMAKE_CURRENT_BINARY_DIR}/CanaryMonitor.rc)

# Required by CanaryMonitor.rc.in for @MONITOR_DRIVER_PATH@ / @MONITOR_DRIVER_INF_PATH@ substitution.
cmake_path(SET MONITOR_DRIVER_PATH     "$ENV{TEMP}/MinifilterDriver.sys")
cmake_path(SET MONITOR_DRIVER_INF_PATH "$ENV{TEMP}/MinifilterDriver.inf")

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/CanaryMonitor.rc.in
    ${MONITOR_RC_FILE}
    NEWLINE_STYLE WIN32
    ESCAPE_QUOTES
)

# RC file is listed as a source; CMake's built-in RC compiler handles compilation,
# eliminating the environment-dependent add_custom_command / rc.exe invocation.
add_executable(${PROJECT_NAME}
    ${CMAKE_CURRENT_SOURCE_DIR}/CanaryMonitor.cpp
    ${MONITOR_RC_FILE}
)

target_compile_features(${PROJECT_NAME} PRIVATE cxx_std_20)

target_compile_options(${PROJECT_NAME}
    PUBLIC
    $<$<COMPILE_LANGUAGE:CXX>:/Zc:__cplusplus>
    PRIVATE
    $<IF:$<CONFIG:Debug>,/WX- /Gm- /permissive- /wd4819,/WX- /permissive /wd4819>
    $<$<NOT:$<STREQUAL:${CMAKE_GENERATOR_PLATFORM},arm64>>:$<$<CONFIG:Debug>:/fsanitize=address>>
)

target_include_directories(${PROJECT_NAME} PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/Include
    $<TARGET_PROPERTY:WIL,INTERFACE_INCLUDE_DIRECTORIES>
)

target_link_options(${PROJECT_NAME} PRIVATE
    /SUBSYSTEM:Console
    "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"
)

target_link_libraries(${PROJECT_NAME} PRIVATE
    ntdll.lib
    kernel32.lib
    Advapi32.lib
    Wintrust.lib
    Crypt32.lib
    Bcrypt.lib
    Dbghelp.lib
    Shell32.lib
    user32.lib
    FltLib.lib
)

if(TARGET MinifilterDriver)
    add_dependencies(${PROJECT_NAME} MinifilterDriver)
endif()

install(TARGETS ${PROJECT_NAME} DESTINATION Tools)
install(FILES $<TARGET_PDB_FILE:${PROJECT_NAME}> DESTINATION Tools OPTIONAL)