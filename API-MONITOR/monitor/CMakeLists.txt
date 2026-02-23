add_executable(monitor
    main.cpp
    logger.cpp
    trust.cpp
    analysis.cpp
    inject.cpp
    driver_ipc.cpp
)

target_include_directories(monitor PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_SOURCE_DIR}/shared"
)

target_link_libraries(monitor PRIVATE
    advapi32
    psapi
    wintrust
    crypt32
    bcrypt
    winhttp
    shlwapi
)

# Unicode subsystem
target_compile_definitions(monitor PRIVATE
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
)

target_compile_options(monitor PRIVATE
    /W4
    /WX-        # warnings-as-errors off (build stability)
    /MP         # parallel compile
    $<$<CONFIG:Release>:/O2 /GL>
    $<$<CONFIG:Debug>:/Od /Zi>
)

target_link_options(monitor PRIVATE
    $<$<CONFIG:Release>:/LTCG>
)

set_target_properties(monitor PROPERTIES
    OUTPUT_NAME "monitor"
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)
