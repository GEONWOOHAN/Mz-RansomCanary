project(CommonLib LANGUAGES CXX VERSION 0.1.0)

message(STATUS "Configuring '${PROJECT_NAME}'")

wdk_add_library(${PROJECT_NAME}
    STATIC
    KMDF
    1.15

    Log.cpp
    Log.hpp
    Utils.hpp
)

# KERNEL_MODE required by SharedMemory.hpp include guard.
target_compile_definitions(${PROJECT_NAME} PUBLIC KERNEL_MODE=1)
target_include_directories(${PROJECT_NAME} INTERFACE ${CMAKE_CURRENT_SOURCE_DIR})
