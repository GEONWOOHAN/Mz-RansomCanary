cmake_minimum_required(VERSION 3.16)
project(GeminiAnalyzer LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_definitions(-D_CRT_SECURE_NO_WARNINGS -DUNICODE -D_UNICODE -DNOMINMAX)

add_executable(GEMINI
    Source/Main.cpp
    Source/Heuristics.cpp
    Source/GeminiClient.cpp
    Source/Classifier.cpp
)

target_include_directories(GEMINI PRIVATE Include)
target_link_libraries(GEMINI PRIVATE winhttp)
