#pragma once
#include "Heuristics.hpp"
#include "GeminiClient.hpp"

// Classify a PE file as ransomware / normal / unknown.
// Returns process exit code: 1 = ransomware, 2 = unknown, 0 = normal.
int classify_file(const std::string& path);
