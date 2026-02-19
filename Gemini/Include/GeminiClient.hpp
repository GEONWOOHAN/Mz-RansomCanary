// GeminiClient.hpp
// Gemini API interface for ransomware classification.

#pragma once
#include "Common.hpp"

struct LlmDecision {
    std::string label;
    double score = 0.0;
    std::string why;
};

// Returns raw HTTP response body, or empty string on failure.
std::string call_gemini(const std::string& model, const std::string& body_json,
    int timeout_ms);

LlmDecision parse_llm_decision_from_resp(const std::string& resp);

std::string make_llm_prompt(const std::string& meta, const std::string& hits,
    const std::string& imports_txt, const std::string& strings_txt);

std::string build_body_json(const std::string& prompt, int max_tokens);
