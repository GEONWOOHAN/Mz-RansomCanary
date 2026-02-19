// Heuristics.hpp
// Static analysis structures and scoring interface.

#pragma once
#include "Common.hpp"

struct RzOut {
    std::string ij, iij, izj, isj, raw;
};

struct Heuristics {
    int  imports  = 0;
    int  strings  = 0;
    int  sections = 0;
    bool thin        = false;   // very few imports and strings
    bool packed_like = false;   // binary looks packed/obfuscated
    bool c           = false;   // crypto API present (CryptXxx, BCrypt, AES, RSA, ChaCha)
    bool f           = false;   // file I/O API present (CreateFile, WriteFile, etc.)
    bool dyn_load    = false;   // LoadLibrary + GetProcAddress pair
    bool susp_api    = false;   // suspicious APIs (VirtualProtect, RegGetValue, etc.)
    int  strong      = 0;       // count of very strong ransomware indicators
    int  score       = 0;       // weighted heuristic score
};

// Run rizin and slice output into ij/iij/izj/isj.
RzOut run_rizin_triplet(const std::string& path);

// Parse rizin output into Heuristics; single-pass import classification.
void get_basic_meta(const RzOut& rz, Heuristics& hs,
    std::vector<std::string>& import_names,
    std::vector<std::string>& string_lines);

void calc_score(const std::vector<std::string>& strings, Heuristics& hs);

double heuristics_confidence(const Heuristics& hs);

std::string pick_hits_from_strings(const std::vector<std::string>& lines,
    size_t max_lines = 64, size_t max_each = 160);

std::string join_lines_cap(const std::vector<std::string>& vv,
    size_t maxn, size_t max_each);

std::string summarize_meta(const Heuristics& hs, const std::string& path);

int count_dotnet_normal_signals(const std::vector<std::string>& lines);

// check_sections: also infer UPX from low section count + sparse strings.
bool detect_upx(const std::vector<std::string>& lines, const Heuristics& hs,
    bool check_sections = false, size_t max_scan = 100);
