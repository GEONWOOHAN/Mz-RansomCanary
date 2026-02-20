// Common.hpp
// Shared definitions and utilities. Header-only implementation to avoid ODR issues.

#pragma once

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif

#pragma warning(disable:4996)

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cctype>

#ifndef ARRAYSIZE
#define ARRAYSIZE(A) (sizeof(A)/sizeof((A)[0]))
#endif

// ---- global flags & LLM config ----

inline bool g_debug = false;
inline bool g_quiet = false;
inline int  LLM_TIMEOUT_MS = 8000;
inline int  LLM_MAXTOK     = 120;

// ---- per-run timing data ----

struct Timings {
    ULONGLONG t0 = 0, t_rizin_end = 0, t_heur_end = 0, t_llm_end = 0;
    bool llm_called = false;
    bool llm_ok     = false;
};
inline Timings g_tim;

inline ULONGLONG now_ms() { return GetTickCount64(); }

// ---- debug logging ----

inline void dbgln(const std::string& s) { if (g_debug) std::cerr << s << "\n"; }

// ---- string utilities ----

inline std::string getenv_str(const char* key) {
    char* buf = nullptr; size_t sz = 0;
    if (_dupenv_s(&buf, &sz, key) != 0 || !buf) return {};
    std::string v(buf); free(buf); return v;
}

inline std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, NULL, 0);
    if (len <= 0) return {};
    std::wstring w(len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], len);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}

inline std::string read_pipe(const std::string& cmd) {
    std::string out;
    FILE* p = _popen(cmd.c_str(), "r");
    if (!p) return out;
    char buf[4096];
    while (fgets(buf, sizeof(buf), p)) out.append(buf);
    _pclose(p);
    return out;
}

inline std::string join(const std::vector<std::string>& v, const char* sep = "\n") {
    std::ostringstream oss;
    for (size_t i = 0; i < v.size(); ++i) { if (i) oss << sep; oss << v[i]; }
    return oss.str();
}

inline std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

// ---- JSON escape (used by both prompt builder and result output) ----

inline std::string json_escape(const std::string& s) {
    std::string o; o.reserve(s.size() + 16);
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        switch (c) {
        case '\"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\b': o += "\\b";  break;
        case '\f': o += "\\f";  break;
        case '\n': o += "\\n";  break;
        case '\r': o += "\\r";  break;
        case '\t': o += "\\t";  break;
        default:
            if ((unsigned char)c < 0x20) {
                char buf[7]; std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char)c);
                o += buf;
            } else {
                o += c;
            }
        }
    }
    return o;
}
