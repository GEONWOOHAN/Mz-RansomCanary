#pragma once

/*
 * utils.h — Header-only utilities shared between the hook DLL and monitor.
 * All functions are inline; no link-time dependency between build targets.
 */

#include <windows.h>
#include <winhttp.h>
#include <string>
#include <vector>
#include <algorithm>
#include <cctype>

struct AutoHandle {
    HANDLE h;
    explicit AutoHandle(HANDLE x = INVALID_HANDLE_VALUE) : h(x) {}
    ~AutoHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    AutoHandle(const AutoHandle&) = delete;
    AutoHandle(AutoHandle&& o) noexcept : h(o.h) { o.h = INVALID_HANDLE_VALUE; }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
    operator HANDLE() const { return h; }
};

struct WinHttpHandle {
    HINTERNET h;
    explicit WinHttpHandle(HINTERNET x = nullptr) : h(x) {}
    ~WinHttpHandle() { if (h) WinHttpCloseHandle(h); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle(WinHttpHandle&& o) noexcept : h(o.h) { o.h = nullptr; }
    bool valid() const { return h != nullptr; }
    operator HINTERNET() const { return h; }
};

inline std::string AfromW(const wchar_t* ws) {
    if (!ws) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string s(static_cast<size_t>(n) - 1, '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws, -1, &s[0], n, nullptr, nullptr);
    return s;
}

inline std::string JsonEscape(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) switch (c) {
        case '\\': o += "\\\\"; break; case '"': o += "\\\""; break;
        case '\n': o += "\\n";  break; case '\r': o += "\\r";  break;
        case '\t': o += "\\t";  break; default:  o += c;
    }
    return o;
}

inline std::string SanitizeFileName(const std::string& s) {
    std::string r;
    for (unsigned char c : s)
        if (isalnum(c) || c == '.' || c == '_' || c == '-') r += c;
    return r.empty() ? "proc" : r;
}

inline std::string BytesToHex(const BYTE* src, size_t len) {
    if (!src || !len) return {};
    size_t n = len < 4096 ? len : 4096;
    std::vector<BYTE> tmp(n);
    __try { memcpy(tmp.data(), src, n); } __except(1) { return {}; }
    static const char h[] = "0123456789abcdef";
    std::string o; o.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { o += h[tmp[i]>>4]; o += h[tmp[i]&0xF]; }
    return o;
}

inline std::string ExtractFileName(const std::string& path) {
    size_t p = path.find_last_of("\\/");
    return p == std::string::npos ? path : path.substr(p + 1);
}

inline std::string ToLower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(),
        [](unsigned char c){ return (char)std::tolower(c); });
    return r;
}

inline std::wstring GetExeDir() {
    wchar_t buf[MAX_PATH]{}; DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (!n || n >= MAX_PATH) return L"";
    std::wstring p(buf); size_t s = p.find_last_of(L"\\/");
    return s != std::wstring::npos ? p.substr(0, s) : L"";
}
