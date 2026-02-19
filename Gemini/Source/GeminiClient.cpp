// GeminiClient.cpp
// Gemini API integration for ransomware classification.

#include "GeminiClient.hpp"
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")


// WinHTTP handle wrapper
struct WinHttpHandle {
    HINTERNET h = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET handle) : h(handle) {}
    ~WinHttpHandle() { if (h) WinHttpCloseHandle(h); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    operator HINTERNET() const { return h; }
    explicit operator bool() const { return h != nullptr; }
};

// JSON response parsing utilities

// Extract text field from Gemini response
static bool json_find_text_value(const std::string& s, std::string& out_text) {
    size_t p = s.find("\"parts\"");
    if (p == std::string::npos) return false;
    p = s.find("\"text\"", p);
    if (p == std::string::npos) return false;
    p = s.find(':', p); if (p == std::string::npos) return false;
    p = s.find('"', p); if (p == std::string::npos) return false;
    size_t start = p + 1;
    bool esc = false;
    for (size_t i = start; i < s.size(); ++i) {
        char c = s[i];
        if (esc) { esc = false; continue; }
        if (c == '\\') { esc = true; continue; }
        if (c == '"') { out_text = s.substr(start, i - start); return true; }
    }
    return false;
}

static bool inner_json_find_str(const std::string& s, const char* key, std::string& out) {
    std::string pat = "\""; pat += key; pat += "\"";
    size_t p = s.find(pat); if (p == std::string::npos) return false;
    p = s.find(':', p);  if (p == std::string::npos) return false;
    p = s.find('"', p);  if (p == std::string::npos) return false;
    size_t start = p + 1;
    bool esc = false;
    for (size_t i = start; i < s.size(); ++i) {
        char c = s[i];
        if (esc) { esc = false; continue; }
        if (c == '\\') { esc = true; continue; }
        if (c == '"') { out = s.substr(start, i - start); return true; }
    }
    return false;
}

static bool inner_json_find_num(const std::string& s, const char* key, double& out) {
    std::string pat = "\""; pat += key; pat += "\"";
    size_t p = s.find(pat); if (p == std::string::npos) return false;
    p = s.find(':', p); if (p == std::string::npos) return false;
    while (p < s.size() && (s[p] == ':' || s[p] == ' ' || s[p] == '\t')) ++p;
    size_t q = p;
    while (q < s.size() && (std::isdigit((unsigned char)s[q]) || s[q] == '-' ||
           s[q] == '+' || s[q] == '.' || s[q] == 'e' || s[q] == 'E')) ++q;
    if (q == p) return false;
    try { out = std::stod(s.substr(p, q - p)); return true; }
    catch (...) { return false; }
}

// HTTP POST request using WinHTTP

static std::string http_post_winhttp(const std::wstring& host, INTERNET_PORT port,
    const std::wstring& path, const std::wstring& add_headers,
    const std::string& body, int timeout_ms) {

    std::string resp;
    WinHttpHandle hSession(WinHttpOpen(L"RzGemini/2.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS, 0));
    if (!hSession) return resp;

    if (timeout_ms > 0) {
        DWORD t = timeout_ms;
        WinHttpSetOption(hSession, WINHTTP_OPTION_RECEIVE_TIMEOUT, &t, sizeof(t));
        WinHttpSetOption(hSession, WINHTTP_OPTION_SEND_TIMEOUT,    &t, sizeof(t));
        WinHttpSetOption(hSession, WINHTTP_OPTION_CONNECT_TIMEOUT, &t, sizeof(t));
    }

    WinHttpHandle hConnect(WinHttpConnect(hSession,
        const_cast<LPWSTR>(host.c_str()), port, 0));
    if (!hConnect) return resp;

    WinHttpHandle hRequest(WinHttpOpenRequest(hConnect, L"POST",
        const_cast<LPWSTR>(path.c_str()),
        NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!hRequest) return resp;

    std::wstring headers = L"Content-Type: application/json\r\n";
    if (!add_headers.empty()) headers += add_headers + L"\r\n";

    BOOL ok = WinHttpSendRequest(hRequest, headers.c_str(), (DWORD)-1L,
        body.empty() ? NULL : const_cast<LPVOID>(static_cast<const void*>(body.data())),
        (DWORD)body.size(), (DWORD)body.size(), 0);
    if (!ok) return resp;

    ok = WinHttpReceiveResponse(hRequest, NULL);
    if (!ok) return resp;

    DWORD dwSize = 0;
    do {
        DWORD dwDownloaded = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &dwSize)) break;
        if (dwSize == 0) break;
        std::string chunk; chunk.resize(dwSize);
        if (chunk.empty()) break;
        if (!WinHttpReadData(hRequest, (LPVOID)&chunk[0], dwSize, &dwDownloaded)) break;
        if (dwDownloaded == 0) break;
        chunk.resize(dwDownloaded);
        resp.append(chunk);
    } while (dwSize > 0);

    return resp;
}


std::string call_gemini(const std::string& model, const std::string& body_json,
    int timeout_ms) {

    std::string key = getenv_str("GEMINI_API_KEY");
    if (key.empty()) key = getenv_str("GOOGLE_API_KEY");
    if (key.empty()) {
        if (!g_quiet) std::cerr << "[ERROR] GEMINI_API_KEY or GOOGLE_API_KEY not set.\n";
        return "";
    }

    std::wstring host  = L"generativelanguage.googleapis.com";
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    std::wstring wpath = L"/v1beta/models/" + to_wide(model)
                       + L":generateContent?key=" + to_wide(key);

    auto resp = http_post_winhttp(host, port, wpath, L"", body_json, timeout_ms);

    if (resp.empty()) {
        if (!g_quiet) std::cerr << "[ERROR] Gemini API call failed: empty response (network issue or timeout)\n";
        return resp;
    }

    if (resp.find("\"error\"") != std::string::npos) {
        if (!g_quiet) {
            std::cerr << "[ERROR] Gemini API error response:\n";
            size_t err_pos = resp.find("\"message\"");
            if (err_pos != std::string::npos) {
                size_t start = resp.find("\"", err_pos + 9);
                if (start != std::string::npos) {
                    start++;
                    size_t end = resp.find("\"", start);
                    if (end != std::string::npos) {
                        std::string err_msg = resp.substr(start, end - start);
                        std::cerr << "[ERROR] " << err_msg << "\n";
                    }
                }
            }
            else {
                std::cerr << "[ERROR] " << resp.substr(0, std::min(resp.size(), size_t(500))) << "\n";
            }
        }
    }

    if (g_debug) {
        std::cerr << "[DEBUG] HTTP resp.size=" << resp.size() << "\n";
        if (resp.size() < 8192) std::cerr << resp << "\n";
    }
    return resp;
}


LlmDecision parse_llm_decision_from_resp(const std::string& resp) {
    LlmDecision d;
    std::string text_json;
    if (!json_find_text_value(resp, text_json)) return d;

    std::string o; o.reserve(text_json.size());
    bool esc = false;
    for (size_t i = 0; i < text_json.size(); ++i) {
        char c = text_json[i];
        if (!esc) {
            if (c == '\\') { esc = true; continue; }
            o += c;
        } else {
            switch (c) {
            case '\\': o += '\\'; break;
            case '"':  o += '"';  break;
            case 'n':  o += '\n'; break;
            case 'r':  o += '\r'; break;
            case 't':  o += '\t'; break;
            case 'b':  o += '\b'; break;
            case 'f':  o += '\f'; break;
            default:   o += c;    break;
            }
            esc = false;
        }
    }

    inner_json_find_str(o, "label", d.label);
    inner_json_find_num(o, "score", d.score);
    inner_json_find_str(o, "why",   d.why);
    return d;
}

// Construct classification prompt and request body

std::string make_llm_prompt(const std::string& meta, const std::string& hits,
    const std::string& imports_txt, const std::string& strings_txt) {

    auto head = [&](const std::string& t, size_t lim) {
        if (t.size() <= lim) return t;
        return t.substr(0, lim) + "\n...[truncated]...";
    };

    std::ostringstream oss;
    oss <<
R"(You are a ransomware detection expert. Analyze the file and determine if it is ransomware.

Output ONLY this JSON object (no prose, no code fences):
{"label":"ransomware|normal|unknown","score":0..1,"why":"<=120 chars"}

CRITICAL RANSOMWARE INDICATORS:
1. Shadow copy deletion: vssadmin delete shadows, wbadmin delete, bcdedit recoveryenabled no, wmic shadowcopy delete
2. Ransom notes: _readme.txt, readme.txt, how to decrypt, your files are encrypted, attacked and encrypted, network systems were attacked, contact us in order to restore, don't make any changes, bianlian
3. File extension renaming: .locked, .encrypted, .cry, .pay extensions
4. TOR/onion: .onion addresses (especially bianlian*.onion domains)
5. Crypto APIs + File I/O APIs together (strong indicator)
6. File I/O APIs alone + packed/obfuscated binary (encryption may be runtime-loaded or obfuscated)
7. Mass file operations on multiple file types
8. Empty import table + suspicious strings (packed/obfuscated malware)

DECISION RULES:
- Shadow copy deletion commands → "ransomware" (score 0.9+)
- Ransom note patterns (attacked and encrypted, network systems were attacked, contact us to restore, bianlian) → "ransomware" (score 0.8+)
- .onion addresses (especially bianlian*.onion) → "ransomware" (score 0.7+)
- Crypto APIs + File I/O APIs → "ransomware" (score 0.7+)
- File I/O APIs + packed/obfuscated binary → "ransomware" (score 0.6+) - encryption may be hidden
- Empty import table + ransom note strings + .onion → "ransomware" (score 0.7+) - packed malware
- Multiple file I/O APIs (CreateFile, WriteFile, FindFirstFile, SetFileAttributes, MoveFile) → "ransomware" if packed
- Multiple suspicious indicators → "ransomware" (score 0.6+)
- Normal installer/utility with .NET signals → "normal" (BUT only if no strong ransomware indicators)
- No clear indicators → "unknown"

=== META ===
)" << head(meta, 1500)
   << "\n\n=== TOP HITS (suspicious strings) ===\n" << head(hits, 2000)
   << "\n\n=== IMPORTS (crypto/file APIs) ===\n"     << head(imports_txt, 2000)
   << "\n\n=== STRINGS (file patterns, commands) ===\n" << head(strings_txt, 2500) << "\n";
    return oss.str();
}

std::string build_body_json(const std::string& prompt, int max_tokens) {
    std::ostringstream oss;
    oss << "{"
        << "\"contents\":[{\"role\":\"user\",\"parts\":[{\"text\":\""
        << json_escape(prompt) << "\"}]}],"
        << "\"generationConfig\":{"
        << "\"temperature\":0,"
        << "\"topP\":1,"
        << "\"topK\":40,"
        << "\"maxOutputTokens\":" << max_tokens << ","
        << "\"responseMimeType\":\"application/json\""
        << "},"
        << "\"safetySettings\":[]"
        << "}";
    return oss.str();
}
