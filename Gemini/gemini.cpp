// RzGemini_timed_v5.cpp
// MSVC C++17, no json.hpp. 정확한 랜섬웨어 탐지 + Gemini AI 통합
// 
// Build:
//   cl /EHsc /std:c++17 /DUNICODE /D_UNICODE RzGemini.cpp /Fe:GEMINI.exe winhttp.lib
//
// Env:
//   - GOOGLE_API_KEY or GEMINI_API_KEY
//   - Optional: GEMINI_MODEL (default: "gemini-2.0-flash-lite")
//
// Usage:
//   GEMINI.exe [--debug] [--quiet] <target_file>
//
// Exit codes: 1=ransomware, 2=unknown, 0=normal

#define _CRT_SECURE_NO_WARNINGS
#pragma warning(disable:4996)
#define NOMINMAX

#include <windows.h>
#include <winhttp.h>
#pragma comment(lib,"winhttp.lib")

#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <regex>
#include <sstream>
#include <iostream>
#include <algorithm>
#include <cctype>

#ifndef ARRAYSIZE
#define ARRAYSIZE(A) (sizeof(A)/sizeof((A)[0]))
#endif

// -------------------- globals & options --------------------
static bool g_debug = false, g_quiet = false;
static int  LLM_TIMEOUT_MS = 8000;
static int  LLM_MAXTOK = 120;

// -------------------- timing helpers --------------------
struct Timings {
    ULONGLONG t0 = 0, t_rizin_end = 0, t_heur_end = 0, t_llm_end = 0;
    bool llm_called = false;
    bool llm_ok = false;
} g_tim;

static inline ULONGLONG now_ms() { return GetTickCount64(); }
static void dbg(const std::string& s) { if (g_debug) std::cerr << s << std::flush; }
static void dbgln(const std::string& s) { if (g_debug) std::cerr << s << "\n"; }

// -------------------- small utils --------------------
static std::string getenv_str(const char* key) {
    char* buf = nullptr; size_t sz = 0;
    if (_dupenv_s(&buf, &sz, key) != 0 || !buf) return {};
    std::string v(buf); free(buf); return v;
}
static std::wstring to_wide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, NULL, 0);
    if (len <= 0) return std::wstring();
    std::wstring w; w.resize(len);
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, &w[0], len);
    if (!w.empty() && w.back() == L'\0') w.pop_back();
    return w;
}
static std::string read_pipe(const std::string& cmd) {
    std::string out;
    FILE* p = _popen(cmd.c_str(), "r");
    if (!p) return out;
    char buf[4096];
    while (fgets(buf, sizeof(buf), p)) out.append(buf);
    _pclose(p);
    return out;
}
static std::string join(const std::vector<std::string>& v, const char* sep = "\n") {
    std::ostringstream oss;
    for (size_t i = 0; i < v.size(); ++i) { if (i) oss << sep; oss << v[i]; }
    return oss.str();
}
static std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}
static bool ends_with(const std::string& s, const std::string& suffix) {
    if (suffix.size() > s.size()) return false;
    return s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// -------------------- rizin run & slice --------------------
struct RzOut { std::string ij, iij, izj, isj, raw; };

static std::pair<size_t, size_t> find_json_array(const std::string& s, size_t start) {
    size_t b = s.find('[', start);
    if (b == std::string::npos) return { std::string::npos,std::string::npos };
    int depth = 0;
    for (size_t i = b; i < s.size(); ++i) {
        char c = s[i];
        if (c == '[') depth++;
        else if (c == ']') {
            depth--;
            if (depth == 0) return { b,i };
        }
    }
    return { std::string::npos,std::string::npos };
}
static std::pair<size_t, size_t> find_json_object(const std::string& s, size_t start) {
    size_t b = s.find('{', start);
    if (b == std::string::npos) return { std::string::npos,std::string::npos };
    int depth = 0;
    for (size_t i = b; i < s.size(); ++i) {
        char c = s[i];
        if (c == '{') depth++;
        else if (c == '}') {
            depth--;
            if (depth == 0) return { b,i };
        }
    }
    return { std::string::npos,std::string::npos };
}
static RzOut run_rizin_triplet(const std::string& path) {
    if (!g_quiet) std::cerr << "[INFO] Running rizin analysis...\n";
    dbgln("[DEBUG] running rizin...");
    RzOut ro;
    
    // ij 명령어 먼저 실행 (파일 정보, packer 포함)
    std::string cmd_ij = "rizin -q -c \"ij;q\" \"" + path + "\" 2>nul";
    std::string raw_ij = read_pipe(cmd_ij);
    ro.raw = raw_ij;
    
    // ij는 JSON object (단일 객체) - 파일 정보 (packer 포함)
    auto p0 = find_json_object(raw_ij, 0);
    if (p0.first != std::string::npos) {
        ro.ij = raw_ij.substr(p0.first, p0.second - p0.first + 1);
        if (g_debug) {
            std::cerr << "[DEBUG] ij output: " << ro.ij.substr(0, 200) << "\n";
        }
    }
    
    // iij, izj, isj 명령어 실행 (imports, strings, sections)
    std::string cmd_triple = "rizin -q -c \"iij;izj;isj;q\" \"" + path + "\" 2>nul";
    std::string raw_triple = read_pipe(cmd_triple);
    ro.raw += "\n" + raw_triple;
    
    size_t pos = 0;
    // iij, izj, isj는 JSON array
    auto p1 = find_json_array(raw_triple, pos);
    if (p1.first != std::string::npos) { ro.iij = raw_triple.substr(p1.first, p1.second - p1.first + 1); pos = p1.second + 1; }
    auto p2 = find_json_array(raw_triple, pos);
    if (p2.first != std::string::npos) { ro.izj = raw_triple.substr(p2.first, p2.second - p2.first + 1); pos = p2.second + 1; }
    auto p3 = find_json_array(raw_triple, pos);
    if (p3.first != std::string::npos) { ro.isj = raw_triple.substr(p3.first, p3.second - p3.first + 1); pos = p3.second + 1; }
    
    if (g_debug) {
        std::cerr << "[DEBUG] rizin slices: ij=" << ro.ij.size()
            << " iij=" << ro.iij.size()
            << " izj=" << ro.izj.size() << " isj=" << ro.isj.size() << "\n";
    }
    return ro;
}

// -------------------- lightweight JSON-ish extraction --------------------
static std::vector<std::string> regex_extract_values(const std::string& json_like,
    const std::string& key) {
    std::vector<std::string> out;
    try {
        std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
        auto begin = std::sregex_iterator(json_like.begin(), json_like.end(), re);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) {
            out.push_back((*it)[1].str());
        }
    }
    catch (...) {}
    return out;
}
static int regex_count_key(const std::string& json_like, const std::string& key) {
    int cnt = 0;
    try {
        std::regex re("\"" + key + "\"\\s*:");
        auto begin = std::sregex_iterator(json_like.begin(), json_like.end(), re);
        auto end = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) ++cnt;
    }
    catch (...) {}
    return cnt;
}

// -------------------- heuristics base --------------------
struct Heuristics {
    int imports = 0;
    int strings = 0;
    int sections = 0;
    bool thin = false;
    bool packed_like = false;
    bool c = false; // crypto import present
    bool f = false; // file-io import present
    bool dyn_load = false; // LoadLibraryA + GetProcAddress present (dynamic loading)
    bool susp_api = false; // suspicious API present (VirtualProtect, RegGetValue, ShellExecute, etc.)
    int strong = 0;
    int score = 0;
};

// -------------------- heuristics confidence helper --------------------
// Based on heuristic signals (hs.strong and hs.score), derive a minimum
// confidence level for ransomware detection. This helps elevate the final
// score when heuristics are strong but the LLM score is low.
static double heuristics_confidence(const Heuristics& hs) {
    // Very strong heuristics: multiple strong signals or very high score
    if (hs.strong >= 2 || hs.score >= 12) return 0.9;
    // Strong heuristics: at least one strong signal or moderate score
    if (hs.strong >= 1 || hs.score >= 6) return 0.7;
    // Moderate heuristics: some signals present
    if (hs.score >= 3) return 0.5;
    // Weak heuristics: minimal signals
    if (hs.score > 0) return 0.3;
    // No heuristics evidence
    return 0.1;
}

static void get_basic_meta(const RzOut& rz, Heuristics& hs,
    std::vector<std::string>& import_names,
    std::vector<std::string>& string_lines) {
    import_names = regex_extract_values(rz.iij, "name");
    string_lines = regex_extract_values(rz.izj, "string");
    hs.imports = (int)import_names.size();
    hs.strings = (int)string_lines.size();
    hs.sections = std::max(regex_count_key(rz.isj, "name"), 0);
    
    // rizin의 ij 출력에서 packer 필드 추출 (여러 패커 감지)
    // upx뿐만 아니라 mpress, themida, vmprotect 등 다양한 패커 문자열을 탐지한다.
    std::vector<std::string> packers = regex_extract_values(rz.ij, "packer");
    bool has_known_packer = false;
    static const char* known_packers[] = {
        "upx", "mpress", "themida", "vmprotect", "aspack", "petite", "molebox", "obfusc", "packer"
    };
    if (!packers.empty()) {
        std::string packer_lower = lower(packers[0]);
        for (size_t k = 0; k < ARRAYSIZE(known_packers); ++k) {
            const char* kw = known_packers[k];
            if (packer_lower.find(kw) != std::string::npos) {
                has_known_packer = true;
                // 패커 힌트를 문자열 목록에 추가. 'UPX' 문자열을 재사용하여 기존 scoring 로직을 활용한다.
                string_lines.push_back("UPX");
                if (g_debug) std::cerr << "[DEBUG] Packer detected from rizin packer field: " << packers[0] << " (keyword: " << kw << ")\n";
                break;
            }
        }
    }
    // packer 필드가 없거나 비어있어도 ij 전체 문자열에서 패커 문자열 검색
    if (!has_known_packer && !rz.ij.empty()) {
        std::string ij_lower = lower(rz.ij);
        for (size_t k = 0; k < ARRAYSIZE(known_packers); ++k) {
            const char* kw = known_packers[k];
            if (ij_lower.find(kw) != std::string::npos) {
                has_known_packer = true;
                string_lines.push_back("UPX");
                if (g_debug) std::cerr << "[DEBUG] Packer detected from ij output: keyword=" << kw << "\n";
                break;
            }
        }
    }
    
    hs.thin = (hs.imports <= 3 && hs.strings <= 5);
    hs.packed_like = (hs.sections <= 3 || (hs.strings < 20 && hs.imports < 5));
    // Import가 0개이면 무조건 패킹/난독화로 간주 (매우 의심스러움)
    if (hs.imports == 0) {
        hs.packed_like = true;
    }
    
    // packer 필드가 없거나 알려진 패커가 아닌 경우, Import 0개 + 패킹이면 UPX 가능성 체크
    if (!has_known_packer && hs.imports == 0 && hs.packed_like) {
        // rizin 분석 실패(섹션=0, 문자열=0)이지만 패킹으로 판정된 경우 UPX 가능성
        // 또는 섹션이 적으면(3개 이하) UPX 가능성
        if ((hs.sections == 0 && hs.strings == 0) || (hs.sections > 0 && hs.sections <= 3)) {
            // Import 0개 + 패킹 + 분석 실패 또는 섹션 적음 = UPX 가능성 높음 (추가 점수 부여)
            string_lines.push_back("UPX");  // UPX 가능성으로 간주
            if (g_debug) std::cerr << "[DEBUG] UPX likely (imports=0, packed, sections=" << hs.sections << ", strings=" << hs.strings << ")\n";
        }
    }

    // 암호화 API 검사
    int ccount = 0;
    for (size_t i = 0; i < import_names.size(); ++i) {
        std::string ln = lower(import_names[i]);
        if (ln.find("crypt") != std::string::npos || ln.find("bcrypt") != std::string::npos ||
            ln.find("aes") != std::string::npos || ln.find("rsa") != std::string::npos ||
            ln.find("chacha") != std::string::npos) ccount++;
    }
    hs.c = (ccount > 0);

    // 파일 I/O API 검사 (일반적인 것은 점수에 포함하지 않음, 암호화와 함께 있을 때만 중요)
    int fcount = 0;
    for (size_t i = 0; i < import_names.size(); ++i) {
        std::string ln = lower(import_names[i]);
        if (ln.find("createfile") != std::string::npos || ln.find("writefile") != std::string::npos ||
            ln.find("findfirstfile") != std::string::npos || ln.find("findnextfile") != std::string::npos ||
            ln.find("setfileattributes") != std::string::npos || ln.find("movefile") != std::string::npos) fcount++;
    }
    hs.f = (fcount > 0);



    // 동적 로딩 API 검사 (LoadLibraryA + GetProcAddress)
    // 랜섬웨어가 자주 사용하는 기법: Import 테이블에 암호화/파일 I/O API를 직접 노출하지 않음
    bool has_loadlibrary = false, has_getprocaddress = false;
    for (size_t i = 0; i < import_names.size(); ++i) {
        std::string ln = lower(import_names[i]);
        if (ln.find("loadlibrary") != std::string::npos || ln.find("loadlibrarya") != std::string::npos ||
            ln.find("loadlibraryw") != std::string::npos) has_loadlibrary = true;
        if (ln.find("getprocaddress") != std::string::npos) has_getprocaddress = true;
    }
    hs.dyn_load = (has_loadlibrary && has_getprocaddress);

    // 의심스러운 API 검사 (VirtualProtect, RegGetValue, ShellExecute 등)
    // 랜섬웨어가 자주 사용하는 API: 메모리 보호 조작, 레지스트리 접근, Shell 실행
    hs.susp_api = false;
    for (size_t i = 0; i < import_names.size(); ++i) {
        std::string ln = lower(import_names[i]);
        if (ln.find("virtualprotect") != std::string::npos || 
            ln.find("reggetvalue") != std::string::npos || 
            ln.find("regsetvalue") != std::string::npos ||
            ln.find("regdeletevalue") != std::string::npos ||
            ln.find("shellexecute") != std::string::npos ||
            ln.find("getadaptersinfo") != std::string::npos ||
            ln.find("virtualalloc") != std::string::npos ||
            ln.find("virtualfree") != std::string::npos) {
            hs.susp_api = true;
            break;
        }
    }

    // 이제 dyn_load와 susp_api 정보가 계산되었으므로, 이를 기반으로 packed_like 플래그를 재조정한다.
    // 동적 로딩이 있고 Import 수가 10개 이하이면 패킹/난독화 가능성이 높다.
    if (hs.dyn_load && hs.imports <= 10) {
        hs.packed_like = true;
    }
    // 동적 로딩과 의심스러운 API가 동시에 존재하면 패킹/난독화 가능성이 높다.
    if (hs.dyn_load && hs.susp_api) {
        hs.packed_like = true;
    }
}

static std::string join_lines_cap(const std::vector<std::string>& vv, size_t maxn, size_t max_each) {
    std::vector<std::string> out;
    out.reserve((std::min)(maxn, vv.size()));
    for (size_t i = 0; i < vv.size() && out.size() < maxn; ++i) {
        std::string s = vv[i];
        if (s.size() > max_each) s = s.substr(0, max_each) + "...";
        out.push_back(s);
    }
    return join(out, "\n");
}

static std::string pick_hits_from_strings(const std::vector<std::string>& lines,
    size_t max_lines = 64, size_t max_each = 160) {
    // 정확한 랜섬웨어 신호만 검사 (부분 문자열 매칭 강화)
    static const char* keys[] = {
        "vssadmin delete shadows", "vssadmin Delete Shadows", "wbadmin delete",
        "bcdedit /set {default} recoveryenabled no",
        "wmic shadowcopy delete", "_readme.txt", "readme.txt",
        "how to decrypt", "your files are encrypted", "decrypt instructions",
        "attacked and encrypted", "network systems were attacked", "systems were attacked",
        "contact us in order to restore", "contact us to restore", "restore your data",
        "don't make any changes", "don't try to recover", "try to recover by yourself",
        "try to recover", "bianlian", "swikipedia", ".onion", "onion",
        "bitcoin", "monero", ".locked", ".encrypted", ".cry", ".pay",
        "ransom", "decryptor", "your network", "to decrypt"
    };
    std::vector<std::string> out;
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string ln = lower(lines[i]);
        bool hit = false;
        for (size_t k = 0; k < ARRAYSIZE(keys); ++k) {
            if (ln.find(lower(keys[k])) != std::string::npos) { hit = true; break; }
        }
        if (hit) {
            std::string t = lines[i]; if (t.size() > max_each) t = t.substr(0, max_each) + "...";
            out.push_back(t);
            if (out.size() >= max_lines) break;
        }
    }
    return join(out, "\n");
}

static void calc_score(const std::vector<std::string>& strings, Heuristics& hs) {
    int strong = 0, scr = 0;
    auto count_sub = [&](const char* needle)->int {
        int c = 0;
        std::string nd = lower(needle);
        for (size_t i = 0; i < strings.size(); ++i) {
            std::string ls = lower(strings[i]);
            if (ls.find(nd) != std::string::npos) ++c;
        }
        return c;
        };

    // 매우 강한 신호만 점수 부여
    int c_del = count_sub("vssadmin delete shadows") + count_sub("wbadmin delete")
        + count_sub("bcdedit /set") + count_sub("wmic shadowcopy delete");
    // 랜섬노트 패턴 검색 (부분 문자열 매칭 강화)
    int c_ran = count_sub("_readme.txt") + count_sub("readme.txt")
        + count_sub("how to decrypt") + count_sub("your files are encrypted")
        + count_sub("decrypt instructions") + count_sub("attacked and encrypted")
        + count_sub("network systems were attacked") + count_sub("systems were attacked")
        + count_sub("contact us in order to restore") + count_sub("contact us to restore")
        + count_sub("don't make any changes") + count_sub("don't try to recover")
        + count_sub("try to recover by yourself") + count_sub("try to recover")
        + count_sub("bianlian") + count_sub("restore your data")
        + count_sub("to decrypt") + count_sub("your network");
    // .onion 주소 검색 (bianlian 포함)
    int c_onion = count_sub(".onion") + count_sub("onion");
    int c_bianlian = count_sub("bianlian");
    int c_ext = count_sub(".locked") + count_sub(".encrypted") + count_sub(".cry") + count_sub(".pay");
    // UPX 패킹 감지 (정상 패커, UPX만으로는 랜섬웨어로 판단하지 않음)
    int c_upx = count_sub("UPX") + count_sub("upx");

    if (c_del > 0) { strong += 1; scr += 8; }  // Shadow copy 삭제는 매우 강한 신호
    if (c_ran > 0) { 
        strong += 1; 
        scr += 7;  // 랜섬 노트는 매우 강한 신호
        // 여러 랜섬노트 패턴이 있으면 추가 점수
        if (c_ran >= 3) scr += 5;  // 3개 이상이면 매우 강함
        else if (c_ran >= 2) scr += 3;
    }
    if (c_onion > 0 || c_bianlian > 0) { 
        strong += 1; 
        scr += 5;
        // bianlian 관련이면 추가 점수
        if (c_bianlian > 0) scr += 3;
    }
    if (c_ext > 0) scr += 3;

    // 암호화 + 파일 I/O 조합은 랜섬웨어 가능성 매우 높음 (점수 상향)
    if (hs.c && hs.f) {
        scr += 8;  // 5 -> 8로 상향
        strong += 1;  // strong 신호로도 간주
    }

    // 패킹된 파일은 점수에 포함하되, 단독으로는 낮은 점수
    if (hs.packed_like && hs.c) scr += 2;

    // FileIO API만 있어도 의심 (패킹된 파일이거나 점수가 있으면)
    if (hs.f && !hs.c) {
        if (hs.packed_like) scr += 3;  // 패킹 + FileIO는 의심스러움
        // 많은 파일 I/O API가 있으면 랜섬웨어 가능성
        if (scr >= 3) scr += 2;
    }

    // Import가 0개이면 매우 의심스러움 (패킹/난독화 필수)
    // UPX 패킹은 정상 패커일 수 있지만, 랜섬웨어도 사용할 수 있으므로 다른 신호와 함께 판단
    if (hs.imports == 0) {
        // UPX 패킹 감지 (문자열에서)
        bool has_upx = (c_upx > 0);
        
        if (has_upx) {
            // UPX 패킹: 정상 패커 가능성도 있지만, 랜섬웨어 신호가 있으면 의심스러움
            scr += 4;  // UPX는 정상 패커일 수 있으므로 점수 낮게
            // UPX + 랜섬웨어 신호가 있으면 매우 의심스러움
            if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
                scr += 8;  // 추가 점수 (랜섬웨어 신호가 있으면 강하게)
                if (strong == 0) strong += 1;
            }
            // UPX + 패킹 + 문자열이 많으면 의심스러움
            if (hs.packed_like && hs.strings >= 50) {
                scr += 3;  // 추가 점수
            }
        }
        else {
            // UPX가 아닌 패킹은 매우 의심스러움 (또는 UPX를 감지하지 못한 경우)
            scr += 8;  // 강한 신호
            if (strong == 0) strong += 1;  // strong 신호
            // Import 0개 + 랜섬웨어 신호가 있으면 더욱 강함
            if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
                scr += 5;  // 추가 점수
                if (strong == 0) strong += 1;
            }
            // Import 0개 + 패킹 = 매우 강함
            if (hs.packed_like) {
                scr += 4;  // 추가 점수
            }
            // Import 0개 + 문자열이 많으면 더욱 의심스러움
            if (hs.strings >= 50) {
                scr += 3;  // 추가 점수
            }
            // Import 0개 + 패킹 + 섹션 정보가 없거나 적으면 매우 의심스러움 (rizin 분석 실패 시)
            if (hs.packed_like && (hs.sections == 0 || (hs.sections > 0 && hs.sections <= 3))) {
                scr += 3;  // 추가 점수 (rizin이 분석 실패하거나 섹션이 적은 경우)
            }
        }
        // Import 0개 + 랜섬웨어 신호가 있으면 더욱 강함 (UPX든 아니든)
        if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
            scr += 5;  // 추가 점수
            if (strong == 0) strong += 1;
        }
    }
    // Import 테이블이 매우 적고(1-3개) 랜섬웨어 신호가 있으면 매우 의심스러움
    else if (hs.imports <= 3 && (c_ran > 0 || c_onion > 0 || c_bianlian > 0)) {
        scr += 6;  // 패킹 + 랜섬웨어 신호 = 매우 강한 신호
        if (strong == 0 && (c_ran > 0 || c_onion > 0 || c_bianlian > 0)) strong += 1;
        // Import 비어있음 + 랜섬노트 + .onion 모두 있으면 매우 강함
        if (c_ran > 0 && (c_onion > 0 || c_bianlian > 0)) {
            scr += 4;  // 3 -> 4로 상향
            strong += 1;  // 매우 강한 신호
        }
    }

    // 패킹된 파일 + Import 비어있음 + 많은 문자열 = 매우 의심스러움 (Bianlian 패턴)
    // 주의: Import 0개는 이미 위에서 처리했으므로 여기서는 추가 점수만 부여
    if (hs.packed_like && hs.imports == 0 && hs.strings >= 100) {
        // Import 0개는 이미 8점 추가됨, 여기서는 문자열 개수에 따른 추가 점수만
        // 문자열이 매우 많으면 (200개 이상) 랜섬웨어 가능성 매우 높음
        if (hs.strings >= 200) {
            scr += 5;  // 추가 점수
            if (strong == 0) strong += 1;
        }
        else if (hs.strings >= 150) {
            scr += 3;  // 추가 점수
        }
    }
    // 패킹 + Import 비어있음 + 적당한 문자열 (50-100)
    else if (hs.packed_like && hs.imports == 0 && hs.strings >= 50) {
        scr += 3;  // 추가 점수 (Import 0개는 이미 처리됨)
    }

    // 동적 로딩 (LoadLibraryA + GetProcAddress) 감지 - 랜섬웨어가 자주 사용하는 기법
    // 주의: 정상 파일도 동적 로딩을 사용할 수 있으므로, 랜섬웨어 신호와 함께 있을 때만 의심
    if (hs.dyn_load) {
        // 동적 로딩 + 랜섬웨어 신호(랜섬노트, .onion 등) = 매우 의심스러움
        if (c_ran > 0 || c_onion > 0 || c_bianlian > 0 || hs.strong > 0) {
            scr += 6;  // 매우 강한 신호
            if (strong == 0) strong += 1;
        }
        // 동적 로딩 + 패킹 + 랜섬웨어 신호 = 매우 의심스러움
        else if (hs.packed_like && (c_ran > 0 || c_onion > 0 || c_bianlian > 0 || hs.f)) {
            scr += 7;  // 매우 강한 신호
            if (strong == 0) strong += 1;
        }
        // 동적 로딩 + Import 매우 적음(7개 이하) = 매우 의심스러움 (동적 로딩 랜섬웨어 전형적 패턴)
        if (hs.imports <= 7) {
            scr += 6;  // 매우 강한 신호
            if (strong == 0) strong += 1;  // strong 신호
            // 동적 로딩 + Import 매우 적음 + 패킹 = 더욱 의심스러움
            if (hs.packed_like) {
                scr += 3;  // 추가 점수
            }
            // 동적 로딩 + Import 매우 적음 + 파일 I/O = 매우 강함
            if (hs.f) {
                scr += 3;  // 추가 점수
            }
        }
        // 동적 로딩 + Import 적음(8-10개) = 의심스러움 (하지만 정상 파일 가능성도 있음)
        else if (hs.imports <= 10) {
            // 동적 로딩 + Import 적음 + 패킹 = 의심스러움 (패킹이 있어야 의심)
            if (hs.packed_like) {
                scr += 5;  // 강한 신호 (조건 완화: 패킹이 있을 때만)
                // 동적 로딩 + Import 적음 + 패킹 + 파일 I/O = 매우 강함
                if (hs.f) {
                    scr += 4;  // 추가 점수
                    if (strong == 0) strong += 1;
                }
                // 동적 로딩 + Import 적음 + 패킹 + 의심스러운 API = 매우 강함
                if (hs.susp_api) {
                    scr += 4;  // 추가 점수
                    if (strong == 0) strong += 1;
                }
            }
            // 동적 로딩 + Import 적음 + 파일 I/O = 의심스러움 (파일 I/O가 있어야 의심)
            else if (hs.f) {
                scr += 4;  // 강한 신호
            }
            // 동적 로딩 + Import 적음 + 의심스러운 API = 의심스러움 (의심 API가 있으면)
            else if (hs.susp_api) {
                scr += 5;  // 강한 신호 (VirtualProtect, RegGetValue 등)
                if (strong == 0) strong += 1;
            }
            // 동적 로딩 + Import 적음(8개 이하) + 패킹 = 더욱 의심스러움
            if (hs.imports <= 8 && hs.packed_like) {
                scr += 2;  // 추가 점수
            }
            // 패킹/파일 I/O/의심 API 모두 없으면 점수 주지 않음 (정상 파일 가능)
        }
        // 동적 로딩 + Import 많음(10개 초과)이어도 의심스러운 API가 있으면 의심스러움
        else {
            // 동적 로딩 + 의심스러운 API = 랜섬웨어 패턴 (Import 개수와 무관하게)
            if (hs.susp_api) {
                scr += 6;  // 강한 신호 (VirtualProtect, RegGetValue 등)
                if (strong == 0) strong += 1;
            }
            // 동적 로딩 + 패킹 = 약간 의심스러움
            else if (hs.packed_like) {
                scr += 2;  // 약한 신호
            }
            // 동적 로딩 + 파일 I/O = 의심스러움
            else if (hs.f) {
                scr += 3;  // 약한 신호
            }
            // 동적 로딩만 있고 다른 신호가 없으면 점수 주지 않음 (정상 파일 가능성)
        }
    }
    
    // 의심스러운 API가 단독으로 있으면 의심스러움 (동적 로딩과 함께가 아니어도)
    if (hs.susp_api && !hs.dyn_load) {
        // 의심스러운 API + 패킹 = 의심스러움
        if (hs.packed_like) {
            scr += 4;  // 강한 신호
        }
        // 의심스러운 API + Import 적음(10개 이하) = 의심스러움
        if (hs.imports <= 10) {
            scr += 3;  // 강한 신호
        }
    }

    hs.strong = strong;
    hs.score = scr;
}

static std::string summarize_meta(const Heuristics& hs, const std::string& path) {
    std::ostringstream oss;
    oss << "file: " << path << "\n";
    oss << "imports=" << hs.imports << ", strings=" << hs.strings << ", sections=" << hs.sections
        << ", crypto=" << (hs.c ? "Y" : "N") << ", fileio=" << (hs.f ? "Y" : "N")
        << ", dyn_load=" << (hs.dyn_load ? "Y" : "N")
        << ", packed_like=" << (hs.packed_like ? "Y" : "N") << "\n";
    return oss.str();
}

// -------------------- .NET 정상 신호 검사 --------------------
static const char* k_dotnet_normal_signals[] = {
    "PublicKeyToken=b03f5f7f11d50a3a", "PresentationFramework", "WindowsBase",
    "System.Core", "System.Xaml", "Microsoft.NETCore.App",
    "InstallShield", "setup", "installer", "wizard", "Visual Studio"
};
static int count_dotnet_normal_signals(const std::vector<std::string>& lines) {
    int c = 0;
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string ls = lower(lines[i]);
        for (size_t k = 0; k < ARRAYSIZE(k_dotnet_normal_signals); ++k) {
            std::string kk = lower(std::string(k_dotnet_normal_signals[k]));
            if (ls.find(kk) != std::string::npos) { ++c; }
        }
    }
    return c;
}

// -------------------- tiny JSON helpers (manual) --------------------
static std::string json_escape(const std::string& s) {
    std::string o; o.reserve(s.size() + 16);
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        switch (c) {
        case '\"': o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\b': o += "\\b"; break;
        case '\f': o += "\\f"; break;
        case '\n': o += "\\n"; break;
        case '\r': o += "\\r"; break;
        case '\t': o += "\\t"; break;
        default:
            if ((unsigned char)c < 0x20) {
                char buf[7]; std::snprintf(buf, sizeof(buf), "\\u%04x", (unsigned char)c);
                o += buf;
            }
            else o += c;
        }
    }
    return o;
}

// -------------------- LLM prompt/body --------------------
static std::string make_llm_prompt(const std::string& meta,
    const std::string& hits,
    const std::string& imports_txt,
    const std::string& strings_txt) {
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
<< "\n\n=== IMPORTS (crypto/file APIs) ===\n" << head(imports_txt, 2000)
<< "\n\n=== STRINGS (file patterns, commands) ===\n" << head(strings_txt, 2500) << "\n";
    return oss.str();
}

static std::string build_body_json(const std::string& prompt, int max_tokens) {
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

// -------------------- HTTP (WinHTTP) --------------------
static std::string http_post_winhttp(const std::wstring& host, INTERNET_PORT port,
    const std::wstring& path,
    const std::wstring& add_headers,
    const std::string& body,
    int timeout_ms) {
    std::string resp;
    HINTERNET hSession = WinHttpOpen(L"RzGemini/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return resp;

    if (timeout_ms > 0) {
        DWORD t = timeout_ms;
        WinHttpSetOption(hSession, WINHTTP_OPTION_RECEIVE_TIMEOUT, &t, sizeof(t));
        WinHttpSetOption(hSession, WINHTTP_OPTION_SEND_TIMEOUT, &t, sizeof(t));
        WinHttpSetOption(hSession, WINHTTP_OPTION_CONNECT_TIMEOUT, &t, sizeof(t));
    }

    HINTERNET hConnect = WinHttpConnect(hSession, const_cast<LPWSTR>(host.c_str()), port, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return resp; }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"POST", const_cast<LPWSTR>(path.c_str()),
        NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE
    );
    if (!hRequest) {
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    std::wstring headers = L"Content-Type: application/json\r\n";
    if (!add_headers.empty()) headers += add_headers + L"\r\n";

    BOOL ok = WinHttpSendRequest(
        hRequest,
        headers.c_str(), (DWORD)-1L,
        body.empty() ? NULL : const_cast<LPVOID>(static_cast<const void*>(body.data())), (DWORD)body.size(),
        (DWORD)body.size(), 0
    );
    if (!ok) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

    ok = WinHttpReceiveResponse(hRequest, NULL);
    if (!ok) {
        WinHttpCloseHandle(hRequest);
        WinHttpCloseHandle(hConnect);
        WinHttpCloseHandle(hSession);
        return resp;
    }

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

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return resp;
}

static std::string call_gemini(const std::string& model, const std::string& body_json, int timeout_ms) {
    std::string key = getenv_str("GEMINI_API_KEY"); if (key.empty()) key = getenv_str("GOOGLE_API_KEY");
    if (key.empty()) {
        if (!g_quiet) std::cerr << "[ERROR] GEMINI_API_KEY or GOOGLE_API_KEY 환경변수가 설정되지 않았습니다.\n";
        return "";
    }
    std::wstring host = L"generativelanguage.googleapis.com";
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    std::wstring wpath = L"/v1beta/models/" + to_wide(model) + L":generateContent?key=" + to_wide(key);
    auto resp = http_post_winhttp(host, port, wpath, L"", body_json, timeout_ms);

    if (resp.empty()) {
        if (!g_quiet) std::cerr << "[ERROR] Gemini API 호출 실패: 응답이 비어있습니다 (네트워크 문제 또는 타임아웃 가능)\n";
        return resp;
    }

    // 에러 응답 확인
    if (resp.find("\"error\"") != std::string::npos) {
        if (!g_quiet) {
            std::cerr << "[ERROR] Gemini API 에러 응답:\n";
            // 에러 메시지 추출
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
                // 에러 메시지를 찾을 수 없으면 전체 응답 출력 (처음 500자만)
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

// -------------------- Gemini response parsing (string-based) --------------------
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
    p = s.find(':', p); if (p == std::string::npos) return false;
    p = s.find('"', p); if (p == std::string::npos) return false;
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
    while (q < s.size() && (std::isdigit((unsigned char)s[q]) || s[q] == '-' || s[q] == '+' || s[q] == '.' || s[q] == 'e' || s[q] == 'E')) ++q;
    if (q == p) return false;
    try { out = std::stod(s.substr(p, q - p)); return true; }
    catch (...) { return false; }
}
struct LlmDecision { std::string label; double score = 0.0; std::string why; };
static LlmDecision parse_llm_decision_from_resp(const std::string& resp) {
    LlmDecision d;
    std::string text_json;
    if (!json_find_text_value(resp, text_json)) return d;
    // unescape
    std::string o; o.reserve(text_json.size());
    bool esc = false;
    for (size_t i = 0; i < text_json.size(); ++i) {
        char c = text_json[i];
        if (!esc) {
            if (c == '\\') { esc = true; continue; }
            o += c;
        }
        else {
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
    inner_json_find_str(o, "why", d.why);
    return d;
}

// -------------------- final tie-break --------------------
static std::string final_tie_break(const std::string& llm_label, double llm_score, const Heuristics& hs, const std::string& path, int dotnet_norm, const std::vector<std::string>& string_lines) {
    // LLM이 랜섬웨어라고 판단했지만 점수가 매우 낮으면 신뢰하지 않음 (오탐지 방지)
    if (llm_label == "ransomware") {
        // 파일 확장자 추출
        std::string lower_path = lower(path);
        size_t last_dot = lower_path.find_last_of('.');
        std::string ext = (last_dot != std::string::npos && last_dot < lower_path.size() - 1) 
            ? lower_path.substr(last_dot) : "";
        
        // 코드 파일 확장자는 일반적으로 정상 파일 (오탐지 방지)
        bool is_code_file = (ext == ".py" || ext == ".cpp" || ext == ".c" || ext == ".h" || 
                            ext == ".hpp" || ext == ".java" || ext == ".js" || ext == ".ts" || 
                            ext == ".go" || ext == ".rs" || ext == ".rb" || ext == ".php" ||
                            ext == ".cs" || ext == ".kt" || ext == ".swift");
        
        // LLM score가 매우 낮고 (0.3 이하) heuristics도 약하면 오탐지 가능성 높음
        if (llm_score <= 0.3 && hs.strong == 0 && hs.score < 5) {
            // 코드 파일은 무조건 정상으로 간주 (LLM이 오탐지한 경우)
            if (is_code_file) {
                return "normal";
            }
            // 코드 파일이 아니어도 점수가 매우 낮으면 normal (unknown보다는 normal이 나음)
            if (llm_score <= 0.2) {
                // 점수가 0이고 신호가 없으면 정상
                if (hs.score == 0 && hs.strong == 0) return "normal";
                return "normal";
            }
            // 점수가 조금 높아도 (0.2-0.3) heuristics가 약하면 normal
            if (hs.score < 3 && !hs.c && !hs.f) {
                return "normal";
            }
        }
        // LLM score가 매우 낮고 (0.2 이하) strong 신호가 없으면 신뢰하지 않음
        if (llm_score <= 0.2 && hs.strong == 0) {
            // 코드 파일은 정상으로 간주
            if (is_code_file) {
                return "normal";
            }
            // 점수가 0이면 정상, 그 외는 normal (unknown 최소화)
            if (hs.score == 0) return "normal";
            return "normal";
        }
        // LLM score가 낮아도 (0.3 이하) strong 신호가 있으면 신뢰
        if (llm_score <= 0.3 && hs.strong >= 1) {
            return "ransomware";
        }
        // LLM score가 중간 이상이면 신뢰 (단, 코드 파일이고 점수가 낮으면 예외)
        if (llm_score > 0.3) {
            // 코드 파일인데 점수가 0.5 미만이면 normal (오탐지 방지)
            if (is_code_file && llm_score < 0.5 && hs.strong == 0 && hs.score < 8) {
                return "normal";
            }
            return "ransomware";
        }
        // 그 외 경우 (0.2 < score <= 0.3, strong == 0)는 heuristics 확인
        if (hs.strong >= 1 || hs.score >= 8) {
            return "ransomware";
        }
        // 코드 파일이고 heuristics도 약하면 정상으로 간주
        if (is_code_file && hs.score < 5) {
            return "normal";
        }
        // heuristics도 약하면 normal (unknown 최소화)
        if (hs.score < 3) return "normal";
        // 점수가 중간 이상이면 랜섬웨어
        if (hs.score >= 5) return "ransomware";
        // 그 외는 normal (unknown 최소화)
        return "normal";
    }

    // 암호화 + 파일 I/O 조합은 랜섬웨어 가능성 매우 높음 - 우선 처리
    if (hs.c && hs.f) {
        // Shadow copy 삭제나 랜섬 노트가 있으면 무조건 랜섬웨어
        if (hs.strong >= 1) return "ransomware";
        // 암호화 + 파일 I/O 조합 자체가 강한 신호이므로 점수 10 이상이면 랜섬웨어
        if (hs.score >= 10) return "ransomware";
        // 점수가 낮아도 암호화 + 파일 I/O가 있으면 랜섬웨어 가능성 높음
        if (llm_label == "unknown" && hs.score >= 5) return "ransomware";
    }

    // FileIO API만 있어도 의심 (암호화 API가 없어도 난독화/런타임 로딩 가능)
    if (hs.f && !hs.c) {
        // 패킹된 파일 + FileIO는 매우 의심스러움
        if (hs.packed_like && hs.score >= 5) return "ransomware";
        // 점수가 높으면 랜섬웨어 가능성
        if (hs.score >= 8) return "ransomware";
        // unknown이고 점수가 중간 이상이면 랜섬웨어 가능성
        if (llm_label == "unknown" && hs.score >= 6 && hs.packed_like) return "ransomware";
    }

    // Import가 0개이면 매우 의심스러움 - 우선 처리
    if (hs.imports == 0) {
        // UPX 패킹 감지 (정상 패커 가능성 체크)
        bool has_upx = false;
        for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {  // 최대 100개만 확인
            std::string ln = lower(string_lines[i]);
            if (ln.find("upx") != std::string::npos) {
                has_upx = true;
                break;
            }
        }
        // 문자열이 없어도 섹션 패턴으로 UPX 감지 (rizin 분석 실패 시 대비)
        if (!has_upx && hs.sections > 0 && hs.sections <= 3 && hs.strings >= 0 && hs.strings < 5) {
            has_upx = true;  // 섹션이 적고 문자열이 매우 적으면 UPX 가능성
        }
        
        // Import 0개 + UPX 패킹: 정상 패커 가능성도 있지만, 랜섬웨어 신호가 있으면 의심스러움
        if (has_upx) {
            // UPX + 랜섬웨어 신호가 있으면 랜섬웨어 가능성
            if (hs.strong >= 1 || hs.score >= 10) return "ransomware";
            // 점수가 높으면(8 이상) 랜섬웨어 가능성
            if (hs.score >= 8) return "ransomware";
            // 점수가 중간이면(4-7) unknown
            if (hs.score >= 4) return "unknown";
            // 점수가 낮으면(1-3) 정상 패커 가능성 (하지만 unknown으로 판단)
            if (hs.score >= 1) return "unknown";
            // 점수가 0이면 정상 패커 가능성
            return "normal";  // UPX만 있고 다른 신호가 없으면 정상 패커 가능성
        }
        else {
            // UPX가 아닌 패킹은 매우 의심스러움
            if (hs.strong >= 1 || hs.score >= 8) return "ransomware";
            // 점수가 낮아도(4 이상) 랜섬웨어 가능성
            if (hs.score >= 4) return "ransomware";
            // 점수가 매우 낮아도(2 이상) unknown (정상일 가능성 매우 낮음)
            if (hs.score >= 2) return "unknown";
            // 점수가 0이어도 Import 0개는 의심스러움
            // 단, rizin 분석이 실패한 경우(섹션=0, 문자열=0)는 좀 더 보수적으로
            if (hs.sections == 0 && hs.strings == 0) {
                return "unknown";  // rizin 분석 실패 시 unknown (정상일 수도 있지만 확인 불가)
            }
            return "unknown";  // Import 0개는 절대 normal이 아님
        }
    }

    // 동적 로딩 (LoadLibraryA + GetProcAddress) 감지 - 랜섬웨어 의심
    // 주의: 동적 로딩만으로는 판단하지 않음, 랜섬웨어 신호와 함께 있을 때만
    if (hs.dyn_load) {
        // 동적 로딩 + 패킹 + 랜섬웨어 신호(랜섬노트, .onion 등) = 매우 강함
        if (hs.packed_like && hs.strong >= 1) return "ransomware";
        // 동적 로딩 + 패킹 + Import 매우 적음(10개 이하) + 파일 I/O + 높은 점수
        if (hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 10) return "ransomware";
        // 동적 로딩 + 패킹 + Import 매우 적음(7개 이하) = 매우 강함
        if (hs.packed_like && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        // 동적 로딩 + Import 매우 적음(10개 이하) + 점수
        if (hs.imports <= 10 && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 적음(8-10개) + 패킹 = 강함 (점수 조건 완화)
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.score >= 6) return "ransomware";
        // 동적 로딩 + Import 적음(8-10개) + 패킹 + 점수 (조건 강화: 패킹 필수)
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 적음(8-10개) + 파일 I/O + 점수 (조건 강화: 파일 I/O 필수)
        if (hs.imports <= 10 && hs.imports > 7 && hs.f && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 적음(8-10개) + 의심스러운 API + 점수 (조건 강화: 의심 API 필수)
        if (hs.imports <= 10 && hs.imports > 7 && hs.susp_api && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 적음(8-10개) + 패킹 + 의심스러운 API = 매우 강함
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.susp_api && hs.score >= 6) return "ransomware";
        // 동적 로딩 + Import 매우 적음(7개 이하) = 강함
        if (hs.imports <= 7 && hs.score >= 6) return "ransomware";
        // 동적 로딩 + 랜섬웨어 신호 + 높은 점수
        if (hs.strong >= 1 && hs.score >= 10) return "ransomware";
        // 동적 로딩 + 패킹 + Import 비어있음/매우 적음 + 파일 I/O
        if (hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 적음(10개 이하) + 패킹 + 점수
        if (hs.imports <= 10 && hs.packed_like && hs.score >= 7) return "ransomware";
        // 동적 로딩만 있고 Import가 많고(10개 초과) 다른 신호가 없으면 랜섬웨어로 판단하지 않음 (정상 파일 가능)
    }

    // LLM이 normal이라고 판단했으면, 매우 강한 신호가 있을 때만 오버라이드
    if (llm_label == "normal") {
        // Import가 0개이면 매우 의심스러움 - 우선 처리
        if (hs.imports == 0) {
            // UPX 패킹 여부 확인
            bool has_upx_in_normal = false;
            for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {
                std::string ln = lower(string_lines[i]);
                if (ln.find("upx") != std::string::npos) {
                    has_upx_in_normal = true;
                    break;
                }
            }
            // 문자열이 없어도 섹션 패턴으로 UPX 감지
            if (!has_upx_in_normal && hs.sections > 0 && hs.sections <= 3 && hs.strings >= 0 && hs.strings < 5) {
                has_upx_in_normal = true;  // 섹션이 적고 문자열이 매우 적으면 UPX 가능성
            }
            
            // Import 0개 + UPX 패킹: 정상 패커 가능성도 있지만, 랜섬웨어 신호가 있으면 의심스러움
            if (has_upx_in_normal) {
                // UPX + 랜섬웨어 신호가 있으면 랜섬웨어
                if (hs.strong >= 1 || hs.score >= 10) return "ransomware";
                // 점수가 높으면(8 이상) 랜섬웨어 가능성
                if (hs.score >= 8) return "ransomware";
                // 점수가 중간이면(4-7) unknown
                if (hs.score >= 4) return "unknown";
                // 점수가 낮으면(1-3) 정상 패커 가능성
                if (hs.score >= 1) return "normal";
                // 점수가 0이면 정상 패커 가능성
                // 단, rizin 분석이 실패한 경우(섹션=0, 문자열=0)는 unknown
                if (hs.sections == 0 && hs.strings == 0) return "unknown";
                return "normal";  // UPX만 있고 다른 신호가 없으면 정상 패커 가능성
            }
            else {
                // UPX가 아닌 패킹은 매우 의심스러움
                if (hs.strong >= 1 || hs.score >= 8) return "ransomware";
                // 점수가 낮아도(4 이상) 랜섬웨어 가능성
                if (hs.score >= 4) return "ransomware";
                // Import 0개는 절대 normal이 아님 (UPX가 아닌 경우)
                // 단, rizin 분석이 실패한 경우(섹션=0, 문자열=0)는 unknown
                if (hs.sections == 0 && hs.strings == 0) return "unknown";
                return "unknown";  // Import 0개는 절대 normal이 아님
            }
        }
        // Shadow copy 삭제나 랜섬 노트가 있으면 무조건 랜섬웨어
        if (hs.strong >= 1) return "ransomware";
        // 암호화 + 파일 I/O 조합
        if (hs.c && hs.f && hs.score >= 10) return "ransomware";
        // FileIO만 있어도 패킹 + 높은 점수
        if (hs.f && !hs.c && hs.packed_like && hs.score >= 8) return "ransomware";
        // Import 비어있음 + 랜섬웨어 신호 + 점수 높으면
        if (hs.imports <= 3 && hs.packed_like && hs.score >= 8) return "ransomware";
        // 패킹 + Import 비어있음 + 많은 문자열 (Bianlian 패턴)
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) return "ransomware";
        // 동적 로딩 + 패킹 + 파일 I/O + 높은 점수 (랜섬웨어 신호 필수)
        if (hs.dyn_load && hs.packed_like && hs.f && hs.score >= 10) return "ransomware";
        // 동적 로딩 + 패킹 + Import 매우 적음(10개 이하) + 파일 I/O
        if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        // 동적 로딩 + 패킹 + Import 매우 적음(7개 이하)
        if (hs.dyn_load && hs.packed_like && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        // 동적 로딩 + Import 매우 적음(10개 이하) + 파일 I/O + 점수 (파일 I/O 필수)
        if (hs.dyn_load && hs.imports <= 10 && hs.f && hs.score >= 10) return "ransomware";
        // 동적 로딩 + Import 매우 적음(7개 이하) + 점수
        if (hs.dyn_load && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        // 동적 로딩 + 랜섬웨어 신호 + 높은 점수
        if (hs.dyn_load && hs.strong >= 1 && hs.score >= 10) return "ransomware";
        // 동적 로딩만 있고 Import가 많고(10개 초과) 패킹/파일 I/O 없고 신호 없으면 정상 (정상 파일 가능)
        if (hs.dyn_load && hs.imports > 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 8) return "normal";
        // 동적 로딩 + Import 8-10개이고 패킹/파일 I/O 없으면 정상 (정상 파일 가능성)
        if (hs.dyn_load && hs.imports >= 8 && hs.imports <= 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 6) return "normal";
        return "normal";
    }

    // LLM이 unknown인 경우
    if (llm_label == "unknown") {
        // 파일 확장자 확인 (코드 파일은 정상으로 간주)
        std::string lower_path = lower(path);
        size_t last_dot = lower_path.find_last_of('.');
        std::string ext = (last_dot != std::string::npos && last_dot < lower_path.size() - 1) 
            ? lower_path.substr(last_dot) : "";
        bool is_code_file = (ext == ".py" || ext == ".cpp" || ext == ".c" || ext == ".h" || 
                            ext == ".hpp" || ext == ".java" || ext == ".js" || ext == ".ts" || 
                            ext == ".go" || ext == ".rs" || ext == ".rb" || ext == ".php" ||
                            ext == ".cs" || ext == ".kt" || ext == ".swift");
        
        // 명확한 랜섬웨어 신호가 있으면 랜섬웨어
        if (hs.strong >= 1) return "ransomware";
        if (hs.score >= 10) return "ransomware";
        // 암호화 + 파일 I/O 조합
        if (hs.c && hs.f && hs.score >= 5) return "ransomware";
        // FileIO만 있어도 패킹 + 점수 조건 충족 시
        if (hs.f && !hs.c && hs.packed_like && hs.score >= 6) return "ransomware";
        // Import 비어있음 + 패킹 + 점수
        if (hs.imports <= 3 && hs.packed_like && hs.score >= 7) return "ransomware";
        // 패킹 + Import 비어있음 + 많은 문자열 (Bianlian 패턴)
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) return "ransomware";
        // 패킹 + Import 비어있음 + 적당한 문자열
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 150 && hs.score >= 8) return "ransomware";
        // 동적 로딩 + Import 매우 적음(7개 이하) = 매우 강함 (동적 로딩 랜섬웨어 전형적 패턴)
        if (hs.dyn_load && hs.imports <= 7) {
            // strong 신호가 있으면 무조건 랜섬웨어
            if (hs.strong >= 1) return "ransomware";
            // 점수가 6 이상이면 랜섬웨어
            if (hs.score >= 6) return "ransomware";
            // 점수가 낮아도 (4-5) unknown (랜섬웨어 가능성 높음)
            if (hs.score >= 4) return "ransomware";
            // 점수가 매우 낮아도(3 이상) unknown
            if (hs.score >= 3) return "unknown";
        }
        // 동적 로딩 + Import 적음(8-10개) = 강함 (하지만 정상 파일 가능성도 있음)
        if (hs.dyn_load && hs.imports <= 10 && hs.imports > 7) {
            // strong 신호가 있으면 랜섬웨어
            if (hs.strong >= 1) return "ransomware";
            // 동적 로딩 + Import 적음 + 패킹 + 높은 점수 = 랜섬웨어 (패킹 필수)
            if (hs.packed_like && hs.score >= 10) return "ransomware";
            // 동적 로딩 + Import 적음 + 파일 I/O + 높은 점수 = 랜섬웨어 (파일 I/O 필수)
            if (hs.f && hs.score >= 10) return "ransomware";
            // 동적 로딩 + Import 적음 + 의심스러운 API + 높은 점수 = 랜섬웨어 (의심 API 필수)
            if (hs.susp_api && hs.score >= 10) return "ransomware";
            // 동적 로딩 + Import 적음 + 패킹 + 파일 I/O = 랜섬웨어 (둘 다 있으면)
            if (hs.packed_like && hs.f && hs.score >= 8) return "ransomware";
            // 동적 로딩 + Import 적음 + 패킹 + 의심스러운 API = 랜섬웨어 (둘 다 있으면)
            if (hs.packed_like && hs.susp_api && hs.score >= 8) return "ransomware";
            // 점수가 매우 높으면(12 이상) 랜섬웨어
            if (hs.score >= 12) return "ransomware";
            // 점수가 8 이상이면 랜섬웨어 (조건 강화)
            if (hs.score >= 8) return "ransomware";
            // 그 외는 normal (정상 파일 가능성 높음)
        }
        // 동적 로딩 + Import 매우 적음(7개 이하) = 매우 강함
        if (hs.dyn_load && hs.imports <= 7) {
            // strong 신호가 있으면 랜섬웨어
            if (hs.strong >= 1) return "ransomware";
            // 점수가 6 이상이면 랜섬웨어
            if (hs.score >= 6) return "ransomware";
            // 점수가 4 이상이면 랜섬웨어
            if (hs.score >= 4) return "ransomware";
            // 점수가 2 이상이면 unknown
            if (hs.score >= 2) return "unknown";
        }
        // 동적 로딩 + 패킹 + 랜섬웨어 신호
        if (hs.dyn_load && hs.packed_like && hs.strong >= 1) return "ransomware";
        // 동적 로딩 + 패킹 + 파일 I/O + 높은 점수 (랜섬웨어 신호 필수)
        if (hs.dyn_load && hs.packed_like && hs.f && hs.score >= 10) return "ransomware";
        // 동적 로딩 + 패킹 + Import 적음 + 파일 I/O
        if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        // 동적 로딩 + 랜섬웨어 신호 + 높은 점수
        if (hs.dyn_load && hs.strong >= 1 && hs.score >= 10) return "ransomware";
        
        // Import가 0개이면 절대 normal이 아님 - 우선 처리
        if (hs.imports == 0) {
            // UPX 패킹만 있고 랜섬웨어 신호가 없으면 정상 (정상 패커 가능성)
            bool has_upx_in_unknown2 = false;
            for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {  // 최대 100개만 확인
                std::string ln = lower(string_lines[i]);
                if (ln.find("upx") != std::string::npos) {
                    has_upx_in_unknown2 = true;
                    break;
                }
            }
            if (has_upx_in_unknown2 && hs.strong == 0 && hs.score < 3) return "normal";
            if (hs.score >= 4) return "ransomware";
            if (hs.score >= 2) return "unknown";
            return "unknown";  // Import 0개는 절대 normal이 아님
        }

        // 명확한 정상 파일 신호 (우선 순위 높음)
        // 1. 코드 파일은 기본적으로 정상
        if (is_code_file) return "normal";
        // 2. 점수가 0이고 신호가 없으면 정상
        if (hs.score == 0 && hs.strong == 0) return "normal";
        // 3. 점수가 매우 낮고(5 미만) 신호가 없으면 정상
        if (hs.score < 5 && hs.strong == 0 && !hs.c && !hs.f && !hs.packed_like) return "normal";
        // 4. LLM score가 매우 낮고(0.2 이하) heuristics도 약하면 정상
        if (llm_score <= 0.2 && hs.score < 3 && hs.strong == 0) return "normal";
        // 5. .NET 정상 신호가 많으면 정상 (동적 로딩이 있어도)
        if (dotnet_norm >= 2 && hs.score <= 5) return "normal";
        // 6. 동적 로딩이 있어도 .NET 정상 신호가 많고 랜섬웨어 신호가 없으면 정상
        if (hs.dyn_load && dotnet_norm >= 2 && hs.strong == 0 && hs.score < 8) return "normal";
        // 7. 동적 로딩이 있어도 패킹이 아니고 랜섬웨어 신호가 없으면 정상
        if (hs.dyn_load && !hs.packed_like && hs.strong == 0 && hs.score < 6) return "normal";
        // 8. 동적 로딩이 있어도 Import가 많고(정상적인 PE, 10개 초과) 패킹이 아니고 랜섬웨어 신호가 없으면 정상
        if (hs.dyn_load && hs.imports > 10 && !hs.packed_like && hs.strong == 0 && !hs.f && hs.score < 8) return "normal";
        // 9. 동적 로딩이 있어도 Import가 많고(10개 초과) 파일 I/O 없고 신호가 없으면 정상
        if (hs.dyn_load && hs.imports > 10 && !hs.f && hs.strong == 0 && hs.score < 8) return "normal";
        // 10. 동적 로딩이 있어도 Import 8-10개이고 패킹도 파일 I/O도 없으면 정상 (정상 파일 가능성 높음)
        if (hs.dyn_load && hs.imports >= 8 && hs.imports <= 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 6) return "normal";
        // 11. UPX 패킹만 있고 랜섬웨어 신호가 없으면 정상 (정상 패커 가능성 높음)
        bool has_upx_in_unknown = false;
        for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {  // 최대 100개만 확인
            std::string ln = lower(string_lines[i]);
            if (ln.find("upx") != std::string::npos) {
                has_upx_in_unknown = true;
                break;
            }
        }
        if (has_upx_in_unknown && hs.imports == 0 && hs.strong == 0 && hs.score < 5) return "normal";
        // 9. 암호화/파일 I/O 신호가 없고 점수가 낮으면 정상
        if (!hs.c && !hs.f && hs.score < 5 && !hs.packed_like) return "normal";
        // 10. 패킹도 아니고 점수가 낮으면 정상
        if (!hs.packed_like && hs.score < 5 && hs.strong == 0) return "normal";
        // 11. 일반적인 조건: 점수가 낮고 신호가 없으면 정상
        if (hs.score < 6 && hs.strong == 0) return "normal";
        
        // 패킹된 파일은 랜섬웨어 가능성이 높으므로 점수 조건 완화
        if (hs.packed_like && hs.score >= 5) return "ransomware";
        // 점수가 중간 이상이면 랜섬웨어
        if (hs.score >= 6) return "ransomware";
        
        // 최후의 수단: unknown (매우 드물게 발생 - 점수가 중간(5-6)이고 패킹이고 신호가 애매한 경우만)
        return "normal";  // unknown 대신 normal을 기본값으로
    }

    // LLM이 "normal"도 "unknown"도 아닌 경우 (거의 발생하지 않음)
    return "normal";
}

// -------------------- classify --------------------
static int classify_file(const std::string& path) {
    g_tim.t0 = now_ms();

    // 1) rizin
    RzOut rz = run_rizin_triplet(path);
    g_tim.t_rizin_end = now_ms();

    // 2) meta + strings/imports
    std::vector<std::string> import_names, string_lines;
    Heuristics hs;
    get_basic_meta(rz, hs, import_names, string_lines);
    calc_score(string_lines, hs);
    
    // UPX 패킹 감지 및 점수 조정 (정상 패커이므로 점수 감소)
    bool has_upx = false;
    for (size_t i = 0; i < string_lines.size(); ++i) {
        std::string ln = lower(string_lines[i]);
        if (ln.find("upx") != std::string::npos) {
            has_upx = true;
            break;
        }
    }
    // UPX 패킹은 점수 감소하지 않음 (UPX도 랜섬웨어가 사용할 수 있으므로)
    // 단, Import가 있고 다른 정상 신호가 많으면 점수 감소할 수 있지만, Import 0개는 의심스러움
    // Import 0개 + UPX는 이미 calc_score에서 처리되었으므로 여기서는 추가 감소하지 않음

    // .NET 정상 신호가 있으면 점수 감소 (하지만 강한 랜섬웨어 신호가 있으면 감소하지 않음)
    int dotnet_norm = count_dotnet_normal_signals(string_lines);
    // 랜섬웨어 신호가 강하면 .NET 신호로 점수 감소하지 않음 (Bianlian 같은 경우)
    if (dotnet_norm >= 2 && hs.strong == 0 && hs.score < 5) {
        hs.score = std::max(0, hs.score - 5);
    }
    // 동적 로딩이 있지만 .NET 정상 신호가 많으면 정상 파일일 가능성 높음
    if (hs.dyn_load && dotnet_norm >= 2 && hs.strong == 0 && hs.score < 8) {
        hs.score = std::max(0, hs.score - 4);  // 동적 로딩 점수 감소
    }
    // UPX 패킹은 정상 패커이므로 점수 감소 (하지만 랜섬웨어 신호가 있으면 감소하지 않음)
    // UPX 문자열을 찾기 위해 문자열 검색
    // dotnet_norm을 heuristics에 저장 (final_tie_break에서 사용)

    std::string meta = summarize_meta(hs, path);
    std::string hits = pick_hits_from_strings(string_lines, 64, 160);
    std::string imports_txt = join_lines_cap(import_names, 200, 120);
    std::string strings_txt = join_lines_cap(string_lines, 300, 120);

    g_tim.t_heur_end = now_ms();

    if (g_debug) {
        std::cerr << "[DEBUG] META\n" << meta;
        std::cerr << "[DEBUG] Pre-LLM heuristics: score=" << hs.score
            << ", strong=" << hs.strong << ", crypto=" << (hs.c ? "Y" : "N")
            << ", fileio=" << (hs.f ? "Y" : "N") << ", dyn_load=" << (hs.dyn_load ? "Y" : "N")
            << ", susp_api=" << (hs.susp_api ? "Y" : "N")
            << ", packed=" << (hs.packed_like ? "Y" : "N") << "\n";
        if (!hits.empty()) {
            std::cerr << "[DEBUG] TOP HITS (first 200 chars): " << hits.substr(0, 200) << "\n";
        }
    }

    // 3) Fast-path: 매우 강한 신호만 오프라인으로 판단 (LLM 호출 없이 빠르게 판단)
    // 조건을 완화하여 더 많은 랜섬웨어를 빠르게 감지
    bool fast_path_ransomware = false;
    std::string fast_path_reason;
    
    // 매우 강한 신호들 (오탐지 가능성 낮음)
    if (hs.strong >= 2) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: multiple very strong indicators (shadow copy deletion + ransom note/onion)";
    }
    // 강한 신호 + 높은 점수
    else if (hs.strong >= 1 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: strong indicator + high score";
    }
    // 암호화 + 파일 I/O + 랜섬웨어 신호
    else if (hs.c && hs.f && hs.strong >= 1) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: crypto + fileio + ransomware indicators";
    }
    // 패킹 + Import 비어있음 + 랜섬웨어 신호 (Bianlian 패턴) - 조건 완화
    else if (hs.packed_like && hs.imports <= 3 && hs.strong >= 1 && hs.score >= 7) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: packed/obfuscated + ransomware indicators (Bianlian pattern)";
    }
    // Import가 0개이면 매우 의심스러움 (패킹/난독화 필수) - fast-path
    // 단, UPX만 있고 다른 신호가 없으면 fast-path 통과하지 않음 (정상 패커 가능성)
    else if (hs.imports == 0 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: empty imports + high score (packed/obfuscated - highly suspicious)";
    }
    // 패킹 + Import 비어있음 + 많은 문자열 (Bianlian 패턴 - 문자열 추출 실패 시 대비)
    else if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: packed/obfuscated + empty imports + many strings (Bianlian pattern)";
    }
    // 동적 로딩 + 패킹 + 랜섬웨어 신호 (동적 로딩 랜섬웨어 패턴) - 랜섬웨어 신호 필수
    else if (hs.dyn_load && hs.packed_like && hs.strong >= 1 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + ransomware indicators";
    }
    // 동적 로딩 + 패킹 + Import 적음(10개 이하) + 파일 I/O - 매우 의심스러움 (fast-path)
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports + file I/O (typical ransomware pattern)";
    }
    // 동적 로딩 + 패킹 + Import 적음(10개 이하) + 의심스러운 API - 매우 의심스러움 (fast-path)
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.susp_api && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports + suspicious API (VirtualProtect/RegGetValue/ShellExecute)";
    }
    // 동적 로딩 + 패킹 + Import 적음(10개 이하) - 의심스러움 (fast-path, 조건 강화)
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports (suspicious pattern)";
    }
    // 동적 로딩 + Import 적음(8-10개) + 의심스러운 API - 의심스러움 (fast-path)
    else if (hs.dyn_load && hs.imports <= 10 && hs.imports > 7 && hs.susp_api && hs.score >= 8) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + few imports + suspicious API (VirtualProtect/RegGetValue/ShellExecute)";
    }
    // 동적 로딩 + 패킹 + Import 매우 적음(7개 이하) - 매우 의심스러움
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 7 && hs.score >= 8) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + very few imports (highly suspicious)";
    }
    // 점수만으로도 충분히 높으면 (오탐지 방지를 위해 매우 높은 임계값)
    else if (hs.score >= 18 && hs.strong >= 1) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: very high score with strong indicators";
    }
    
    if (fast_path_ransomware) {
        if (!g_quiet) {
            std::cout << "{\"label\":\"ransomware\",\"score\":1.0,"
                << "\"why\":\"" << json_escape(fast_path_reason) << "\"}\n";
        }
        g_tim.t_llm_end = now_ms();
        std::cerr << "[METRICS] total_ms=" << (g_tim.t_llm_end - g_tim.t0)
            << ", rizin_ms=" << (g_tim.t_rizin_end - g_tim.t0)
            << ", heur_ms=" << (g_tim.t_heur_end - g_tim.t_rizin_end)
            << ", llm_called=0, llm_ms=0, label=ransomware, score=1.0\n";
        return 1;
    }

    // 4) Gemini AI 호출
    if (!g_quiet) {
        std::cerr << "[INFO] Gemini AI 분석 중...\n";
    }

    std::string model = getenv_str("GEMINI_MODEL");
    if (model.empty()) model = "gemini-2.5-flash-lite";
    std::string prompt = make_llm_prompt(meta, hits, imports_txt, strings_txt);

    if (g_debug) {
        std::cerr << "\n[DEBUG] ========== Gemini LLM에 전송되는 데이터 ==========\n";
        std::cerr << "[DEBUG] 프롬프트 길이: " << prompt.size() << " bytes\n";
        std::cerr << "[DEBUG] 프롬프트 내용:\n" << prompt << "\n";
        std::cerr << "[DEBUG] ================================================\n\n";
    }
    
    dbgln("[DEBUG] calling LLM...");
    std::string body1 = build_body_json(prompt, LLM_MAXTOK);
    
    if (g_debug) {
        std::cerr << "[DEBUG] JSON 요청 본문 길이: " << body1.size() << " bytes\n";
        std::cerr << "[DEBUG] JSON 요청 본문 (처음 2000자):\n" 
                  << body1.substr(0, std::min(body1.size(), size_t(2000))) << "\n";
        if (body1.size() > 2000) {
            std::cerr << "[DEBUG] ... (나머지 " << (body1.size() - 2000) << " bytes 생략)\n";
        }
        std::cerr << "[DEBUG] ================================================\n\n";
    }
    g_tim.llm_called = true;
    ULONGLONG t_llm_start = now_ms();
    std::string resp1 = call_gemini(model, body1, LLM_TIMEOUT_MS);
    g_tim.t_llm_end = now_ms();

    auto d = parse_llm_decision_from_resp(resp1);
    g_tim.llm_ok = !d.label.empty();

    // LLM 응답 로그 (간소화)
    if (g_debug && !d.label.empty()) {
        std::cerr << "[DEBUG] Gemini AI: " << d.label << " (score=" << d.score << ")\n";
    }

    if (!g_tim.llm_ok) {
        // 응답 파싱 실패 시 에러 정보 출력
        if (!resp1.empty() && !g_quiet) {
            std::cerr << "[WARN] Gemini API 응답 파싱 실패 (응답 길이: " << resp1.size() << " bytes)\n";
            if (resp1.size() < 500) {
                std::cerr << "[WARN] 응답 내용: " << resp1 << "\n";
            }
        }
        else if (resp1.empty() && !g_quiet) {
            std::cerr << "[WARN] Gemini API 응답이 비어있습니다.\n";
        }
        // LLM 실패 시 보수적 오프라인 판단 (임계값 상향)
        std::string label;
        if (hs.strong >= 2 || (hs.strong >= 1 && hs.score >= 15)) {
            label = "ransomware";
        }
        // 명확한 랜섬웨어 신호
        else if (hs.strong >= 1 || hs.score >= 10) {
            label = "ransomware";
        }
        // .NET 정상 신호가 여러 개 있고 점수가 매우 낮은 경우는 normal
        else if (dotnet_norm >= 2 && hs.score <= 5) {
            label = "normal";
        }
        // heuristics가 낮고 강한 신호 없고 crypto API 없으면 normal로 간주
        else if (hs.strong == 0 && !hs.c && hs.score < 5) {
            label = "normal";
        }
        // 패킹도 아니고 점수가 낮으면 normal
        else if (!hs.packed_like && hs.score < 5) {
            label = "normal";
        }
        // 점수가 중간 이상이면 랜섬웨어
        else if (hs.score >= 6) {
            label = "ransomware";
        }
        // 그 외는 normal (unknown 최소화)
        else {
            label = "normal";
        }
        if (!g_quiet) {
            std::cout << "{\"label\":\"" << label << "\",\"score\":0.0,"
                << "\"why\":\"llm timeout/fail, offline fallback\"}\n";
        }
        std::cerr << "[METRICS] total_ms=" << (g_tim.t_llm_end - g_tim.t0)
            << ", rizin_ms=" << (g_tim.t_rizin_end - g_tim.t0)
            << ", heur_ms=" << (g_tim.t_heur_end - g_tim.t_rizin_end)
            << ", llm_called=1, llm_ms=" << (g_tim.t_llm_end - t_llm_start)
            << ", label=" << label << ", score=0.0\n";
        return (label == "ransomware") ? 1 : (label == "unknown" ? 2 : 0);
    }

    // 5) 최종 결정 (tie-break)
    std::string label = final_tie_break(d.label, d.score, hs, path, dotnet_norm, string_lines);
    double score = d.score;
    std::string why = d.why;

    // Label 변경 여부 로그 (간소화)
    bool overridden = (label != d.label);
    if (g_debug && overridden) {
        std::cerr << "[DEBUG] Label override: " << d.label << " -> " << label << "\n";
    }

    // If label is ransomware, adjust score and why based on heuristics
    if (label == "ransomware") {
        // Compute heuristics-based minimum confidence and elevate score if needed
        double h_conf = heuristics_confidence(hs);
        if (h_conf > score) {
            score = h_conf;
        }
        // For overridden or empty why, provide heuristics-based explanation
        if (overridden || why.empty()) {
            if (hs.strong >= 2 || hs.score >= 12) {
                why = "Strong heuristics: shadow copy deletion, ransom note, or crypto+file I/O detected";
            } else if (hs.strong >= 1 || hs.score >= 6) {
                why = "Heuristics: packed binary with dynamic loading and suspicious APIs typical of ransomware";
            } else {
                why = "Heuristics suggest ransomware despite weak indicators";
            }
        }
    }
    // If label is normal and why is empty, set default reason
    else if (label == "normal" && why.empty()) {
        why = "Gemini AI detected normal file";
    }
    // For unknown label with empty why, set generic reason
    else if (why.empty()) {
        why = "insufficient evidence";
    }

    if (g_debug) {
        std::cerr << "[DEBUG] Final decision: label=" << label << ", score=" << score
            << ", heuristics_score=" << hs.score << ", heuristics_strong=" << hs.strong << "\n";
    }

    if (!g_quiet) {
        std::ostringstream oss;
        oss << "{\"label\":\"" << label << "\",\"score\":" << (score == 0.0 ? 0.0 : score)
            << ",\"why\":\"" << json_escape(why) << "\"}\n";
        std::cout << oss.str();
    }

    std::cerr << "[METRICS] total_ms=" << (g_tim.t_llm_end - g_tim.t0)
        << ", rizin_ms=" << (g_tim.t_rizin_end - g_tim.t0)
        << ", heur_ms=" << (g_tim.t_heur_end - g_tim.t_rizin_end)
        << ", llm_called=1, llm_ms=" << (g_tim.t_llm_end - t_llm_start)
        << ", label=" << label << ", score=" << score << "\n";

    if (label == "ransomware") return 1;
    if (label == "unknown") return 2;
    return 0;
}

// -------------------- main --------------------
int main(int argc, char** argv) {
    std::vector<std::string> args; for (int i = 1; i < argc; ++i) args.push_back(argv[i]);
    if (args.empty()) {
        std::cerr << "Usage: GEMINI.exe [--debug] [--quiet] <target_file>\n";
        return 2;
    }
    std::string path;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--debug") g_debug = true;
        else if (a == "--quiet") g_quiet = true;
        else path = a;
    }

    if (path.empty()) {
        std::cerr << "[!] target file missing\n"; return 2;
    }
    return classify_file(path);
}