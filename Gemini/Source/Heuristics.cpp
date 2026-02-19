// Heuristics.cpp
// Static analysis and heuristic scoring for ransomware detection.

#include "Heuristics.hpp"
#include <regex>


// JSON parsing utilities for rizin output

static std::pair<size_t,size_t> find_json_array(const std::string& s, size_t start) {
    size_t b = s.find('[', start);
    if (b == std::string::npos) return {std::string::npos, std::string::npos};
    int depth = 0;
    for (size_t i = b; i < s.size(); ++i) {
        char c = s[i];
        if (c == '[') depth++;
        else if (c == ']') { depth--; if (depth == 0) return {b, i}; }
    }
    return {std::string::npos, std::string::npos};
}

static std::pair<size_t,size_t> find_json_object(const std::string& s, size_t start) {
    size_t b = s.find('{', start);
    if (b == std::string::npos) return {std::string::npos, std::string::npos};
    int depth = 0;
    for (size_t i = b; i < s.size(); ++i) {
        char c = s[i];
        if (c == '{') depth++;
        else if (c == '}') { depth--; if (depth == 0) return {b, i}; }
    }
    return {std::string::npos, std::string::npos};
}

static std::vector<std::string> regex_extract_values(const std::string& json_like,
    const std::string& key) {
    std::vector<std::string> out;
    try {
        std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
        auto begin = std::sregex_iterator(json_like.begin(), json_like.end(), re);
        auto end   = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) out.push_back((*it)[1].str());
    } catch (...) {}
    return out;
}

static int regex_count_key(const std::string& json_like, const std::string& key) {
    int cnt = 0;
    try {
        std::regex re("\"" + key + "\"\\s*:");
        auto begin = std::sregex_iterator(json_like.begin(), json_like.end(), re);
        auto end   = std::sregex_iterator();
        for (auto it = begin; it != end; ++it) ++cnt;
    } catch (...) {}
    return cnt;
}

// Ransomware detection keyword tables

static const char* k_known_packers[] = {
    "upx","mpress","themida","vmprotect","aspack","petite","molebox","obfusc","packer"
};

static const char* k_dotnet_normal[] = {
    "PublicKeyToken=b03f5f7f11d50a3a","PresentationFramework","WindowsBase",
    "System.Core","System.Xaml","Microsoft.NETCore.App",
    "InstallShield","setup","installer","wizard","Visual Studio"
};

static const char* k_ransom_keys[] = {
    "vssadmin delete shadows","vssadmin Delete Shadows","wbadmin delete",
    "bcdedit /set {default} recoveryenabled no",
    "wmic shadowcopy delete","_readme.txt","readme.txt",
    "how to decrypt","your files are encrypted","decrypt instructions",
    "attacked and encrypted","network systems were attacked","systems were attacked",
    "contact us in order to restore","contact us to restore","restore your data",
    "don't make any changes","don't try to recover","try to recover by yourself",
    "try to recover","bianlian","swikipedia",".onion","onion",
    "bitcoin","monero",".locked",".encrypted",".cry",".pay",
    "ransom","decryptor","your network","to decrypt"
};

// --- run_rizin_triplet ---

RzOut run_rizin_triplet(const std::string& path) {
    if (!g_quiet) std::cerr << "[INFO] Running rizin analysis...\n";
    dbgln("[DEBUG] running rizin...");
    RzOut ro;

    // ij: file info (single JSON object, includes packer field)
    std::string cmd_ij = "rizin -q -c \"ij;q\" \"" + path + "\" 2>nul";
    std::string raw_ij = read_pipe(cmd_ij);
    ro.raw = raw_ij;

    auto p0 = find_json_object(raw_ij, 0);
    if (p0.first != std::string::npos) {
        ro.ij = raw_ij.substr(p0.first, p0.second - p0.first + 1);
        if (g_debug) std::cerr << "[DEBUG] ij output: " << ro.ij.substr(0, 200) << "\n";
    }

    // iij, izj, isj: imports, strings, sections (three JSON arrays)
    std::string cmd_triple = "rizin -q -c \"iij;izj;isj;q\" \"" + path + "\" 2>nul";
    std::string raw_triple = read_pipe(cmd_triple);
    ro.raw += "\n" + raw_triple;

    size_t pos = 0;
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

// Parse rizin output and extract basic metadata

void get_basic_meta(const RzOut& rz, Heuristics& hs,
    std::vector<std::string>& import_names,
    std::vector<std::string>& string_lines) {

    import_names = regex_extract_values(rz.iij, "name");
    string_lines = regex_extract_values(rz.izj, "string");
    hs.imports  = (int)import_names.size();
    hs.strings  = (int)string_lines.size();
    hs.sections = std::max(regex_count_key(rz.isj, "name"), 0);

    // -- packer detection from rizin output --
    std::vector<std::string> packers = regex_extract_values(rz.ij, "packer");
    bool has_known_packer = false;
    if (!packers.empty()) {
        std::string packer_lower = lower(packers[0]);
        for (size_t k = 0; k < ARRAYSIZE(k_known_packers); ++k) {
            const char* kw = k_known_packers[k];
            if (packer_lower.find(kw) != std::string::npos) {
                has_known_packer = true;
                string_lines.push_back("UPX");
                if (g_debug) std::cerr << "[DEBUG] Packer detected from rizin packer field: " << packers[0] << " (keyword: " << kw << ")\n";
                break;
            }
        }
    }
    // fallback: scan the whole ij blob
    if (!has_known_packer && !rz.ij.empty()) {
        std::string ij_lower = lower(rz.ij);
        for (size_t k = 0; k < ARRAYSIZE(k_known_packers); ++k) {
            const char* kw = k_known_packers[k];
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

    // Zero imports always means packed/obfuscated
    if (hs.imports == 0) hs.packed_like = true;

    // No known packer string but import table is empty + looks packed =>
    // probably UPX or similar (inject token for scoring)
    if (!has_known_packer && hs.imports == 0 && hs.packed_like) {
        if ((hs.sections == 0 && hs.strings == 0) || (hs.sections > 0 && hs.sections <= 3)) {
            string_lines.push_back("UPX");
            if (g_debug) std::cerr << "[DEBUG] UPX likely (imports=0, packed, sections=" << hs.sections << ", strings=" << hs.strings << ")\n";
        }
    }

    // -- single-pass import classification --
    int ccount = 0, fcount = 0;
    bool has_loadlibrary = false, has_getprocaddress = false;
    hs.susp_api = false;

    for (size_t i = 0; i < import_names.size(); ++i) {
        std::string ln = lower(import_names[i]);

        // crypto APIs
        if (ln.find("crypt") != std::string::npos || ln.find("bcrypt") != std::string::npos ||
            ln.find("aes") != std::string::npos   || ln.find("rsa") != std::string::npos   ||
            ln.find("chacha") != std::string::npos)
            ccount++;

        // file I/O APIs
        if (ln.find("createfile") != std::string::npos       || ln.find("writefile") != std::string::npos  ||
            ln.find("findfirstfile") != std::string::npos     || ln.find("findnextfile") != std::string::npos ||
            ln.find("setfileattributes") != std::string::npos || ln.find("movefile") != std::string::npos)
            fcount++;

        // dynamic loading pair
        if (ln.find("loadlibrary") != std::string::npos || ln.find("loadlibrarya") != std::string::npos ||
            ln.find("loadlibraryw") != std::string::npos)
            has_loadlibrary = true;
        if (ln.find("getprocaddress") != std::string::npos)
            has_getprocaddress = true;

        // suspicious APIs (memory manipulation, registry, shell, network)
        if (!hs.susp_api &&
            (ln.find("virtualprotect") != std::string::npos  || ln.find("reggetvalue") != std::string::npos    ||
             ln.find("regsetvalue") != std::string::npos      || ln.find("regdeletevalue") != std::string::npos ||
             ln.find("shellexecute") != std::string::npos     || ln.find("getadaptersinfo") != std::string::npos ||
             ln.find("virtualalloc") != std::string::npos     || ln.find("virtualfree") != std::string::npos))
            hs.susp_api = true;
    }

    hs.c = (ccount > 0);
    hs.f = (fcount > 0);
    hs.dyn_load = (has_loadlibrary && has_getprocaddress);

    // Adjust packed_like based on dynamic loading context:
    // Few imports + dynamic loading is a common ransomware technique to hide APIs
    if (hs.dyn_load && hs.imports <= 10) hs.packed_like = true;
    if (hs.dyn_load && hs.susp_api)     hs.packed_like = true;
}


void calc_score(const std::vector<std::string>& strings, Heuristics& hs) {
    int strong = 0, scr = 0;

    auto count_sub = [&](const char* needle) -> int {
        int c = 0;
        std::string nd = lower(needle);
        for (size_t i = 0; i < strings.size(); ++i) {
            std::string ls = lower(strings[i]);
            if (ls.find(nd) != std::string::npos) ++c;
        }
        return c;
    };

    // --- indicator counts ---
    int c_del = count_sub("vssadmin delete shadows") + count_sub("wbadmin delete")
        + count_sub("bcdedit /set") + count_sub("wmic shadowcopy delete");

    int c_ran = count_sub("_readme.txt") + count_sub("readme.txt")
        + count_sub("how to decrypt") + count_sub("your files are encrypted")
        + count_sub("decrypt instructions") + count_sub("attacked and encrypted")
        + count_sub("network systems were attacked") + count_sub("systems were attacked")
        + count_sub("contact us in order to restore") + count_sub("contact us to restore")
        + count_sub("don't make any changes") + count_sub("don't try to recover")
        + count_sub("try to recover by yourself") + count_sub("try to recover")
        + count_sub("bianlian") + count_sub("restore your data")
        + count_sub("to decrypt") + count_sub("your network");

    int c_onion   = count_sub(".onion") + count_sub("onion");
    int c_bianlian = count_sub("bianlian");
    int c_ext     = count_sub(".locked") + count_sub(".encrypted") + count_sub(".cry") + count_sub(".pay");
    int c_upx     = count_sub("UPX") + count_sub("upx");

    // --- scoring rules ---

    // Shadow copy deletion is a very strong ransomware signal
    if (c_del > 0) { strong += 1; scr += 8; }

    // Ransom note patterns
    if (c_ran > 0) {
        strong += 1;
        scr += 7;
        if (c_ran >= 3)      scr += 5;  // 3+ patterns is very strong
        else if (c_ran >= 2) scr += 3;
    }

    // TOR / .onion / bianlian addresses
    if (c_onion > 0 || c_bianlian > 0) {
        strong += 1;
        scr += 5;
        if (c_bianlian > 0) scr += 3;
    }

    // Encrypted file extensions
    if (c_ext > 0) scr += 3;

    // Crypto + file I/O together => strong combo
    if (hs.c && hs.f) { scr += 8; strong += 1; }

    // Packed + crypto
    if (hs.packed_like && hs.c) scr += 2;

    // File I/O without crypto (encryption may be runtime-loaded)
    if (hs.f && !hs.c) {
        if (hs.packed_like) scr += 3;
        if (scr >= 3) scr += 2;
    }

    // Empty import table analysis
    if (hs.imports == 0) {
        bool has_upx = (c_upx > 0);

        if (has_upx) {
            // UPX is a legitimate packer, so base score is lower
            scr += 4;
            if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
                scr += 8;
                if (strong == 0) strong += 1;
            }
            if (hs.packed_like && hs.strings >= 50) scr += 3;
        }
        else {
            // Non-UPX packing (or undetected packer) is highly suspicious
            scr += 8;
            if (strong == 0) strong += 1;
            if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
                scr += 5;
                if (strong == 0) strong += 1;
            }
            if (hs.packed_like) scr += 4;
            if (hs.strings >= 50) scr += 3;
            if (hs.packed_like && (hs.sections == 0 || (hs.sections > 0 && hs.sections <= 3)))
                scr += 3;
        }
        // Regardless of packer type, ransom strings with empty imports are suspicious
        if (c_ran > 0 || c_onion > 0 || c_bianlian > 0) {
            scr += 5;
            if (strong == 0) strong += 1;
        }
    }
    // Very few imports (1-3) with ransom signals
    else if (hs.imports <= 3 && (c_ran > 0 || c_onion > 0 || c_bianlian > 0)) {
        scr += 6;
        if (strong == 0 && (c_ran > 0 || c_onion > 0 || c_bianlian > 0)) strong += 1;
        if (c_ran > 0 && (c_onion > 0 || c_bianlian > 0)) { scr += 4; strong += 1; }
    }

    // Packed + empty imports + many strings (e.g. Bianlian pattern)
    if (hs.packed_like && hs.imports == 0 && hs.strings >= 100) {
        if (hs.strings >= 200) { scr += 5; if (strong == 0) strong += 1; }
        else if (hs.strings >= 150) scr += 3;
    }
    else if (hs.packed_like && hs.imports == 0 && hs.strings >= 50) {
        scr += 3;
    }

    // Dynamic loading analysis
    if (hs.dyn_load) {
        // Dynamic loading + ransom signals = very suspicious
        if (c_ran > 0 || c_onion > 0 || c_bianlian > 0 || hs.strong > 0) {
            scr += 6;
            if (strong == 0) strong += 1;
        }
        else if (hs.packed_like && (c_ran > 0 || c_onion > 0 || c_bianlian > 0 || hs.f)) {
            scr += 7;
            if (strong == 0) strong += 1;
        }

        // Dynamic loading + very few imports (<=7) is a typical packed ransomware pattern
        if (hs.imports <= 7) {
            scr += 6;
            if (strong == 0) strong += 1;
            if (hs.packed_like) scr += 3;
            if (hs.f) scr += 3;
        }
        // 8-10 imports: suspicious with additional indicators
        else if (hs.imports <= 10) {
            if (hs.packed_like) {
                scr += 5;
                if (hs.f) { scr += 4; if (strong == 0) strong += 1; }
                if (hs.susp_api) { scr += 4; if (strong == 0) strong += 1; }
            }
            else if (hs.f) { scr += 4; }
            else if (hs.susp_api) { scr += 5; if (strong == 0) strong += 1; }
            if (hs.imports <= 8 && hs.packed_like) scr += 2;
        }
        // >10 imports: still suspicious with certain API combos
        else {
            if (hs.susp_api) { scr += 6; if (strong == 0) strong += 1; }
            else if (hs.packed_like) scr += 2;
            else if (hs.f) scr += 3;
        }
    }

    // Suspicious APIs without dynamic loading
    if (hs.susp_api && !hs.dyn_load) {
        if (hs.packed_like) scr += 4;
        if (hs.imports <= 10) scr += 3;
    }

    hs.strong = strong;
    hs.score  = scr;
}


double heuristics_confidence(const Heuristics& hs) {
    if (hs.strong >= 2 || hs.score >= 12) return 0.9;
    if (hs.strong >= 1 || hs.score >= 6)  return 0.7;
    if (hs.score >= 3)                     return 0.5;
    if (hs.score > 0)                      return 0.3;
    return 0.1;
}

std::string pick_hits_from_strings(const std::vector<std::string>& lines,
    size_t max_lines, size_t max_each) {
    std::vector<std::string> out;
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string ln = lower(lines[i]);
        bool hit = false;
        for (size_t k = 0; k < ARRAYSIZE(k_ransom_keys); ++k) {
            if (ln.find(lower(k_ransom_keys[k])) != std::string::npos) { hit = true; break; }
        }
        if (hit) {
            std::string t = lines[i];
            if (t.size() > max_each) t = t.substr(0, max_each) + "...";
            out.push_back(t);
            if (out.size() >= max_lines) break;
        }
    }
    return join(out, "\n");
}

std::string join_lines_cap(const std::vector<std::string>& vv,
    size_t maxn, size_t max_each) {
    std::vector<std::string> out;
    out.reserve((std::min)(maxn, vv.size()));
    for (size_t i = 0; i < vv.size() && out.size() < maxn; ++i) {
        std::string s = vv[i];
        if (s.size() > max_each) s = s.substr(0, max_each) + "...";
        out.push_back(s);
    }
    return join(out, "\n");
}

std::string summarize_meta(const Heuristics& hs, const std::string& path) {
    std::ostringstream oss;
    oss << "file: " << path << "\n";
    oss << "imports=" << hs.imports << ", strings=" << hs.strings << ", sections=" << hs.sections
        << ", crypto=" << (hs.c ? "Y" : "N") << ", fileio=" << (hs.f ? "Y" : "N")
        << ", dyn_load=" << (hs.dyn_load ? "Y" : "N")
        << ", packed_like=" << (hs.packed_like ? "Y" : "N") << "\n";
    return oss.str();
}

int count_dotnet_normal_signals(const std::vector<std::string>& lines) {
    int c = 0;
    for (size_t i = 0; i < lines.size(); ++i) {
        std::string ls = lower(lines[i]);
        for (size_t k = 0; k < ARRAYSIZE(k_dotnet_normal); ++k) {
            std::string kk = lower(std::string(k_dotnet_normal[k]));
            if (ls.find(kk) != std::string::npos) ++c;
        }
    }
    return c;
}

bool detect_upx(const std::vector<std::string>& lines, const Heuristics& hs,
    bool check_sections, size_t max_scan) {
    size_t limit = (std::min)(lines.size(), max_scan);
    for (size_t i = 0; i < limit; ++i) {
        std::string ln = lower(lines[i]);
        if (ln.find("upx") != std::string::npos) return true;
    }
    // infer UPX from PE section layout (few sections + sparse strings)
    if (check_sections && hs.sections > 0 && hs.sections <= 3 && hs.strings >= 0 && hs.strings < 5)
        return true;
    return false;
}
