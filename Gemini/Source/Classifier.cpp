// Classifier.cpp
// Classification pipeline: heuristic scoring followed by LLM inference.
// Heuristics serve as a pre-filter (fast-path) and a post-filter (tie-break)
// around the Gemini API call. Exit codes: 1 = ransomware, 2 = unknown, 0 = normal.

#include "Classifier.hpp"


// Code file extension set: source files are treated as benign by default.
static bool is_code_file(const std::string& path) {
    std::string lp = lower(path);
    size_t dot = lp.find_last_of('.');
    std::string ext = (dot != std::string::npos && dot < lp.size() - 1) ? lp.substr(dot) : "";
    return (ext == ".py"  || ext == ".cpp" || ext == ".c"    || ext == ".h"   ||
            ext == ".hpp" || ext == ".java"|| ext == ".js"   || ext == ".ts"  ||
            ext == ".go"  || ext == ".rs"  || ext == ".rb"   || ext == ".php" ||
            ext == ".cs"  || ext == ".kt"  || ext == ".swift");
}

// Serialize verdict to stdout and emit timing metrics to stderr.
static int emit_result(const std::string& label, double score,
    const std::string& why, ULONGLONG t_llm_start) {
    if (!g_quiet) {
        std::ostringstream oss;
        oss << "{\"label\":\"" << label << "\",\"score\":" << score
            << ",\"why\":\"" << json_escape(why) << "\"}\n";
        std::cout << oss.str();
    }
    std::cerr << "[METRICS] total_ms=" << (g_tim.t_llm_end - g_tim.t0)
        << ", rizin_ms=" << (g_tim.t_rizin_end - g_tim.t0)
        << ", heur_ms=" << (g_tim.t_heur_end - g_tim.t_rizin_end)
        << ", llm_called=1, llm_ms=" << (g_tim.t_llm_end - t_llm_start)
        << ", label=" << label << ", score=" << score << "\n";
    return (label == "ransomware") ? 1 : (label == "unknown" ? 2 : 0);
}


// Reconcile LLM verdict with heuristic evidence.
// Heuristics can promote "normal"/"unknown" to "ransomware" (strong indicators),
// or demote "ransomware" to "normal" (low confidence, likely false positive).
static std::string final_tie_break(const std::string& llm_label, double llm_score,
    const Heuristics& hs, const std::string& path, int dotnet_norm,
    const std::vector<std::string>& string_lines) {

    // ------------------------------------------------------------------
    // LLM verdict: ransomware -- validate against heuristics (FP filter)
    // ------------------------------------------------------------------
    if (llm_label == "ransomware") {
        std::string lower_path = lower(path);
        size_t last_dot = lower_path.find_last_of('.');
        std::string ext = (last_dot != std::string::npos && last_dot < lower_path.size() - 1)
            ? lower_path.substr(last_dot) : "";

        bool code_file = (ext == ".py"  || ext == ".cpp" || ext == ".c"    || ext == ".h"   ||
                          ext == ".hpp" || ext == ".java"|| ext == ".js"   || ext == ".ts"  ||
                          ext == ".go"  || ext == ".rs"  || ext == ".rb"   || ext == ".php" ||
                          ext == ".cs"  || ext == ".kt"  || ext == ".swift");

        // Very low LLM score + weak heuristics: high false-positive risk.
        if (llm_score <= 0.3 && hs.strong == 0 && hs.score < 5) {
            if (code_file) return "normal";
            if (llm_score <= 0.2) {
                if (hs.score == 0 && hs.strong == 0) return "normal";
                return "normal";
            }
            if (hs.score < 3 && !hs.c && !hs.f) return "normal";
        }
        // LLM score very low + no strong signals: suppress verdict.
        if (llm_score <= 0.2 && hs.strong == 0) {
            if (code_file) return "normal";
            if (hs.score == 0) return "normal";
            return "normal";
        }
        // Low LLM score but corroborated by strong heuristic signal.
        if (llm_score <= 0.3 && hs.strong >= 1) return "ransomware";
        // Moderate+ LLM score: trust, with code-file exception.
        if (llm_score > 0.3) {
            if (code_file && llm_score < 0.5 && hs.strong == 0 && hs.score < 8)
                return "normal";
            return "ransomware";
        }
        // Remaining range (0.2 < score <= 0.3, strong == 0): defer to heuristics.
        if (hs.strong >= 1 || hs.score >= 8) return "ransomware";
        if (code_file && hs.score < 5) return "normal";
        if (hs.score < 3) return "normal";
        if (hs.score >= 5) return "ransomware";
        return "normal";
    }

    // ------------------------------------------------------------------
    // API combination analysis (applied regardless of LLM label)
    // ------------------------------------------------------------------

    // Crypto + file I/O together is a very strong ransomware indicator.
    if (hs.c && hs.f) {
        if (hs.strong >= 1) return "ransomware";
        if (hs.score >= 10) return "ransomware";
        if (llm_label == "unknown" && hs.score >= 5) return "ransomware";
    }

    // File I/O without crypto: suspicious if packed or high score.
    if (hs.f && !hs.c) {
        if (hs.packed_like && hs.score >= 5) return "ransomware";
        if (hs.score >= 8) return "ransomware";
        if (llm_label == "unknown" && hs.score >= 6 && hs.packed_like) return "ransomware";
    }

    // Empty import table: very suspicious (packed/obfuscated).
    if (hs.imports == 0) {
        bool has_upx = false;
        for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {
            std::string ln = lower(string_lines[i]);
            if (ln.find("upx") != std::string::npos) { has_upx = true; break; }
        }
        // Infer UPX from PE section layout when string extraction fails.
        if (!has_upx && hs.sections > 0 && hs.sections <= 3 && hs.strings >= 0 && hs.strings < 5)
            has_upx = true;

        if (has_upx) {
            if (hs.strong >= 1 || hs.score >= 10) return "ransomware";
            if (hs.score >= 8) return "ransomware";
            if (hs.score >= 4) return "unknown";
            if (hs.score >= 1) return "unknown";
            return "normal";  // UPX only, no other signals
        } else {
            // Non-UPX zero-import binary is highly suspicious.
            if (hs.strong >= 1 || hs.score >= 8) return "ransomware";
            if (hs.score >= 4) return "ransomware";
            if (hs.score >= 2) return "unknown";
            if (hs.sections == 0 && hs.strings == 0) return "unknown";  // rizin analysis failed
            return "unknown";
        }
    }

    // Dynamic loading (LoadLibrary + GetProcAddress): runtime API resolution pattern.
    if (hs.dyn_load) {
        if (hs.packed_like && hs.strong >= 1) return "ransomware";
        if (hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 10) return "ransomware";
        if (hs.packed_like && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        if (hs.imports <= 10 && hs.score >= 8) return "ransomware";
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.score >= 6) return "ransomware";
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.score >= 8) return "ransomware";
        if (hs.imports <= 10 && hs.imports > 7 && hs.f && hs.score >= 8) return "ransomware";
        if (hs.imports <= 10 && hs.imports > 7 && hs.susp_api && hs.score >= 8) return "ransomware";
        if (hs.imports <= 10 && hs.imports > 7 && hs.packed_like && hs.susp_api && hs.score >= 6) return "ransomware";
        if (hs.imports <= 7 && hs.score >= 6) return "ransomware";
        if (hs.strong >= 1 && hs.score >= 10) return "ransomware";
        if (hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        if (hs.imports <= 10 && hs.packed_like && hs.score >= 7) return "ransomware";
        // >10 imports without packing/fileio/signals: fall through to label-specific handling.
    }

    // ------------------------------------------------------------------
    // LLM verdict: normal -- override only with very strong heuristics
    // ------------------------------------------------------------------
    if (llm_label == "normal") {
        if (hs.imports == 0) {
            bool has_upx_in_normal = false;
            for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {
                std::string ln = lower(string_lines[i]);
                if (ln.find("upx") != std::string::npos) { has_upx_in_normal = true; break; }
            }
            if (!has_upx_in_normal && hs.sections > 0 && hs.sections <= 3 && hs.strings >= 0 && hs.strings < 5)
                has_upx_in_normal = true;

            if (has_upx_in_normal) {
                if (hs.strong >= 1 || hs.score >= 10) return "ransomware";
                if (hs.score >= 8) return "ransomware";
                if (hs.score >= 4) return "unknown";
                if (hs.score >= 1) return "normal";
                if (hs.sections == 0 && hs.strings == 0) return "unknown";
                return "normal";
            } else {
                if (hs.strong >= 1 || hs.score >= 8) return "ransomware";
                if (hs.score >= 4) return "ransomware";
                if (hs.sections == 0 && hs.strings == 0) return "unknown";
                return "unknown";
            }
        }
        if (hs.strong >= 1) return "ransomware";
        if (hs.c && hs.f && hs.score >= 10) return "ransomware";
        if (hs.f && !hs.c && hs.packed_like && hs.score >= 8) return "ransomware";
        if (hs.imports <= 3 && hs.packed_like && hs.score >= 8) return "ransomware";
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) return "ransomware";
        if (hs.dyn_load && hs.packed_like && hs.f && hs.score >= 10) return "ransomware";
        if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        if (hs.dyn_load && hs.packed_like && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        if (hs.dyn_load && hs.imports <= 10 && hs.f && hs.score >= 10) return "ransomware";
        if (hs.dyn_load && hs.imports <= 7 && hs.score >= 6) return "ransomware";
        if (hs.dyn_load && hs.strong >= 1 && hs.score >= 10) return "ransomware";
        // Many imports + no packing/fileio/signals: legitimate binary.
        if (hs.dyn_load && hs.imports > 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 8)
            return "normal";
        if (hs.dyn_load && hs.imports >= 8 && hs.imports <= 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 6)
            return "normal";
        return "normal";
    }

    // ------------------------------------------------------------------
    // LLM verdict: unknown -- resolve using heuristics
    // ------------------------------------------------------------------
    if (llm_label == "unknown") {
        std::string lower_path = lower(path);
        size_t last_dot = lower_path.find_last_of('.');
        std::string ext = (last_dot != std::string::npos && last_dot < lower_path.size() - 1)
            ? lower_path.substr(last_dot) : "";
        bool code_file = (ext == ".py"  || ext == ".cpp" || ext == ".c"    || ext == ".h"   ||
                          ext == ".hpp" || ext == ".java"|| ext == ".js"   || ext == ".ts"  ||
                          ext == ".go"  || ext == ".rs"  || ext == ".rb"   || ext == ".php" ||
                          ext == ".cs"  || ext == ".kt"  || ext == ".swift");

        if (hs.strong >= 1) return "ransomware";
        if (hs.score >= 10) return "ransomware";
        if (hs.c && hs.f && hs.score >= 5) return "ransomware";
        if (hs.f && !hs.c && hs.packed_like && hs.score >= 6) return "ransomware";
        if (hs.imports <= 3 && hs.packed_like && hs.score >= 7) return "ransomware";
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) return "ransomware";
        if (hs.packed_like && hs.imports == 0 && hs.strings >= 150 && hs.score >= 8) return "ransomware";

        // Dynamic loading + very few imports: typical packed ransomware pattern.
        if (hs.dyn_load && hs.imports <= 7) {
            if (hs.strong >= 1) return "ransomware";
            if (hs.score >= 6) return "ransomware";
            if (hs.score >= 4) return "ransomware";
            if (hs.score >= 3) return "unknown";
        }
        // Dynamic loading + few imports (8-10).
        if (hs.dyn_load && hs.imports <= 10 && hs.imports > 7) {
            if (hs.strong >= 1) return "ransomware";
            if (hs.packed_like && hs.score >= 10) return "ransomware";
            if (hs.f && hs.score >= 10) return "ransomware";
            if (hs.susp_api && hs.score >= 10) return "ransomware";
            if (hs.packed_like && hs.f && hs.score >= 8) return "ransomware";
            if (hs.packed_like && hs.susp_api && hs.score >= 8) return "ransomware";
            if (hs.score >= 12) return "ransomware";
            if (hs.score >= 8) return "ransomware";
        }
        // Second pass: catches score == 2 case for very-few-import binaries.
        if (hs.dyn_load && hs.imports <= 7) {
            if (hs.strong >= 1) return "ransomware";
            if (hs.score >= 6) return "ransomware";
            if (hs.score >= 4) return "ransomware";
            if (hs.score >= 2) return "unknown";
        }
        if (hs.dyn_load && hs.packed_like && hs.strong >= 1) return "ransomware";
        if (hs.dyn_load && hs.packed_like && hs.f && hs.score >= 10) return "ransomware";
        if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 8) return "ransomware";
        if (hs.dyn_load && hs.strong >= 1 && hs.score >= 10) return "ransomware";

        // Zero imports: never normal without strong benign evidence.
        if (hs.imports == 0) {
            bool has_upx_in_unknown2 = false;
            for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {
                std::string ln = lower(string_lines[i]);
                if (ln.find("upx") != std::string::npos) { has_upx_in_unknown2 = true; break; }
            }
            if (has_upx_in_unknown2 && hs.strong == 0 && hs.score < 3) return "normal";
            if (hs.score >= 4) return "ransomware";
            if (hs.score >= 2) return "unknown";
            return "unknown";
        }

        // Benign indicators.
        if (code_file) return "normal";
        if (hs.score == 0 && hs.strong == 0) return "normal";
        if (hs.score < 5 && hs.strong == 0 && !hs.c && !hs.f && !hs.packed_like) return "normal";
        if (llm_score <= 0.2 && hs.score < 3 && hs.strong == 0) return "normal";
        // .NET framework strings indicate a managed binary.
        if (dotnet_norm >= 2 && hs.score <= 5) return "normal";
        if (hs.dyn_load && dotnet_norm >= 2 && hs.strong == 0 && hs.score < 8) return "normal";
        if (hs.dyn_load && !hs.packed_like && hs.strong == 0 && hs.score < 6) return "normal";
        if (hs.dyn_load && hs.imports > 10 && !hs.packed_like && hs.strong == 0 && !hs.f && hs.score < 8) return "normal";
        if (hs.dyn_load && hs.imports > 10 && !hs.f && hs.strong == 0 && hs.score < 8) return "normal";
        if (hs.dyn_load && hs.imports >= 8 && hs.imports <= 10 && !hs.packed_like && !hs.f && hs.strong == 0 && hs.score < 6) return "normal";
        {
            bool has_upx_in_unknown = false;
            for (size_t i = 0; i < string_lines.size() && i < 100; ++i) {
                std::string ln = lower(string_lines[i]);
                if (ln.find("upx") != std::string::npos) { has_upx_in_unknown = true; break; }
            }
            if (has_upx_in_unknown && hs.imports == 0 && hs.strong == 0 && hs.score < 5) return "normal";
        }
        if (!hs.c && !hs.f && hs.score < 5 && !hs.packed_like) return "normal";
        if (!hs.packed_like && hs.score < 5 && hs.strong == 0) return "normal";
        if (hs.score < 6 && hs.strong == 0) return "normal";
        if (hs.packed_like && hs.score >= 5) return "ransomware";
        if (hs.score >= 6) return "ransomware";
        return "normal";
    }

    // Unexpected LLM label (should not occur in practice).
    return "normal";
}


int classify_file(const std::string& path) {
    g_tim.t0 = now_ms();

    // ---- 1) Rizin static analysis ----
    RzOut rz = run_rizin_triplet(path);
    g_tim.t_rizin_end = now_ms();

    // ---- 2) Heuristic feature extraction and scoring ----
    std::vector<std::string> import_names, string_lines;
    Heuristics hs;
    get_basic_meta(rz, hs, import_names, string_lines);
    calc_score(string_lines, hs);

    // .NET normal signals reduce score for managed binaries,
    // but are suppressed when strong ransomware indicators are present.
    int dotnet_norm = count_dotnet_normal_signals(string_lines);
    if (dotnet_norm >= 2 && hs.strong == 0 && hs.score < 5)
        hs.score = std::max(0, hs.score - 5);
    if (hs.dyn_load && dotnet_norm >= 2 && hs.strong == 0 && hs.score < 8)
        hs.score = std::max(0, hs.score - 4);

    std::string meta        = summarize_meta(hs, path);
    std::string hits        = pick_hits_from_strings(string_lines, 64, 160);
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
        if (!hits.empty())
            std::cerr << "[DEBUG] TOP HITS (first 200 chars): " << hits.substr(0, 200) << "\n";
    }

    // ---- 3) Fast-path: deterministic offline verdict when heuristics are decisive ----
    bool fast_path_ransomware = false;
    std::string fast_path_reason;

    // Multiple very strong signals (shadow copy deletion + ransom note/onion).
    if (hs.strong >= 2) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: multiple very strong indicators (shadow copy deletion + ransom note/onion)";
    }
    // Single strong signal combined with high aggregate score.
    else if (hs.strong >= 1 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: strong indicator + high score";
    }
    // Crypto API + file I/O API + at least one strong indicator.
    else if (hs.c && hs.f && hs.strong >= 1) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: crypto + fileio + ransomware indicators";
    }
    // Packed binary + near-empty import table + strong signal (Bianlian-like pattern).
    else if (hs.packed_like && hs.imports <= 3 && hs.strong >= 1 && hs.score >= 7) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: packed/obfuscated + ransomware indicators (Bianlian pattern)";
    }
    // Empty import table + high aggregate score.
    else if (hs.imports == 0 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: empty imports + high score (packed/obfuscated - highly suspicious)";
    }
    // Packed + empty imports + very many strings (Bianlian extraction pattern).
    else if (hs.packed_like && hs.imports == 0 && hs.strings >= 200 && hs.score >= 13) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: packed/obfuscated + empty imports + many strings (Bianlian pattern)";
    }
    // Dynamic loading + packed + strong signal.
    else if (hs.dyn_load && hs.packed_like && hs.strong >= 1 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + ransomware indicators";
    }
    // Dynamic loading + packed + few imports + file I/O.
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.f && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports + file I/O (typical ransomware pattern)";
    }
    // Dynamic loading + packed + few imports + suspicious API.
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.susp_api && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports + suspicious API (VirtualProtect/RegGetValue/ShellExecute)";
    }
    // Dynamic loading + packed + few imports.
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 10 && hs.score >= 10) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + few imports (suspicious pattern)";
    }
    // Dynamic loading + 8-10 imports + suspicious API.
    else if (hs.dyn_load && hs.imports <= 10 && hs.imports > 7 && hs.susp_api && hs.score >= 8) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + few imports + suspicious API (VirtualProtect/RegGetValue/ShellExecute)";
    }
    // Dynamic loading + packed + very few imports (<=7).
    else if (hs.dyn_load && hs.packed_like && hs.imports <= 7 && hs.score >= 8) {
        fast_path_ransomware = true;
        fast_path_reason = "offline: dynamic loading + packed + very few imports (highly suspicious)";
    }
    // Very high aggregate score with at least one strong indicator.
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

    // ---- 4) Gemini AI inference ----
    if (!g_quiet) std::cerr << "[INFO] Gemini AI analysis in progress...\n";

    std::string model = getenv_str("GEMINI_MODEL");
    if (model.empty()) model = "gemini-2.5-flash-lite";
    std::string prompt = make_llm_prompt(meta, hits, imports_txt, strings_txt);

    if (g_debug) {
        std::cerr << "\n[DEBUG] ========== Data sent to Gemini LLM ==========\n";
        std::cerr << "[DEBUG] Prompt length: " << prompt.size() << " bytes\n";
        std::cerr << "[DEBUG] Prompt content:\n" << prompt << "\n";
        std::cerr << "[DEBUG] ================================================\n\n";
    }

    dbgln("[DEBUG] calling LLM...");
    std::string body1 = build_body_json(prompt, LLM_MAXTOK);

    if (g_debug) {
        std::cerr << "[DEBUG] JSON request body length: " << body1.size() << " bytes\n";
        std::cerr << "[DEBUG] JSON request body (first 2000 chars):\n"
                  << body1.substr(0, std::min(body1.size(), size_t(2000))) << "\n";
        if (body1.size() > 2000)
            std::cerr << "[DEBUG] ... (remaining " << (body1.size() - 2000) << " bytes omitted)\n";
        std::cerr << "[DEBUG] ================================================\n\n";
    }

    g_tim.llm_called = true;
    ULONGLONG t_llm_start = now_ms();
    std::string resp1 = call_gemini(model, body1, LLM_TIMEOUT_MS);
    g_tim.t_llm_end = now_ms();

    auto d = parse_llm_decision_from_resp(resp1);
    g_tim.llm_ok = !d.label.empty();

    if (g_debug && !d.label.empty())
        std::cerr << "[DEBUG] Gemini AI: " << d.label << " (score=" << d.score << ")\n";

    // ---- LLM failure: conservative offline fallback ----
    if (!g_tim.llm_ok) {
        if (!resp1.empty() && !g_quiet) {
            std::cerr << "[WARN] Gemini API response parse failed (length: " << resp1.size() << " bytes)\n";
            if (resp1.size() < 500) std::cerr << "[WARN] Response: " << resp1 << "\n";
        } else if (resp1.empty() && !g_quiet) {
            std::cerr << "[WARN] Gemini API response is empty.\n";
        }

        std::string label;
        if (hs.strong >= 2 || (hs.strong >= 1 && hs.score >= 15))
            label = "ransomware";
        else if (hs.strong >= 1 || hs.score >= 10)
            label = "ransomware";
        else if (dotnet_norm >= 2 && hs.score <= 5)
            label = "normal";
        else if (hs.strong == 0 && !hs.c && hs.score < 5)
            label = "normal";
        else if (!hs.packed_like && hs.score < 5)
            label = "normal";
        else if (hs.score >= 6)
            label = "ransomware";
        else
            label = "normal";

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

    // ---- 5) Final verdict via heuristic tie-break ----
    std::string label = final_tie_break(d.label, d.score, hs, path, dotnet_norm, string_lines);
    double score      = d.score;
    std::string why   = d.why;

    bool overridden = (label != d.label);
    if (g_debug && overridden)
        std::cerr << "[DEBUG] Label override: " << d.label << " -> " << label << "\n";

    // Adjust confidence score and explanation based on final verdict.
    if (label == "ransomware") {
        double h_conf = heuristics_confidence(hs);
        if (h_conf > score) score = h_conf;
        if (overridden || why.empty()) {
            if (hs.strong >= 2 || hs.score >= 12)
                why = "Strong heuristics: shadow copy deletion, ransom note, or crypto+file I/O detected";
            else if (hs.strong >= 1 || hs.score >= 6)
                why = "Heuristics: packed binary with dynamic loading and suspicious APIs typical of ransomware";
            else
                why = "Heuristics suggest ransomware despite weak indicators";
        }
    } else if (label == "normal" && why.empty()) {
        why = "Gemini AI detected normal file";
    } else if (why.empty()) {
        why = "insufficient evidence";
    }

    if (g_debug)
        std::cerr << "[DEBUG] Final decision: label=" << label << ", score=" << score
            << ", heuristics_score=" << hs.score << ", heuristics_strong=" << hs.strong << "\n";

    if (!g_quiet) {
        std::ostringstream oss;
        oss << "{\"label\":\"" << label << "\",\"score\":" << score
            << ",\"why\":\"" << json_escape(why) << "\"}\n";
        std::cout << oss.str();
    }

    std::cerr << "[METRICS] total_ms=" << (g_tim.t_llm_end - g_tim.t0)
        << ", rizin_ms=" << (g_tim.t_rizin_end - g_tim.t0)
        << ", heur_ms=" << (g_tim.t_heur_end - g_tim.t_rizin_end)
        << ", llm_called=1, llm_ms=" << (g_tim.t_llm_end - t_llm_start)
        << ", label=" << label << ", score=" << score << "\n";

    if (label == "ransomware") return 1;
    if (label == "unknown")    return 2;
    return 0;
}
