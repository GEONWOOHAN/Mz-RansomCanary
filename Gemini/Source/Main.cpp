// Main.cpp
// Entry point for ransomware classification system.
//
// Build (MSVC):
//   cl /EHsc /std:c++17 /DUNICODE /D_UNICODE
//      Main.cpp Heuristics.cpp GeminiClient.cpp Classifier.cpp
//      /Fe:GEMINI.exe winhttp.lib
//
// Environment variables:
//   GOOGLE_API_KEY or GEMINI_API_KEY  (required)
//   GEMINI_MODEL                      (optional, default: gemini-2.5-flash-lite)
//
// Exit codes: 1 = ransomware, 2 = unknown, 0 = normal

#include "Classifier.hpp"

int main(int argc, char** argv) {
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) args.push_back(argv[i]);
    if (args.empty()) {
        std::cerr << "Usage: GEMINI.exe [--debug] [--quiet] <target_file>\n";
        return 2;
    }

    std::string path;
    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        if (a == "--debug")      g_debug = true;
        else if (a == "--quiet") g_quiet = true;
        else                     path = a;
    }

    if (path.empty()) {
        std::cerr << "[!] target file missing\n";
        return 2;
    }
    return classify_file(path);
}
