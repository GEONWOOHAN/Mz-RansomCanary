# GeminiAnalyzer

> Part of the **Mz-RansomCanary** project — a PE binary ransomware classifier that combines Google Gemini AI with static heuristic analysis.

---

## Overview

`GEMINI.exe` is a Windows command-line tool that analyzes a target PE binary and classifies it as **ransomware**, **normal**, or **unknown**.

The classification pipeline runs in two stages:

1. **Static Heuristic Analysis** — invokes [rizin](https://rizin.re/) to extract the import table, PE sections, and strings, then computes a weighted suspicion score.
2. **Gemini AI Inference** — when heuristics are inconclusive, calls the Google Gemini API for a verdict. The result is validated against heuristics (tie-break) to suppress false positives.

```
┌────────────────────────────────────────────────────────────┐
│                      classify_file()                       │
│                                                            │
│  1. rizin static analysis (imports / sections / strings)   │
│       ↓                                                    │
│  2. Heuristic scoring (score, strong, crypto, fileio …)    │
│       ↓                                                    │
│  3. Fast-path: return immediately if score is decisive     │
│       ↓                                                    │
│  4. Gemini AI call (WinHTTP → generativelanguage API)      │
│       ↓                                                    │
│  5. Tie-break: reconcile LLM verdict with heuristics       │
│       ↓                                                    │
│  Result JSON → stdout  /  METRICS → stderr                 │
└────────────────────────────────────────────────────────────┘
```

---

## Requirements

| Item | Details |
|------|---------|
| OS | Windows 10/11 (x64) |
| Compiler | MSVC (Visual Studio 2019+) or CMake 3.16+ with MSVC |
| Runtime dependency | [rizin](https://github.com/rizinorg/rizin) — `rizin.exe` must be on `PATH` |
| API key | Google Gemini API key |
| Network | HTTPS access to `generativelanguage.googleapis.com` |

---

## Build

### CMake (recommended)

```bat
cmake -S . -B build -G "Visual Studio 17 2022" -A x64
cmake --build build --config Release
```

Output: `build/Release/GEMINI.exe`

### MSVC (manual)

```bat
cl /EHsc /std:c++17 /DUNICODE /D_UNICODE /DNOMINMAX ^
   Source/Main.cpp Source/Heuristics.cpp ^
   Source/GeminiClient.cpp Source/Classifier.cpp ^
   /I Include /Fe:GEMINI.exe winhttp.lib
```

---

## Environment Variables

```bat
:: Required (either one)
set GEMINI_API_KEY=your_api_key_here
:: or
set GOOGLE_API_KEY=your_api_key_here

:: Optional (default: gemini-2.5-flash-lite)
set GEMINI_MODEL=gemini-2.5-flash-lite
```

---

## Usage

```
GEMINI.exe [--debug] [--quiet] <target_file>
```

### Options

| Option | Description |
|--------|-------------|
| `--debug` | Print detailed analysis info (heuristic scores, LLM prompt, etc.) to stderr |
| `--quiet` | Suppress JSON output to stdout; rely on exit code only |

### Examples

```bat
GEMINI.exe suspicious.exe
GEMINI.exe --debug malware_sample.exe
GEMINI.exe --quiet target.exe && echo "Clean" || echo "Ransomware or Unknown"
```

---

## Output

### stdout — JSON result

```json
{"label":"ransomware","score":0.95,"why":"Shadow copy deletion + ransom note detected"}
```

| Field | Type | Description |
|-------|------|-------------|
| `label` | string | `ransomware` \| `normal` \| `unknown` |
| `score` | float (0–1) | Confidence score |
| `why` | string | Reason for the verdict (max 120 chars) |

### stderr — Performance metrics

```
[METRICS] total_ms=1240, rizin_ms=800, heur_ms=12, llm_called=1, llm_ms=420, label=ransomware, score=0.95
```

### Exit codes

| Code | Meaning |
|------|---------|
| `0` | Normal |
| `1` | Ransomware |
| `2` | Unknown |

---

## Detection Logic

### Heuristic Signals

| Signal | Description |
|--------|-------------|
| **Crypto API** | `CryptXxx`, `BCrypt`, AES, RSA, ChaCha imports |
| **File I/O API** | `CreateFile`, `WriteFile`, `FindFirstFile`, etc. |
| **Dynamic Loading** | `LoadLibrary` + `GetProcAddress` pair |
| **Suspicious API** | `VirtualProtect`, `RegGetValue`, `ShellExecute`, etc. |
| **Packed/Obfuscated** | Very few imports or abnormal import-to-string ratios |
| **Strong Indicators** | Volume shadow copy deletion, ransom note strings, `.onion` addresses |

### Fast-path (LLM skipped)

The file is immediately classified as `ransomware` without calling the Gemini API when:

- 2+ strong indicators (e.g., shadow copy deletion + ransom note)
- 1 strong indicator + total score ≥ 10
- Crypto API + File I/O API + any strong indicator
- Packed binary with empty import table + high score
- On LLM timeout: heuristic-only fallback applies

### Tie-break

When the LLM returns `ransomware` with a low confidence score (≤ 0.3) and weak heuristics, the verdict is suppressed to reduce false positives.  
When the LLM returns `normal` or `unknown`, strong heuristic signals can promote the verdict to `ransomware`.

---

## Project Structure

```
Gemini/
├── CMakeLists.txt          # Build configuration
├── Include/
│   ├── Common.hpp          # Shared utilities, global flags, timing
│   ├── Heuristics.hpp      # Static analysis structs and function declarations
│   ├── GeminiClient.hpp    # Gemini API client declarations
│   └── Classifier.hpp      # Classification pipeline entry point
└── Source/
    ├── Main.cpp            # Entry point — argument parsing
    ├── Heuristics.cpp      # rizin invocation, feature extraction, scoring
    ├── GeminiClient.cpp    # WinHTTP-based Gemini API communication
    └── Classifier.cpp      # Full classification pipeline and tie-break logic
```

---

## Notes

- If `rizin.exe` is not on `PATH`, the static analysis step is skipped and the LLM verdict alone is used.
- If no API key is set, the tool falls back to offline heuristic-only classification.
- This tool is **Windows-only** (uses `WinHTTP`, `GetTickCount64`, and other Win32 APIs).
- Intended for research and security analysis purposes only.
