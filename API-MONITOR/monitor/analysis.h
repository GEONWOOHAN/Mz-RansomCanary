#pragma once

/*
 * analysis.h  Behavioral analysis interface for candidate ransomware processes.
 *
 * Provides executable staging (CopyProcessExecutableToMZ), static analysis
 * dispatch (RunGeminiAnalysis), and hash reputation lookup (QueryHashLookupAPI)
 * via the CIRCL hashlookup.circl.lu service.
 */

#include <string>
#include <windows.h>

struct GeminiResult {
  int exit_code = -1;
  std::string stdout_text;
  DWORD elapsed_ms = 0;
};

struct HashLookupResult {
  bool found = false;
  std::string filename, filesize, productname, md5, sha1, errorMsg;
  long long elapsed_ns = 0;
};

bool CopyProcessExecutableToMZ(DWORD pid, const std::string &procNameA,
                               std::wstring &outCopyPath);
void DeleteCopyAndHookFiles(const std::wstring &copyPath);
GeminiResult RunGeminiAnalysis(const std::wstring &geminiExePath,
                               const std::wstring &targetFilePath,
                               DWORD timeout_ms);
void AppendGeminiResultToJson(const std::wstring &copyPath,
                              const std::string &label,
                              const std::string &score, DWORD elapsed_ms);
HashLookupResult QueryHashLookupAPI(const std::string &sha256_hex);
std::string ExtractJsonFieldSimple(const std::string &s,
                                   const std::string &key);
