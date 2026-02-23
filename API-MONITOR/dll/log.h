#pragma once

/*
 * log.h  JSON logging interface for the hook DLL.
 * Captures per-API cryptographic event records to C:\Windows\Temp\mz\<pid>.json.
 */

#include "json.h"
#include <functional>
#include <string>
#include <wincrypt.h>
#include <windows.h>

// Global log state — defined in log.cpp
extern std::string g_logFilePath;
extern std::string g_processName;
extern DWORD g_processId;
extern bool g_logInitialized;
extern bool g_IsCanaryMonitor;
extern CRITICAL_SECTION g_cs;

void InitializeLogFile();
void LogHookStatus(const std::string &level, const std::string &message);
void LogSimpleMessage(const std::string &message);
void LogHookTrace(const char *apiName,
                  const std::function<void(JsonBuilder &)> &fn);

// Per-API structured log functions
void LogCryptGenRandomCall(DWORD pid, const std::string &proc, DWORD len,
                           BYTE *buf);
void LogBCryptGenRandomCall(DWORD pid, const std::string &proc, ULONG len,
                            PUCHAR buf);
void LogCryptSetKeyParamCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                             DWORD param, const BYTE *data, DWORD flags);
void LogCryptGetKeyParamCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                             DWORD param, const BYTE *data, DWORD cbData,
                             DWORD flags, BOOL result, DWORD lastErr,
                             DWORD requestedLen);
void LogCryptExportKeyCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                           DWORD blobType, const BYTE *data, DWORD len);
void LogCryptImportKeyCall(DWORD pid, const std::string &proc, const BYTE *data,
                           DWORD len, DWORD flags);
