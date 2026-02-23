/*
 * hooks.cpp  IAT hooks for CryptGenRandom, BCryptGenRandom, and CryptKey* APIs
 * via Microsoft Detours; logs invocations transparently.
 */

#include "hooks.h"
#include "log.h"
#include <detours/detours.h>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "detours.lib")
#pragma comment(lib, "bcrypt.lib")

// ── Original function pointers ────────────────────────────────────────────

BOOL(WINAPI *OriginalCryptGenRandom)(HCRYPTPROV, DWORD, BYTE *) = NULL;
NTSTATUS(WINAPI *OriginalBCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG,
                                          ULONG) = NULL;
BOOL(WINAPI *OriginalCryptSetKeyParam)(HCRYPTKEY, DWORD, const BYTE *,
                                       DWORD) = NULL;
BOOL(WINAPI *OriginalCryptGetKeyParam)(HCRYPTKEY, DWORD, BYTE *, DWORD *,
                                       DWORD) = NULL;
BOOL(WINAPI *OriginalCryptExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE *,
                                     DWORD *) = NULL;
BOOL(WINAPI *OriginalCryptImportKey)(HCRYPTPROV, const BYTE *, DWORD, HCRYPTKEY,
                                     DWORD, HCRYPTKEY *) = NULL;

bool g_hooked_CryptGenRandom = false;
bool g_hooked_BCryptGenRandom = false;
bool g_hooked_CryptKeyApis = false;
bool g_called_CryptGenRandom = false;
bool g_called_BCryptGenRandom = false;
bool g_called_CryptKeyApis = false;

// ── Helper: get short process name ───────────────────────────────────────

static std::string GetShortProcName() {
  char buf[MAX_PATH]{};
  DWORD sz = MAX_PATH;
  if (!QueryFullProcessImageNameA(GetCurrentProcess(), 0, buf, &sz))
    return "UNKNOWN_PROCESS";
  std::string full = buf;
  size_t p = full.find_last_of('\\');
  return (p != std::string::npos) ? full.substr(p + 1) : full;
}

// ── Hooked functions ──────────────────────────────────────────────────────

NTSTATUS WINAPI HookedBCryptGenRandom(BCRYPT_ALG_HANDLE hAlg, PUCHAR pb,
                                      ULONG cb, ULONG flags) {
  g_called_BCryptGenRandom = true;
#ifdef _DEBUG
  {
    char d[128]{};
    sprintf_s(d, "[DEBUG] BCryptGenRandom: %lu bytes\n", (unsigned long)cb);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalBCryptGenRandom) {
    LogHookStatus("ERROR", "OriginalBCryptGenRandom is NULL");
    return (NTSTATUS)0xC000000D;
  }
  NTSTATUS r = OriginalBCryptGenRandom(hAlg, pb, cb, flags);
#ifdef _DEBUG
  {
    char d[128]{};
    sprintf_s(d, "[DEBUG] BCryptGenRandom result: %s\n",
              BCRYPT_SUCCESS(r) ? "SUCCESS" : "FAILED");
    OutputDebugStringA(d);
  }
#endif
  if (g_hooked_BCryptGenRandom)
    LogBCryptGenRandomCall(GetCurrentProcessId(), GetShortProcName(), cb, pb);
  return r;
}

BOOL WINAPI HookedCryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pb) {
  g_called_CryptGenRandom = true;
#ifdef _DEBUG
  {
    char d[128]{};
    sprintf_s(d, "[DEBUG] CryptGenRandom: %lu bytes\n", (unsigned long)dwLen);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalCryptGenRandom) {
    LogHookStatus("ERROR", "OriginalCryptGenRandom is NULL");
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
  }
  BOOL r = OriginalCryptGenRandom(hProv, dwLen, pb);
#ifdef _DEBUG
  {
    char d[128]{};
    sprintf_s(d, "[DEBUG] CryptGenRandom result: %s\n",
              r ? "SUCCESS" : "FAILED");
    OutputDebugStringA(d);
  }
#endif
  if (g_hooked_CryptGenRandom)
    LogCryptGenRandomCall(GetCurrentProcessId(), GetShortProcName(), dwLen, pb);
  return r;
}

BOOL WINAPI HookedCryptSetKeyParam(HCRYPTKEY hKey, DWORD dwParam,
                                   const BYTE *pb, DWORD flags) {
  g_called_CryptKeyApis = true;
#ifdef _DEBUG
  {
    char d[160]{};
    sprintf_s(d, "[DEBUG] CryptSetKeyParam: dwParam=%lu\n",
              (unsigned long)dwParam);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalCryptSetKeyParam) {
    LogHookStatus("ERROR", "OriginalCryptSetKeyParam is NULL");
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
  }
  BOOL r = OriginalCryptSetKeyParam(hKey, dwParam, pb, flags);
  DWORD err = GetLastError();
#ifdef _DEBUG
  {
    char d[160]{};
    sprintf_s(d, "[DEBUG] CryptSetKeyParam result: %s\n",
              r ? "SUCCESS" : "FAILED");
    OutputDebugStringA(d);
  }
#endif
  if (g_hooked_CryptKeyApis)
    LogCryptSetKeyParamCall(GetCurrentProcessId(), GetShortProcName(), hKey,
                            dwParam, pb, flags);
  SetLastError(err);
  return r;
}

BOOL WINAPI HookedCryptGetKeyParam(HCRYPTKEY hKey, DWORD dwParam, BYTE *pb,
                                   DWORD *pdwLen, DWORD flags) {
  g_called_CryptKeyApis = true;
  DWORD reqLen = pdwLen ? *pdwLen : 0;
#ifdef _DEBUG
  {
    char d[200]{};
    sprintf_s(d, "[DEBUG] CryptGetKeyParam: dwParam=%lu req=%lu\n",
              (unsigned long)dwParam, (unsigned long)reqLen);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalCryptGetKeyParam) {
    LogHookStatus("ERROR", "OriginalCryptGetKeyParam is NULL");
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
  }
  BOOL r = OriginalCryptGetKeyParam(hKey, dwParam, pb, pdwLen, flags);
  DWORD err = GetLastError();
  DWORD retLen = pdwLen ? *pdwLen : reqLen;
  if (g_called_CryptKeyApis)
    LogCryptGetKeyParamCall(GetCurrentProcessId(), GetShortProcName(), hKey,
                            dwParam, pb, retLen, flags, r, err, reqLen);
  SetLastError(err);
  return r;
}

BOOL WINAPI HookedCryptExportKey(HCRYPTKEY hKey, HCRYPTKEY hExpKey,
                                 DWORD blobType, DWORD flags, BYTE *pb,
                                 DWORD *pdwLen) {
  g_called_CryptKeyApis = true;
  DWORD oldLen = pdwLen ? *pdwLen : 0;
#ifdef _DEBUG
  {
    char d[160]{};
    sprintf_s(d, "[DEBUG] CryptExportKey: blobType=%lu\n",
              (unsigned long)blobType);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalCryptExportKey) {
    LogHookStatus("ERROR", "OriginalCryptExportKey is NULL");
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
  }
  BOOL r = OriginalCryptExportKey(hKey, hExpKey, blobType, flags, pb, pdwLen);
  DWORD err = GetLastError();
  DWORD newLen = pdwLen ? *pdwLen : 0;
  LogHookTrace("CryptExportKey", [&](JsonBuilder &ev) {
    ev.addString("buffer_state", pb ? "NOTNULL" : "NULL");
    ev.addNumber("old_length", oldLen);
    ev.addNumber("new_length", newLen);
    ev.addString("result", r ? "SUCCESS" : "FAILED");
    ev.addNumber("error_code", err);
  });
  if (g_called_CryptKeyApis && pb && pdwLen && newLen > 0)
    LogCryptExportKeyCall(GetCurrentProcessId(), GetShortProcName(), hKey,
                          blobType, pb, newLen);
  SetLastError(err);
  return r;
}

BOOL WINAPI HookedCryptImportKey(HCRYPTPROV hProv, const BYTE *pb, DWORD dwLen,
                                 HCRYPTKEY hPub, DWORD flags,
                                 HCRYPTKEY *phKey) {
  g_called_CryptKeyApis = true;
#ifdef _DEBUG
  {
    char d[180]{};
    sprintf_s(d, "[DEBUG] CryptImportKey: dwLen=%lu\n", (unsigned long)dwLen);
    OutputDebugStringA(d);
  }
#endif
  if (!OriginalCryptImportKey) {
    LogHookStatus("ERROR", "OriginalCryptImportKey is NULL");
    SetLastError(ERROR_PROC_NOT_FOUND);
    return FALSE;
  }
  BOOL r = OriginalCryptImportKey(hProv, pb, dwLen, hPub, flags, phKey);
  DWORD err = GetLastError();
  LogHookTrace("CryptImportKey", [&](JsonBuilder &ev) {
    ev.addNumber("data_length", dwLen);
    ev.addString("result", r ? "SUCCESS" : "FAILED");
    ev.addNumber("error_code", err);
  });
  if (g_called_CryptKeyApis && pb && dwLen > 0)
    LogCryptImportKeyCall(GetCurrentProcessId(), GetShortProcName(), pb, dwLen,
                          flags);
  SetLastError(err);
  return r;
}

// ── HookProc (reserved — not active in current implementation) ───────────
// Injection is performed via CreateRemoteThread / NtCreateThreadEx.
// Retained as a stub for forward compatibility with SetWindowsHookEx callers.

LRESULT CALLBACK HookProc(int nCode, WPARAM wParam, LPARAM lParam) {
  return CallNextHookEx(NULL, nCode, wParam, lParam);
}

// ── Install / Uninstall ───────────────────────────────────────────────────

void InstallHooks() {
  DetourRestoreAfterWith();
  if (DetourTransactionBegin() != NO_ERROR) {
    LogHookStatus("ERROR", "DetourTransactionBegin failed");
    return;
  }
  DetourUpdateThread(GetCurrentThread());

  HMODULE hAdv = GetModuleHandleA("advapi32.dll");
  if (hAdv) {
    OriginalCryptGenRandom = (decltype(OriginalCryptGenRandom))GetProcAddress(
        hAdv, "CryptGenRandom");
    OriginalCryptSetKeyParam =
        (decltype(OriginalCryptSetKeyParam))GetProcAddress(hAdv,
                                                           "CryptSetKeyParam");
    OriginalCryptGetKeyParam =
        (decltype(OriginalCryptGetKeyParam))GetProcAddress(hAdv,
                                                           "CryptGetKeyParam");
    OriginalCryptExportKey = (decltype(OriginalCryptExportKey))GetProcAddress(
        hAdv, "CryptExportKey");
    OriginalCryptImportKey = (decltype(OriginalCryptImportKey))GetProcAddress(
        hAdv, "CryptImportKey");

    if (OriginalCryptGenRandom &&
        DetourAttach(&(PVOID &)OriginalCryptGenRandom, HookedCryptGenRandom) ==
            NO_ERROR)
      g_hooked_CryptGenRandom = true;

    bool keyOk = false;
    if (OriginalCryptSetKeyParam &&
        DetourAttach(&(PVOID &)OriginalCryptSetKeyParam,
                     HookedCryptSetKeyParam) == NO_ERROR)
      keyOk = true;
    if (OriginalCryptGetKeyParam &&
        DetourAttach(&(PVOID &)OriginalCryptGetKeyParam,
                     HookedCryptGetKeyParam) == NO_ERROR)
      keyOk = true;
    if (OriginalCryptExportKey &&
        DetourAttach(&(PVOID &)OriginalCryptExportKey, HookedCryptExportKey) ==
            NO_ERROR)
      keyOk = true;
    if (OriginalCryptImportKey &&
        DetourAttach(&(PVOID &)OriginalCryptImportKey, HookedCryptImportKey) ==
            NO_ERROR)
      keyOk = true;
    if (keyOk)
      g_hooked_CryptKeyApis = true;
  }

  HMODULE hBcrypt = GetModuleHandleA("bcrypt.dll");
  if (hBcrypt) {
    OriginalBCryptGenRandom = (decltype(OriginalBCryptGenRandom))GetProcAddress(
        hBcrypt, "BCryptGenRandom");
    if (OriginalBCryptGenRandom &&
        DetourAttach(&(PVOID &)OriginalBCryptGenRandom,
                     HookedBCryptGenRandom) == NO_ERROR)
      g_hooked_BCryptGenRandom = true;
  }

  if (DetourTransactionCommit() != NO_ERROR)
    LogHookStatus("ERROR", "DetourTransactionCommit failed");
  else
    LogHookStatus("INFO", "Hooks installed");
}

void UninstallHooks() {
  DetourTransactionBegin();
  DetourUpdateThread(GetCurrentThread());
  if (OriginalCryptGenRandom)
    DetourDetach(&(PVOID &)OriginalCryptGenRandom, HookedCryptGenRandom);
  if (OriginalCryptSetKeyParam)
    DetourDetach(&(PVOID &)OriginalCryptSetKeyParam, HookedCryptSetKeyParam);
  if (OriginalCryptGetKeyParam)
    DetourDetach(&(PVOID &)OriginalCryptGetKeyParam, HookedCryptGetKeyParam);
  if (OriginalCryptExportKey)
    DetourDetach(&(PVOID &)OriginalCryptExportKey, HookedCryptExportKey);
  if (OriginalCryptImportKey)
    DetourDetach(&(PVOID &)OriginalCryptImportKey, HookedCryptImportKey);
  if (OriginalBCryptGenRandom)
    DetourDetach(&(PVOID &)OriginalBCryptGenRandom, HookedBCryptGenRandom);
  DetourTransactionCommit();
}
