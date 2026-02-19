#pragma once

/*
 * hooks.h — Detours-based API hook declarations for the hook DLL.
 */

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>

// Original function pointers (restored on DLL_PROCESS_DETACH)
extern BOOL     (WINAPI* OriginalCryptGenRandom)(HCRYPTPROV, DWORD, BYTE*);
extern NTSTATUS (WINAPI* OriginalBCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
extern BOOL     (WINAPI* OriginalCryptSetKeyParam)(HCRYPTKEY, DWORD, const BYTE*, DWORD);
extern BOOL     (WINAPI* OriginalCryptGetKeyParam)(HCRYPTKEY, DWORD, BYTE*, DWORD*, DWORD);
extern BOOL     (WINAPI* OriginalCryptExportKey)(HCRYPTKEY, HCRYPTKEY, DWORD, DWORD, BYTE*, DWORD*);
extern BOOL     (WINAPI* OriginalCryptImportKey)(HCRYPTPROV, const BYTE*, DWORD, HCRYPTKEY, DWORD, HCRYPTKEY*);

// Hook installation state flags
extern bool g_hooked_CryptGenRandom;
extern bool g_hooked_BCryptGenRandom;
extern bool g_hooked_CryptKeyApis;
extern bool g_called_CryptGenRandom;
extern bool g_called_BCryptGenRandom;
extern bool g_called_CryptKeyApis;

void InstallHooks();
void UninstallHooks();

// Reserved for SetWindowsHookEx injection transport (not active in current implementation;
// injection is performed via CreateRemoteThread / NtCreateThreadEx).
// Retained as a DLL export stub for forward compatibility.
LRESULT CALLBACK HookProc(int nCode, WPARAM wParam, LPARAM lParam);
