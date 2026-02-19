#pragma once

/*
 * inject.h — DLL injection into monitored processes.
 *
 * Inject64 targets 64-bit processes via CreateRemoteThread with a
 * NtCreateThreadEx fallback. Inject32 delegates to Injector32.exe
 * because a 64-bit host process cannot directly create remote threads
 * in 32-bit targets (Wow64 address-space constraint).
 */

#include <windows.h>

bool Inject64(DWORD pid, const std::wstring& dllPath);
bool Inject32(DWORD pid);
