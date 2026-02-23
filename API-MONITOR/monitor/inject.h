#pragma once

/*
 * inject.h  DLL injection interface for the monitor.
 *
 * Inject64 uses CreateRemoteThread (with NtCreateThreadEx fallback) to load
 * the hook DLL into 64-bit target processes. Inject32 delegates to
 * Injector32.exe because a 64-bit host cannot directly create remote threads in
 * 32-bit targets due to the WOW64 address-space boundary.
 */

#include <string>
#include <windows.h>

bool Inject64(DWORD pid, const std::wstring &dllPath);
bool Inject32(DWORD pid);
