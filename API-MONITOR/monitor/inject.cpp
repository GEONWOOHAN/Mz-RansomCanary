/*
 * inject.cpp — DLL injection for 64-bit and 32-bit target processes.
 */

#include "inject.h"
#include "../shared/utils.h"
#include "logger.h"
#include <string>
#include <winternl.h>

constexpr int kInjectRetry = 1;
constexpr DWORD kRemoteThreadWaitMs = 15000;
constexpr DWORD kHelperWaitMs = 20000;
constexpr DWORD kRetryBackoffMs = 200;

static bool IsProcessRunning(DWORD pid) {
  HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
  if (!h)
    return false;
  DWORD r = WaitForSingleObject(h, 0);
  CloseHandle(h);
  return r == WAIT_TIMEOUT;
}

// ── 64-bit injection ──

static bool Inject64Once(DWORD pid, const std::wstring &dll, DWORD &lastErr,
                         DWORD &remoteRet) {
  lastErr = 0;
  remoteRet = 0;
  HANDLE hp =
      OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                      PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION |
                      PROCESS_VM_WRITE | PROCESS_VM_READ,
                  FALSE, pid);
  if (!hp) {
    lastErr = GetLastError();
    return false;
  }
  SIZE_T bytes = (dll.size() + 1) * sizeof(wchar_t);
  LPVOID mem = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE,
                              PAGE_READWRITE);
  if (!mem) {
    lastErr = GetLastError();
    CloseHandle(hp);
    return false;
  }
  SIZE_T wr = 0;
  if (!WriteProcessMemory(hp, mem, dll.c_str(), bytes, &wr) || wr != bytes) {
    lastErr = GetLastError();
    VirtualFreeEx(hp, mem, 0, MEM_RELEASE);
    CloseHandle(hp);
    return false;
  }
  HMODULE k = GetModuleHandleW(L"kernel32.dll");
  FARPROC llw = k ? GetProcAddress(k, "LoadLibraryW") : nullptr;
  if (!llw) {
    lastErr = ERROR_PROC_NOT_FOUND;
    VirtualFreeEx(hp, mem, 0, MEM_RELEASE);
    CloseHandle(hp);
    return false;
  }
  bool ok = false;
  HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)llw,
                                 mem, 0, nullptr);
  bool needFallback = (th == NULL);
  if (th) {
    if (WaitForSingleObject(th, kRemoteThreadWaitMs) == WAIT_OBJECT_0) {
      if (GetExitCodeThread(th, &remoteRet))
        ok = (remoteRet != 0);
      else
        lastErr = GetLastError();
    } else
      lastErr = WAIT_TIMEOUT;
    CloseHandle(th);
  } else
    lastErr = GetLastError();
  if (!ok && needFallback) {
    typedef NTSTATUS(NTAPI * PFN)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID,
                                  PVOID, BOOL, SIZE_T, SIZE_T, SIZE_T, PVOID);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto pNt = (PFN)(nt ? GetProcAddress(nt, "NtCreateThreadEx") : nullptr);
    if (pNt) {
      HANDLE nh = nullptr;
      NTSTATUS st =
          pNt(&nh, THREAD_ALL_ACCESS, nullptr, hp, (LPTHREAD_START_ROUTINE)llw,
              mem, FALSE, 0, 0, 0, nullptr);
      if (st >= 0 && nh) {
        if (WaitForSingleObject(nh, kRemoteThreadWaitMs) == WAIT_OBJECT_0) {
          if (GetExitCodeThread(nh, &remoteRet)) {
            ok = (remoteRet != 0);
            if (ok)
              lastErr = 0;
          } else
            lastErr = GetLastError();
        } else
          lastErr = WAIT_TIMEOUT;
        CloseHandle(nh);
      }
    }
  }
  VirtualFreeEx(hp, mem, 0, MEM_RELEASE);
  CloseHandle(hp);
  return ok;
}

bool Inject64(DWORD pid, const std::wstring &dll) {
  if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES)
    return false;
  for (int i = 0; i <= kInjectRetry; ++i) {
    DWORD err = 0, ret = 0;
    if (Inject64Once(pid, dll, err, ret))
      return true;
    std::string reason;
    if (ret == 0 && err == 0)
      reason = "LoadLibraryW returned NULL";
    else if (err == ERROR_ACCESS_DENIED)
      reason = "Access Denied";
    else
      reason = "GLE=" + std::to_string(err);
    LOG_LINE("  [x64] inject fail (try " + std::to_string(i + 1) + "/" +
             std::to_string(kInjectRetry + 1) + ") " + reason);
    Sleep(kRetryBackoffMs);
  }
  return false;
}

// ── 32-bit injection via helper ──

static bool Inject32Once(DWORD pid, DWORD &exitCode, DWORD &lastErr) {
  lastErr = 0;
  exitCode = (DWORD)-1;
  std::wstring dir = GetExeDir();
  std::wstring helper = dir + L"\\Injector32.exe", dll32 = dir + L"\\32.dll";
  if (GetFileAttributesW(helper.c_str()) == INVALID_FILE_ATTRIBUTES) {
    lastErr = ERROR_FILE_NOT_FOUND;
    return false;
  }
  if (GetFileAttributesW(dll32.c_str()) == INVALID_FILE_ATTRIBUTES) {
    lastErr = ERROR_FILE_NOT_FOUND;
    return false;
  }
  wchar_t cmd[2048];
  swprintf_s(cmd, L"\"%s\" /pid:%u /dll:\"%s\"", helper.c_str(), pid,
             dll32.c_str());
  STARTUPINFOW si{sizeof(si)};
  PROCESS_INFORMATION pi{};
  if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                      nullptr, nullptr, &si, &pi)) {
    lastErr = GetLastError();
    return false;
  }
  if (WaitForSingleObject(pi.hProcess, kHelperWaitMs) == WAIT_TIMEOUT) {
    TerminateProcess(pi.hProcess, 0);
    lastErr = WAIT_TIMEOUT;
  } else {
    GetExitCodeProcess(pi.hProcess, &exitCode);
  }
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return lastErr == 0 && exitCode == 0;
}

bool Inject32(DWORD pid) {
  for (int i = 0; i <= kInjectRetry; ++i) {
    DWORD ec = 0, err = 0;
    if (Inject32Once(pid, ec, err))
      return true;
    LOG_LINE("  [x86] inject fail (try " + std::to_string(i + 1) + "/" +
             std::to_string(kInjectRetry + 1) + ") exit=" + std::to_string(ec) +
             " GLE=" + std::to_string(err));
    if (!IsProcessRunning(pid)) {
      LOG_LINE("  [x86] PID " + std::to_string(pid) + " terminated.");
      return false;
    }
    if (i < kInjectRetry)
      Sleep(kRetryBackoffMs);
  }
  return false;
}
