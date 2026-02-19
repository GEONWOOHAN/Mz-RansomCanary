/*
 * main.cpp — Monitor entry point.
 *
 * Initialises the monitor: acquires SeDebugPrivilege, loads the hash whitelist,
 * installs and connects to the image-load notify kernel driver, starts the IOCTL
 * listener thread, and launches the canary process. The main thread then polls
 * for new processes and listens for ESC to exit.
 */

#include "logger.h"
#include "trust.h"
#include "driver_ipc.h"
#include "../shared/utils.h"
#include <windows.h>
#include <tlhelp32.h>
#include <conio.h>
#include <iostream>
#include <string>
#include <vector>
#include <set>
#include <unordered_map>
#include <thread>
#include <atomic>
#include <algorithm>

constexpr int kPollIntervalMs = 400;

HANDLE            g_DriverHandle = INVALID_HANDLE_VALUE;
std::atomic<bool> g_DriverRunning(true);
std::thread       g_DriverListener;

// ── Utilities ─────────────────────────────────────────────────────────────

static void EnableSeDebug() {
    HANDLE tok=nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES|TOKEN_QUERY,&tok)) return;
    LUID luid{}; LookupPrivilegeValue(nullptr,SE_DEBUG_NAME,&luid);
    TOKEN_PRIVILEGES tp{}; tp.PrivilegeCount=1; tp.Privileges[0].Luid=luid;
    tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(tok,FALSE,&tp,sizeof(tp),nullptr,nullptr);
    CloseHandle(tok);
}

struct ProcessInfo { DWORD pid; std::string name; };

static std::vector<ProcessInfo> EnumProcs() {
    std::vector<ProcessInfo> v;
    HANDLE s=CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    if (s==INVALID_HANDLE_VALUE) return v;
    PROCESSENTRY32W pe{}; pe.dwSize=sizeof(pe);
    if (Process32FirstW(s,&pe)) {
        do {
            if (!pe.th32ProcessID) continue;
            v.push_back({pe.th32ProcessID, AfromW(pe.szExeFile)});
        } while (Process32NextW(s,&pe));
    }
    CloseHandle(s); return v;
}

// ── Canary monitor launcher ───────────────────────────────────────────────

static void LaunchCanaryMonitor() {
    static std::atomic<bool> launched{false};
    if (launched.exchange(true)) { LOG_LINE("[CANARY] Already launched."); return; }
    wchar_t exe[MAX_PATH]{}; DWORD n=GetModuleFileNameW(nullptr,exe,MAX_PATH);
    if (!n||n>=MAX_PATH) { LOG_LINE("[CANARY] GetModuleFileNameW failed."); return; }
    std::wstring dir(exe); size_t p=dir.find_last_of(L"\\/");
    if (p==std::wstring::npos) { LOG_LINE("[CANARY] Bad exe dir."); return; }
    dir=dir.substr(0,p+1);

    std::wstring path;
    {
        std::wstring exact=dir+L"canarymonitor.exe";
        if (GetFileAttributesW(exact.c_str())!=INVALID_FILE_ATTRIBUTES) {
            path=exact;
        } else {
            WIN32_FIND_DATAW fd{}; HANDLE h=FindFirstFileW((dir+L"*.exe").c_str(),&fd);
            if (h!=INVALID_HANDLE_VALUE) {
                do {
                    if (fd.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY) continue;
                    std::wstring lo=fd.cFileName;
                    std::transform(lo.begin(),lo.end(),lo.begin(),::towlower);
                    if (lo==L"canarymonitor.exe") { path=dir+fd.cFileName; break; }
                } while (FindNextFileW(h,&fd));
                FindClose(h);
            }
        }
    }
    if (path.empty()) { LOG_LINE("[CANARY] canarymonitor.exe not found."); return; }

    STARTUPINFOW si{}; si.cb=sizeof(si); PROCESS_INFORMATION pi{};
    std::wstring cmd=L"\""+path+L"\"";
    std::vector<wchar_t> buf(cmd.begin(),cmd.end()); buf.push_back(L'\0');
    if (CreateProcessW(path.c_str(),buf.data(),nullptr,nullptr,FALSE,
            CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP,nullptr,nullptr,&si,&pi)) {
        LOG_LINE("[CANARY] Launched PID="+std::to_string(pi.dwProcessId));
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    } else LOG_LINE("[CANARY] CreateProcess GLE="+std::to_string(GetLastError()));
}

// ── Console helpers ───────────────────────────────────────────────────────

static int GetConsoleWidth() {
    HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE);
    if (!h||h==INVALID_HANDLE_VALUE) return 80;
    CONSOLE_SCREEN_BUFFER_INFO i{}; if (!GetConsoleScreenBufferInfo(h,&i)) return 80;
    int w=i.srWindow.Right-i.srWindow.Left+1; return w>0?w:80;
}
static void PrintCentered(const std::string& t) {
    int w=GetConsoleWidth(); int pad=(w-(int)t.size())/2;
    gLog.log(std::string(pad<0?0:pad,' ')+t);
}

// ── main ──────────────────────────────────────────────────────────────────

int main() {
    LaunchCanaryMonitor();
    SetConsoleOutputCP(CP_UTF8);
    std::ios::sync_with_stdio(false);
    EnableSeDebug();

    PrintCentered("=== MZ RANSOMWARE DETECTION MONITOR ===");
    gLog.log("Supports 32-bit and 64-bit processes");
    gLog.log("Kernel-mode driver support enabled");
    gLog.log(std::string("Started at ") + Now());

    InitializeWhitelist();

    LOG_LINE("Loading driver...");
    bool loaded = LoadDriverService();
    if (loaded) Sleep(500);

    bool connected = ConnectToDriver();
    if (connected)
        g_DriverListener = std::thread(DriverListenerThreadProc);
    else
        LOG_LINE("WARNING: Driver not connected.");

    std::set<DWORD> seen;
    for (auto& p : EnumProcs()) seen.insert(p.pid);

    while (true) {
        for (auto& p : EnumProcs()) seen.insert(p.pid);
        if (_kbhit() && _getch() == 27) {
            LOG_LINE("Stopping by user input."); break;
        }
        Sleep(kPollIntervalMs);
    }

    g_DriverRunning = false;
    if (connected) {
        if (g_DriverHandle != INVALID_HANDLE_VALUE) CloseHandle(g_DriverHandle);
        if (g_DriverListener.joinable()) g_DriverListener.join();
    }
    LOG_LINE("Monitor stopped.");
    return 0;
}
