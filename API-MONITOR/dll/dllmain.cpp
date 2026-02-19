/*
 * dllmain.cpp — DLL entry point.
 *
 * On DLL_PROCESS_ATTACH the process name is checked: if it is canarymonitor.exe
 * the DLL exits immediately without installing hooks. Otherwise the log file is
 * initialised and hook installation is dispatched to a worker thread to avoid
 * holding the loader lock.
 *
 * On DLL_PROCESS_DETACH hooks are removed in a worker thread unless the process
 * is terminating (lpReserved != NULL), in which case cleanup is skipped.
 */

#include "hooks.h"
#include "log.h"
#include <windows.h>
#include <algorithm>
#include <cctype>
#include <string>

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")

static DWORD WINAPI InstallHooksThread(LPVOID)   { InstallHooks();   return 0; }
static DWORD WINAPI UninstallHooksThread(LPVOID) { UninstallHooks(); return 0; }

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID lpReserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        DisableThreadLibraryCalls(hModule);

        // One-time critical section initialisation
        static INIT_ONCE csOnce = INIT_ONCE_STATIC_INIT;
        InitOnceExecuteOnce(&csOnce,
            [](PINIT_ONCE, PVOID, PVOID*) -> BOOL { InitializeCriticalSection(&g_cs); return TRUE; },
            nullptr, nullptr);

        g_processId = GetCurrentProcessId();
        g_processName = "unknown";
        {
            char path[MAX_PATH]{}; DWORD sz = MAX_PATH;
            if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, path, &sz)) {
                std::string full = path;
                size_t p = full.find_last_of("\\/");
                g_processName = (p != std::string::npos) ? full.substr(p + 1) : full;
            }
            std::transform(g_processName.begin(), g_processName.end(),
                           g_processName.begin(),
                           [](unsigned char c) { return (char)std::tolower(c); });
        }

        if (g_processName == "canarymonitor.exe") {
            g_IsCanaryMonitor = true;
            return TRUE;
        }

        InitializeLogFile();
        HANDLE h = CreateThread(nullptr, 0, InstallHooksThread, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
        break;
    }
    case DLL_PROCESS_DETACH:
        if (lpReserved != nullptr) return TRUE;  // process exit — skip cleanup
        { HANDLE h = CreateThread(nullptr, 0, UninstallHooksThread, nullptr, 0, nullptr); if (h) CloseHandle(h); }
        break;
    }
    return TRUE;
}
