/*
 * driver_ipc.cpp — Kernel driver service management and notification listener.
 *
 * LoadDriverService installs and starts the image-load notify kernel driver
 * (PsSetLoadImageNotifyRoutine.sys) via the Windows Service Control Manager. ConnectToDriver opens
 * a handle to \\.\mzmz. DriverListenerThreadProc polls for CRYPTO_NOTIFICATION
 * records via IOCTL_GET_CRYPTO_NOTIFICATION and applies a multi-stage filter
 * pipeline before injecting the hook DLL and dispatching Gemini analysis.
 *
 * Filter pipeline per notification:
 *   0. Basic sanity (PID zero / self)
 *   1. PID deduplication with creation-time key (prevents PID reuse aliasing)
 *   2. Name / extension check (.exe only)
 *   3. System path exclusion (\\windows\\)
 *   4. NT → Win32 path translation
 *   5. Digital signature verification (WinVerifyTrust + catalog)
 *   6. SHA-256 hash whitelist
 */

#include "driver_ipc.h"
#include "logger.h"
#include "trust.h"
#include "analysis.h"
#include "inject.h"
#include "../shared/CryptoNotify.h"
#include "../shared/utils.h"
#include <windows.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <mutex>
#include <thread>
#include <atomic>
#include <unordered_set>
#include <algorithm>
#include <cctype>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")

constexpr wchar_t kDriverServiceName[] = L"mzmz";
constexpr wchar_t kDriverDevicePath[]  = L"\\\\.\\mzmz";

extern HANDLE            g_DriverHandle;
extern std::atomic<bool> g_DriverRunning;

// ── Helpers ───────────────────────────────────────────────────────────────

static std::wstring GetDllPath_(bool is64) {
    return GetExeDir()+L"\\"+(is64?L"64.dll":L"32.dll");
}

typedef BOOL(WINAPI* LPFN_IsWow64Process2)(HANDLE, USHORT*, USHORT*);
static bool IsProc64ByHandle(HANDLE h) {
    if (!h||h==INVALID_HANDLE_VALUE) return false;
    HMODULE k=GetModuleHandleW(L"kernel32.dll");
    auto p=(LPFN_IsWow64Process2)(k?GetProcAddress(k,"IsWow64Process2"):nullptr);
    if (p) {
        USHORT pm=0,nm=0;
        if (p(h,&pm,&nm)) return (nm==IMAGE_FILE_MACHINE_AMD64||nm==IMAGE_FILE_MACHINE_ARM64)&&pm==IMAGE_FILE_MACHINE_UNKNOWN;
    }
    BOOL wow=FALSE;
    if (IsWow64Process(h,&wow)) { BOOL selfWow=FALSE; IsWow64Process(GetCurrentProcess(),&selfWow); return (!wow&&selfWow); }
    return false;
}

static ULONGLONG GetProcessCreateTime(DWORD pid) {
    HANDLE h=OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid); if (!h) return 0;
    FILETIME fc{},fe{},fk{},fu{}; ULONGLONG t=0;
    if (GetProcessTimes(h,&fc,&fe,&fk,&fu)) { ULARGE_INTEGER ui; ui.LowPart=fc.dwLowDateTime; ui.HighPart=fc.dwHighDateTime; t=ui.QuadPart; }
    CloseHandle(h); return t;
}

static std::wstring NtPathToWindowsPath(const std::wstring& nt) {
    if (nt.empty()) return L"";
    if (nt.length()>=2&&nt[1]==L':') return nt;
    wchar_t drives[512]={0};
    if (!GetLogicalDriveStringsW(511,drives)) return L"";
    wchar_t dev[MAX_PATH]; wchar_t* d=drives;
    while (*d) {
        std::wstring ds=d; if (!ds.empty()&&ds.back()==L'\\') ds.pop_back();
        if (QueryDosDeviceW(ds.c_str(),dev,MAX_PATH)) {
            std::wstring dn=dev;
            if (nt.find(dn)==0) return ds+nt.substr(dn.length());
        }
        d+=(wcslen(d)+1);
    }
    return L"";
}

static bool IsExeFile(const std::string& name) {
    if (name.size()<4) return false;
    return _strnicmp(name.c_str()+name.size()-4,".exe",4)==0;
}

// ── PID deduplication ─────────────────────────────────────────────────────

struct PidKey {
    DWORD pid; ULONGLONG ct;
    bool operator==(const PidKey& o) const { return pid==o.pid&&ct==o.ct; }
};
struct PidKeyHash {
    size_t operator()(const PidKey& k) const noexcept { return (size_t(k.pid)<<1)^size_t(k.ct); }
};
static std::unordered_set<PidKey,PidKeyHash> gInjected, gProcessed;
static std::unordered_set<DWORD> gInjectedPidOnly, gProcessedPidOnly;
static std::mutex gPidMutex;

// ── Driver service management ─────────────────────────────────────────────

bool LoadDriverService() {
    std::wstring drvPath=GetExeDir()+L"\\PsSetLoadImageNotifyRoutine.sys";
    DWORD attr=GetFileAttributesW(drvPath.c_str());
    if (attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_DIRECTORY)) {
        LOG_LINE("ERROR: Driver not found: "+AfromW(drvPath.c_str())); return false;
    }
    SC_HANDLE hSCM=OpenSCManagerW(NULL,NULL,SC_MANAGER_CREATE_SERVICE);
    if (!hSCM) { LOG_LINE("ERROR: OpenSCManager GLE="+std::to_string(GetLastError())); return false; }
    SC_HANDLE hSvc=CreateServiceW(hSCM,kDriverServiceName,kDriverServiceName,
        SERVICE_START|SERVICE_STOP|DELETE|SERVICE_QUERY_CONFIG,SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START,SERVICE_ERROR_IGNORE,drvPath.c_str(),NULL,NULL,NULL,NULL,NULL);
    if (!hSvc) {
        DWORD err=GetLastError();
        if (err==ERROR_SERVICE_EXISTS) {
            hSvc=OpenServiceW(hSCM,kDriverServiceName,SERVICE_START|SERVICE_STOP|DELETE|SERVICE_QUERY_CONFIG);
            if (!hSvc) { LOG_LINE("ERROR: OpenService GLE="+std::to_string(GetLastError())); CloseServiceHandle(hSCM); return false; }
        } else {
            LOG_LINE("ERROR: CreateService GLE="+std::to_string(err)); CloseServiceHandle(hSCM); return false;
        }
    }
    if (!StartServiceW(hSvc,0,NULL)) {
        DWORD err=GetLastError();
        if (err!=ERROR_SERVICE_ALREADY_RUNNING) {
            LOG_LINE("ERROR: StartService GLE="+std::to_string(err));
            CloseServiceHandle(hSvc); CloseServiceHandle(hSCM); return false;
        }
        LOG_LINE("Driver already running");
    } else LOG_LINE("Driver started");
    CloseServiceHandle(hSvc); CloseServiceHandle(hSCM); return true;
}

bool ConnectToDriver() {
    if (g_DriverHandle!=INVALID_HANDLE_VALUE) { CloseHandle(g_DriverHandle); g_DriverHandle=INVALID_HANDLE_VALUE; }
    for (int i=0;i<50;++i) {
        HANDLE h=CreateFileW(kDriverDevicePath,GENERIC_READ|GENERIC_WRITE,
            FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
        if (h!=INVALID_HANDLE_VALUE) { g_DriverHandle=h; return true; }
        Sleep(100);
    }
    LOG_LINE("ERROR: Cannot connect to driver (GLE="+std::to_string(GetLastError())+")");
    return false;
}

// ── Notification listener thread ──────────────────────────────────────────

void DriverListenerThreadProc() {
    static bool checked=false, hasKey=false;
    if (!checked) {
        wchar_t tmp[2]; hasKey=(GetEnvironmentVariableW(L"GEMINI_API_KEY",tmp,0)>0); checked=true;
    }
    LOG_LINE("Driver listener started.");

    while (g_DriverRunning) {
        CRYPTO_NOTIFICATION notif{};
        DWORD br=0;
        AutoHandle hEv(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        if (!hEv.valid()) { Sleep(10); continue; }
        OVERLAPPED ov{}; ov.hEvent=hEv;
        BOOL ok=DeviceIoControl(g_DriverHandle,IOCTL_GET_CRYPTO_NOTIFICATION,
            nullptr,0,&notif,sizeof(notif),&br,&ov);
        if (!ok&&GetLastError()==ERROR_IO_PENDING) {
            DWORD w=WaitForSingleObject(ov.hEvent,1000);
            if (w==WAIT_OBJECT_0) { if (!GetOverlappedResult(g_DriverHandle,&ov,&br,FALSE)) continue; }
            else if (w==WAIT_TIMEOUT) {
                if (!g_DriverRunning) { CancelIoEx(g_DriverHandle,&ov); WaitForSingleObject(ov.hEvent,500); break; }
                continue;
            } else continue;
        }
        if (!ok||br!=sizeof(CRYPTO_NOTIFICATION)) continue;

        // [Filter 0] Sanity
        DWORD pid=notif.ProcessId;
        if (!pid||pid==GetCurrentProcessId()) continue;
        ULONGLONG ct=GetProcessCreateTime(pid);
        PidKey key{pid,ct};

        // [Filter 1] Dedup
        { std::lock_guard<std::mutex> lk(gPidMutex);
          if (ct) { if (gInjected.count(key)||gProcessed.count(key)) continue; }
          else    { if (gInjectedPidOnly.count(pid)||gProcessedPidOnly.count(pid)) continue; }
        }

        // [Filter 2] Extension
        std::string ntA=AfromW(notif.ProcessName);
        if (!IsExeFile(ntA)) continue;

        // [Special] CanaryMonitor
        std::string fn=ntA; size_t sl=fn.find_last_of("\\/"); if (sl!=std::string::npos) fn=fn.substr(sl+1);
        if (_strnicmp(fn.c_str(),"canarymonitor.exe",17)==0) {
            if (Inject64(pid,GetDllPath_(true))) {
                LOG_LINE("[CANARY] Injected.");
                std::lock_guard<std::mutex> lk(gPidMutex);
                if (ct) gInjected.insert(key); else gInjectedPidOnly.insert(pid);
            }
            continue;
        }

        // [Filter 3] Windows path
        std::string lower=ntA;
        std::transform(lower.begin(),lower.end(),lower.begin(),::tolower);
        if (lower.find("\\windows\\")!=std::string::npos) continue;

        // [Filter 4] NT → Win32
        std::wstring winPath=NtPathToWindowsPath(notif.ExecutablePath);
        if (winPath.empty()) continue;

        // [Filter 5] Signature
        SignatureVerifyResult sig=VerifyDigitalSignature(winPath);
        if (sig.isValid&&sig.errorCode==ERROR_SUCCESS) {
            std::lock_guard<std::mutex> lk(gPidMutex);
            if (ct) gProcessed.insert(key); else gProcessedPidOnly.insert(pid);
            continue;
        }

        // [Filter 6] Hash whitelist
        BYTE sha[32];
        if (ComputeFileSHA256(winPath,sha,sizeof(sha))) {
            if (IsHashInWhitelist(BytesToHex(sha,32))) {
                std::lock_guard<std::mutex> lk(gPidMutex);
                if (ct) gProcessed.insert(key); else gProcessedPidOnly.insert(pid);
                continue;
            }
        }

        // [Action] Injection
        LOG_LINE("\nPROCESS: "+AfromW(winPath.c_str())+" (PID:"+std::to_string(pid)+")");
        bool injected=false;
        { AutoHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,FALSE,pid));
          if (hProc.valid()) {
              bool is64=IsProc64ByHandle(hProc);
              injected=is64?Inject64(pid,GetDllPath_(true)):Inject32(pid);
              LOG_LINE(injected?(is64?" -> OK (64)":" -> OK (32)"):(is64?" -> FAIL (64)":" -> FAIL (32)"));
          } else LOG_LINE(" -> OpenProcess failed");
        }
        if (injected) {
            std::lock_guard<std::mutex> lk(gPidMutex);
            if (ct) gInjected.insert(key); else gInjectedPidOnly.insert(pid);
        }

        // [Analysis] Copy & Gemini
        std::wstring copyPath;
        if (CopyProcessExecutableToMZ(pid,AfromW(winPath.c_str()),copyPath)) {
            GeminiResult gr=RunGeminiAnalysis(GetExeDir()+L"\\GEMINI.exe",copyPath,15000);
            if (!gr.stdout_text.empty()) {
                std::string label=ExtractJsonFieldSimple(gr.stdout_text,"label");
                std::string score=ExtractJsonFieldSimple(gr.stdout_text,"score");
                if (label.empty()) label="unknown"; if (score.empty()) score="0";
                LOG_LINE("[GEMINI] label="+label+" score="+score+" time="+std::to_string(gr.elapsed_ms)+"ms");
                std::string ll=label;
                std::transform(ll.begin(),ll.end(),ll.begin(),::tolower);
                if (ll=="normal") {
                    DeleteCopyAndHookFiles(copyPath);
                    std::lock_guard<std::mutex> lk(gPidMutex);
                    if (ct) gProcessed.insert(key); else gProcessedPidOnly.insert(pid);
                } else AppendGeminiResultToJson(copyPath,label,score,gr.elapsed_ms);
            }
        }
    }
    LOG_LINE("Driver listener terminated.");
}
