/*
 * trust.cpp — Process trust evaluation implementation.
 *
 * Provides two complementary trust signals:
 *   1. Digital signature: WinVerifyTrust (embedded PE) with SHA-256/SHA-1
 *      catalog fallback via the Windows Authenticode infrastructure.
 *   2. Hash whitelist: a SHA-256 set loaded from whitelist.txt at startup;
 *      processes whose executables match a whitelisted hash are skipped.
 *
 * A name-based process whitelist (g_wl_set) suppresses known-safe system
 * processes before signature checks are performed.
 */

#include "trust.h"
#include "logger.h"
#include "../shared/utils.h"
#include <WinTrust.h>
#include <SoftPub.h>
#include <ImageHlp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <mscat.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <vector>
#include <string>
#include <mutex>
#include <atomic>
#include <algorithm>
#include <cctype>
#include <unordered_set>

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "psapi.lib")

#define HP_HASHVALUE 0x0002

// ── SHA-1 ─────────────────────────────────────────────────────────────────

static bool ComputeFileSHA1(const std::wstring& filePath, BYTE* hash, DWORD hashSize) {
    if (!hash || hashSize < 20) return false;
    HCRYPTPROV hProv = NULL;
    if (!CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) return false;
    HCRYPTHASH hHash = NULL;
    if (!CryptCreateHash(hProv, CALG_SHA1, 0, 0, &hHash)) { CryptReleaseContext(hProv,0); return false; }
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        CryptDestroyHash(hHash); CryptReleaseContext(hProv,0); return false;
    }
    std::vector<BYTE> buf(1024*1024); DWORD rd = 0; bool ok = true;
    while (ReadFile(hFile, buf.data(), (DWORD)buf.size(), &rd, NULL) && rd > 0)
        if (!CryptHashData(hHash, buf.data(), rd, 0)) { ok = false; break; }
    if (ok) { DWORD hs = hashSize; ok = (BOOL)CryptGetHashParam(hHash, HP_HASHVALUE, hash, &hs, 0); }
    CloseHandle(hFile); CryptDestroyHash(hHash); CryptReleaseContext(hProv,0);
    return ok;
}

// ── SHA-256 ───────────────────────────────────────────────────────────────

bool ComputeFileSHA256(const std::wstring& filePath, BYTE* hash, DWORD hashSize) {
    if (!hash || hashSize < 32) { LOG_LINE("[HASH] Invalid hash buffer"); return false; }
    DWORD attr = GetFileAttributesW(filePath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        LOG_LINE("[HASH] Invalid file: " + AfromW(filePath.c_str())); return false;
    }
    HCRYPTPROV hProv = NULL;
    if (!CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        if (!CryptAcquireContextW(&hProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            LOG_LINE("[HASH] CryptAcquireContextW failed"); return false;
        }
    HCRYPTHASH hHash = NULL;
    if (!CryptCreateHash(hProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hProv,0); return false;
    }
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hFile == INVALID_HANDLE_VALUE) {
        CryptDestroyHash(hHash); CryptReleaseContext(hProv,0); return false;
    }
    std::vector<BYTE> buf(1024*1024); DWORD rd = 0; bool ok = true;
    while (ReadFile(hFile, buf.data(), (DWORD)buf.size(), &rd, NULL) && rd > 0)
        if (!CryptHashData(hHash, buf.data(), rd, 0)) { ok = false; break; }
    bool res = false;
    if (ok) { DWORD hs = hashSize; res = (BOOL)CryptGetHashParam(hHash, HP_HASHVALUE, hash, &hs, 0); }
    CloseHandle(hFile); CryptDestroyHash(hHash); CryptReleaseContext(hProv,0);
    return res;
}

// ── Catalog signature verification ───────────────────────────────────────

static bool VerifyCatalogSignature(const std::wstring& filePath) {
    HMODULE hWT = GetModuleHandleW(L"wintrust.dll");
    auto pAcq2 = hWT ? reinterpret_cast<decltype(&CryptCATAdminAcquireContext2)>(
        GetProcAddress(hWT, "CryptCATAdminAcquireContext2")) : nullptr;

    if (pAcq2) {
        HCATADMIN hCA = NULL;
        if (pAcq2(&hCA, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0)) {
            BYTE sha256[32];
            if (ComputeFileSHA256(filePath, sha256, sizeof(sha256))) {
                HCATINFO hCI = NULL;
                hCI = CryptCATAdminEnumCatalogFromHash(hCA, sha256, sizeof(sha256), 0, &hCI);
                if (hCI) {
                    WINTRUST_CATALOG_INFO ci{};
                    ci.cbStruct = sizeof(ci);
                    ci.pcwszMemberFilePath  = filePath.c_str();
                    ci.pbCalculatedFileHash = sha256;
                    ci.cbCalculatedFileHash = sizeof(sha256);
                    WINTRUST_DATA wd{}; wd.cbStruct=sizeof(wd);
                    wd.dwUIChoice=WTD_UI_NONE; wd.fdwRevocationChecks=WTD_REVOKE_NONE;
                    wd.dwUnionChoice=WTD_CHOICE_CATALOG; wd.dwStateAction=WTD_STATEACTION_VERIFY;
                    wd.pCatalog=&ci;
                    GUID g=WINTRUST_ACTION_GENERIC_VERIFY_V2;
                    LONG st=WinVerifyTrust(NULL,&g,&wd);
                    wd.dwStateAction=WTD_STATEACTION_CLOSE; WinVerifyTrust(NULL,&g,&wd);
                    CryptCATAdminReleaseContext(hCA,0);
                    if (st==ERROR_SUCCESS) return true;
                }
            }
            CryptCATAdminReleaseContext(hCA,0);
        }
    }

    HCATADMIN hCA1 = NULL;
    if (!CryptCATAdminAcquireContext(&hCA1, NULL, 0)) return false;
    BYTE sha1[20];
    if (ComputeFileSHA1(filePath, sha1, sizeof(sha1))) {
        HCATINFO hCI = NULL;
        hCI = CryptCATAdminEnumCatalogFromHash(hCA1, sha1, sizeof(sha1), 0, &hCI);
        if (hCI) {
            WINTRUST_CATALOG_INFO ci{}; ci.cbStruct=sizeof(ci);
            ci.pcwszMemberFilePath=filePath.c_str();
            ci.pbCalculatedFileHash=sha1; ci.cbCalculatedFileHash=sizeof(sha1);
            WINTRUST_DATA wd{}; wd.cbStruct=sizeof(wd);
            wd.dwUIChoice=WTD_UI_NONE; wd.fdwRevocationChecks=WTD_REVOKE_NONE;
            wd.dwUnionChoice=WTD_CHOICE_CATALOG; wd.dwStateAction=WTD_STATEACTION_VERIFY;
            wd.pCatalog=&ci;
            GUID g=WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG st=WinVerifyTrust(NULL,&g,&wd);
            wd.dwStateAction=WTD_STATEACTION_CLOSE; WinVerifyTrust(NULL,&g,&wd);
            CryptCATAdminReleaseContext(hCA1,0);
            if (st==ERROR_SUCCESS) return true;
        }
    }
    CryptCATAdminReleaseContext(hCA1,0);
    return false;
}

// ── Digital signature verification ───────────────────────────────────────

SignatureVerifyResult VerifyDigitalSignature(const std::wstring& filePath) {
    SignatureVerifyResult r{false,false,0,""};
    DWORD attr = GetFileAttributesW(filePath.c_str());
    if (attr==INVALID_FILE_ATTRIBUTES||(attr&FILE_ATTRIBUTE_DIRECTORY)) {
        r.errorCode=ERROR_FILE_NOT_FOUND;
        r.errorMsg="File not found: "+AfromW(filePath.c_str()); return r;
    }
    WINTRUST_FILE_INFO fi{}; fi.cbStruct=sizeof(fi); fi.pcwszFilePath=filePath.c_str();
    WINTRUST_DATA wd{}; wd.cbStruct=sizeof(wd); wd.dwUIChoice=WTD_UI_NONE;
    wd.fdwRevocationChecks=WTD_REVOKE_NONE; wd.dwUnionChoice=WTD_CHOICE_FILE;
    wd.dwStateAction=WTD_STATEACTION_VERIFY; wd.pFile=&fi;
    GUID g=WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG lStatus=WinVerifyTrust(NULL,&g,&wd);
    wd.dwStateAction=WTD_STATEACTION_CLOSE; WinVerifyTrust(NULL,&g,&wd);
    switch (lStatus) {
    case ERROR_SUCCESS:
        r.isValid=true; r.isSigned=true; r.errorCode=ERROR_SUCCESS;
        r.errorMsg="Signature valid (embedded)"; return r;
    case TRUST_E_NOSIGNATURE: case TRUST_E_SUBJECT_FORM_UNKNOWN: case TRUST_E_PROVIDER_UNKNOWN:
        break;
    default:
        r.isSigned=true; r.errorCode=lStatus;
        r.errorMsg="Embedded signature failed: "+std::to_string(lStatus); return r;
    }
    if (VerifyCatalogSignature(filePath)) {
        r.isValid=true; r.isSigned=true; r.errorCode=ERROR_SUCCESS;
        r.errorMsg="Signature valid (catalog)"; return r;
    }
    r.errorCode=TRUST_E_NOSIGNATURE; r.errorMsg="No valid signature"; return r;
}

SignatureVerifyResult VerifyProcessSignature(HANDLE hProcess, DWORD pid) {
    SignatureVerifyResult r{false,false,0,""};
    if (!hProcess||hProcess==INVALID_HANDLE_VALUE) {
        r.errorCode=ERROR_INVALID_HANDLE; r.errorMsg="Invalid handle"; return r;
    }
    wchar_t path[MAX_PATH]{}; DWORD len=MAX_PATH;
    if (!QueryFullProcessImageNameW(hProcess,0,path,&len)||len==0) {
        len=MAX_PATH;
        if (!GetModuleFileNameExW(hProcess,NULL,path,MAX_PATH)) {
            r.errorCode=(LONG)GetLastError(); r.errorMsg="Failed to get process path"; return r;
        }
    }
    if (!path[0]) { r.errorCode=ERROR_PATH_NOT_FOUND; r.errorMsg="Empty path"; return r; }
    return VerifyDigitalSignature(std::wstring(path));
}

// ── Name-based whitelist ──────────────────────────────────────────────────

static std::unordered_set<std::string> g_wl_set;
static std::once_flag g_wl_once;

static std::string ToLower_(const std::string& s) {
    std::string r=s;
    std::transform(r.begin(),r.end(),r.begin(),[](unsigned char c){return(char)std::tolower(c);});
    return r;
}
static std::string BaseNameLower(const std::string& name) {
    std::string b=name;
    auto p=b.find_last_of("\\/"); if (p!=std::string::npos) b=b.substr(p+1);
    b=ToLower_(b);
    if (b.size()>4&&b.substr(b.size()-4)==".exe") b=b.substr(0,b.size()-4);
    return b;
}
static void WLInsert(const char* s) {
    if (!s||!*s) return;
    std::string b=BaseNameLower(s); if (!b.empty()) g_wl_set.insert(b);
}
static void InitWLSet() {
    WLInsert("System"); WLInsert("Idle"); WLInsert("Registry");
    const char* wl[]={
        "smss.exe","lsass.exe","csrss.exe","services.exe","wininit.exe","winlogon.exe","svchost.exe",
        "explorer.exe","conhost.exe","dllhost.exe","audiodg.exe","OpenConsole.exe",
        "WindowsTerminal.exe","UniversalCryptGenRandomMonitor.exe",
        "OneDriveUpdaterService.exe","vsce-sign.exe","OpenWith.exe","Bandizip.exe",
        "DataExchangeHost.exe","Tracker.exe","wermgr.exe","ida64.exe","Cursor.exe",
        "appidcertstorecheck.exe","clangd.exe","upfc.exe","SIHClient.exe",
        "browserhost.exe","tpm2emu.exe","mksSandbox.exe","vmware-vmx.exe",
        "MicrosoftEdgeUpdate.exe","OneDrivePatcher.exe","OneDriveSetup.exe",
        "FileSyncConfig.exe","FileCoAuth.exe","RNIdleTask.exe",
        "BackgroundDownload.exe","OfficeC2RClient.exe","AppHostRegistrationVerifier.exe",
        "MpCmdRun.exe","cleanmgr.exe","ngentask.exe","DismHost.exe","SrTasks.exe","VSSVC.exe",
        "LGAppCountObserver.exe","csc.exe","UIEOrchestrator.exe","URUpdate.exe","URAlarm.exe",
        "URCounting.exe","web32.exe","SpatialAudioLicenseSrv.exe","nearby_share_launcher.exe",
        "NvOAWrapperCache.exe","PLUGScheduler.exe","RUXIMICS.exe","BackgroundTransferHost.exe",
        "bash.exe","less.exe","git-remote-https.exe","Notion.exe","OneDriveLauncher.exe",
        "ActionsServer.exe","AppActions.exe","sdbinst.exe","URPreCheck.exe","extrac32.exe",
        "NvSHIM.exe","OAWrapper.exe","ms-teams.exe","ms-teamsupdate.exe","msteams_autostarter.exe",
        "DeviceCensus.exe","mscorsvw.exe","code-tunnel.exe","rg.exe","vmwp.exe","vmmemWSL",
        "ida-pro-mcp.exe","monitorv8.exe","cmd.exe","sc.exe","pet.exe","rizin.exe"
    };
    for (auto* s:wl) WLInsert(s);
}

bool IsWL(const std::string& name) {
    std::call_once(g_wl_once, InitWLSet);
    if (name.empty()) return false;
    return g_wl_set.find(BaseNameLower(name))!=g_wl_set.end();
}

// ── Hash whitelist (SHA-256, loaded from whitelist.txt) ───────────────────

static std::unordered_set<std::string> g_WhitelistHashes;
static std::mutex g_WhitelistMutex;
static std::atomic<bool> g_WhitelistLoaded{false};

static bool LoadWhitelistFromTXT(const std::wstring& path) {
    FILE* fp = nullptr;
    if (_wfopen_s(&fp, path.c_str(), L"rt")!=0||!fp) return false;
    std::lock_guard<std::mutex> lk(g_WhitelistMutex);
    g_WhitelistHashes.clear();
    char buf[256]; int n=0;
    while (fgets(buf,sizeof(buf),fp)) {
        std::string line(buf);
        line.erase(std::remove_if(line.begin(),line.end(),::isspace),line.end());
        if (line.empty()||line[0]=='#'||line.size()!=64) continue;
        bool ok=std::all_of(line.begin(),line.end(),[](char c){return std::isxdigit((unsigned char)c)!=0;});
        if (!ok) continue;
        std::transform(line.begin(),line.end(),line.begin(),::toupper);
        g_WhitelistHashes.insert(line); ++n;
    }
    fclose(fp);
    g_WhitelistLoaded=(n>0);
    return g_WhitelistLoaded;
}

void InitializeWhitelist() {
    wchar_t buf[MAX_PATH]{}; DWORD n=GetModuleFileNameW(nullptr,buf,MAX_PATH);
    if (!n||n>=MAX_PATH) return;
    std::wstring dir(buf);
    size_t p=dir.find_last_of(L"\\/"); if (p!=std::wstring::npos) dir=dir.substr(0,p);
    LoadWhitelistFromTXT(dir+L"\\whitelist.txt");
}

bool IsHashInWhitelist(const std::string& sha256_hex) {
    if (!g_WhitelistLoaded.load()||sha256_hex.size()!=64) return false;
    std::string key=sha256_hex;
    std::transform(key.begin(),key.end(),key.begin(),::toupper);
    std::lock_guard<std::mutex> lk(g_WhitelistMutex);
    return g_WhitelistHashes.find(key)!=g_WhitelistHashes.end();
}
