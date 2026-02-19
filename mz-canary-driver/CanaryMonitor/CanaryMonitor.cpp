/*
 * CanaryMonitor.cpp
 *
 * Usermode companion for the canary minifilter driver.
 * Extracts and loads the driver, then consumes detection events from the
 * shared memory queue. On detection, the suspect process is suspended,
 * canary file content is optionally verified, a full memory dump is written,
 * and the process is either resumed or kept suspended depending on the IRP type.
 *
 * Based on canary-driver by Christophe Alladoum (Elastic).
 */

// clang-format off
#include "Common.hpp"
#include <minidumpapiset.h>
#include <fltuser.h>
#include <ConsoleApi.h>
#include <stdio.h>
#include <algorithm>
#include <array>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <tuple>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <winternl.h>
#include <wintrust.h>
#include <softpub.h>
#include <bcrypt.h>
#include <unordered_set>
#include <iomanip>
#include <wil/resource.h>
#include "../Common/Constants.hpp"
#include "../Common/SharedMemory.hpp"
#include "Resource.h"

extern "C"
{
    NTSTATUS NTAPI NtSuspendProcess(_In_ HANDLE ProcessHandle);
    NTSTATUS NTAPI NtResumeProcess(_In_ HANDLE ProcessHandle);
}

#define dbg(fmt, ...) ::wprintf(L"[=] " fmt L"\n", __VA_ARGS__)
#define ok(fmt, ...) ::wprintf(L"[+] " fmt L"\n", __VA_ARGS__)
#define info(fmt, ...) ::wprintf(L"[*] " fmt L"\n", __VA_ARGS__)
#define warn(fmt, ...) ::wprintf(L"[!] " fmt L"\n", __VA_ARGS__)
#define err(fmt, ...) ::wprintf(L"[-] " fmt L"\n", __VA_ARGS__)
#define perror(x) err(L"%s failed with Status=0x%lx", x, ::GetLastError())

static int dumpSerial = 1;
static ULONG g_CanaryMonitorPid = 0;


// ---- Global driver context ----

struct GlobalContext
{
    const std::wstring ServiceName {L"MinifilterDriver"};
    const std::wstring ServiceDescription {L"MinifilterDriver"};
    std::filesystem::path DriverInfTempPath {std::filesystem::temp_directory_path() / L"MinifilterDriver.inf"};
    std::filesystem::path DriverTempPath {std::filesystem::temp_directory_path() / L"MinifilterDriver.sys"};
    wil::unique_schandle hSCManager;
    wil::unique_schandle hService;
    wil::unique_handle hActivityEvent {::CreateEventW(nullptr, true, false, nullptr)};
    wil::unique_handle hShutdownEvent {::CreateEventW(nullptr, true, false, nullptr)};
    wil::unique_handle hPort;
    wil::unique_handle hSharedSection;
    PCANARY_SHARED_DATA pSharedData {nullptr};

    GlobalContext() = default;
    ~GlobalContext();

} Context;


// ---- Per-process IRP rate limiter ----
// CREATE and READ events are rate-limited to MAX_COUNT dumps per PID to
// prevent dump flooding from benign applications with repeated file access.
// WRITE, CLEANUP, and SET_INFORMATION events are always processed.

class IrpCounterManager
{
    static constexpr int MAX_COUNT = 2;
    std::map<ULONG, std::pair<int,int>> IrpCounts; // pid -> <createCount, readCount>

public:
    bool ShouldProcessIrp(ULONG pid, ULONG irpType)
    {
        if ( irpType == 0x00 )
            return ++IrpCounts[pid].first <= MAX_COUNT;
        if ( irpType == 0x03 )
            return ++IrpCounts[pid].second <= MAX_COUNT;
        return true;
    }

    void ResetProcessCount(ULONG pid) { IrpCounts.erase(pid); }
    void ResetAllCounts()             { IrpCounts.clear(); }
};

IrpCounterManager g_IrpCounter;


// ---- Process liveness and tracking helpers ----

static bool IsProcessAlive(ULONG pid)
{
    HANDLE h = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if ( !h ) return false;
    ::CloseHandle(h);
    return true;
}


// Tracks PIDs that have already been suspended to prevent double-suspension.
class SuspendedProcessTracker
{
    std::set<ULONG> suspendedPids;
public:
    bool IsAlreadySuspended(ULONG pid) { return suspendedPids.count(pid) > 0; }
    void MarkAsSuspended(ULONG pid)    { suspendedPids.insert(pid); }

    void MarkAsResumed(ULONG pid)
    {
        suspendedPids.erase(pid);
    }

    void RemoveIfInvalid(ULONG pid)
    {
        if ( !IsProcessAlive(pid) )
            suspendedPids.erase(pid);
    }

    void Clear() { suspendedPids.clear(); }
};

SuspendedProcessTracker g_SuspendTracker;


// Tracks PIDs whose digital signature or SHA-256 hash passed verification.
class TrustedProcessTracker
{
    std::set<ULONG> trustedPids;
    std::map<ULONG, std::wstring> trustedImagePaths;
public:
    bool IsTrusted(ULONG pid) { return trustedPids.count(pid) > 0; }

    void MarkAsTrusted(ULONG pid, const std::wstring& imagePath = L"")
    {
        trustedPids.insert(pid);
        if ( !imagePath.empty() )
            trustedImagePaths[pid] = imagePath;
    }

    void RemoveIfInvalid(ULONG pid)
    {
        if ( !IsProcessAlive(pid) )
        {
            trustedPids.erase(pid);
            trustedImagePaths.erase(pid);
        }
    }

    void Clear()
    {
        trustedPids.clear();
        trustedImagePaths.clear();
    }
};

TrustedProcessTracker g_TrustedTracker;


// ---- Process image path and digital signature verification ----

bool GetProcessImagePath(HANDLE hProcess, std::wstring& outPath)
{
    DWORD bufferSize = 0;
    if ( !QueryFullProcessImageNameW(hProcess, 0, nullptr, &bufferSize) )
    {
        DWORD errCode = GetLastError();
        if ( errCode != ERROR_INSUFFICIENT_BUFFER )
        {
            err(L"[SIGNATURE] QueryFullProcessImageName(size) failed - PID=%lu (Error=0x%lx)",
                GetProcessId(hProcess), errCode);
            return false;
        }
    }

    std::wstring path(bufferSize ? bufferSize : MAX_PATH, L'\0');
    while ( true )
    {
        DWORD size = static_cast<DWORD>(path.size());
        if ( QueryFullProcessImageNameW(hProcess, 0, path.data(), &size) )
        {
            path.resize(size);
            outPath = std::move(path);
            return true;
        }

        DWORD lastError = GetLastError();
        if ( lastError == ERROR_INSUFFICIENT_BUFFER )
        {
            path.resize(path.size() * 2);
            continue;
        }

        err(L"[SIGNATURE] QueryFullProcessImageName failed - PID=%lu (Error=0x%lx)",
            GetProcessId(hProcess), lastError);
        return false;
    }
}

// Two-phase signature verification: embedded Authenticode first, then catalog.
bool VerifyFileSignature(const std::wstring& filePath, std::wstring* outReason)
{
    if ( outReason )
        outReason->clear();

    WINTRUST_FILE_INFO fileInfo {};
    fileInfo.cbStruct       = sizeof(fileInfo);
    fileInfo.pcwszFilePath  = filePath.c_str();

    WINTRUST_DATA trustData {};
    trustData.cbStruct            = sizeof(trustData);
    trustData.dwUIChoice          = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice       = WTD_CHOICE_FILE;
    trustData.pFile               = &fileInfo;
    trustData.dwStateAction       = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags         = WTD_REVOCATION_CHECK_NONE;

    GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policyGUID, &trustData);

    if ( trustData.hWVTStateData )
    {
        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policyGUID, &trustData);
    }

    if ( status == ERROR_SUCCESS )
        return true;

    // Phase 2: catalog signature (common for Windows system binaries).
    if ( status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_NOT_TRUSTED )
    {
        WINTRUST_CATALOG_INFO catalogInfo {};
        catalogInfo.cbStruct             = sizeof(catalogInfo);
        catalogInfo.pcwszMemberFilePath  = filePath.c_str();

        WINTRUST_DATA catalogTrustData {};
        catalogTrustData.cbStruct            = sizeof(catalogTrustData);
        catalogTrustData.dwUIChoice          = WTD_UI_NONE;
        catalogTrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        catalogTrustData.dwUnionChoice       = WTD_CHOICE_CATALOG;
        catalogTrustData.pCatalog            = &catalogInfo;
        catalogTrustData.dwStateAction       = WTD_STATEACTION_VERIFY;
        catalogTrustData.dwProvFlags         = WTD_REVOCATION_CHECK_NONE;

        LONG catalogStatus = WinVerifyTrust(nullptr, &policyGUID, &catalogTrustData);

        if ( catalogTrustData.hWVTStateData )
        {
            catalogTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &policyGUID, &catalogTrustData);
        }

        if ( catalogStatus == ERROR_SUCCESS )
            return true;

        if ( outReason )
        {
            if ( status == TRUST_E_NOSIGNATURE && catalogStatus == TRUST_E_NOSIGNATURE )
                *outReason = L"No digital signature (embedded or catalog)";
            else
                *outReason = std::format(L"Signature verification failed (embedded: 0x{:08x}, catalog: 0x{:08x})",
                                         status, catalogStatus);
        }
        return false;
    }

    if ( outReason )
        *outReason = std::format(L"WinVerifyTrust failed (0x{:08x})", status);
    return false;
}


// ---- SHA-256 hash whitelist ----

namespace
{

// Default whitelist entries are stored in uppercase to match ComputeFileSha256 output.
const std::unordered_set<std::wstring> kDefaultProcessHashWhitelist = {
    L"2066651BCBA4BA23B79B45C813994FE7E7B71A29E0F50915A9D0681BCE4D4A50",  // explorer.exe
    L"3A39B900E3BFBF384ACD13F0FC2329FA8D42B61E993D8ED5ADF3A1428005D260",  // svchost.exe
    L"7ACD545AFEE1C8C9210B4BB6AA73D93B35D6AAD2E330EC94BBCD2732DC8008C0",  // MsMpEng.exe
    L"6EE45D09B7B6C6DE09B8CD68D83BC80BA442B5533894113BA543ECF7301CC0A5",  // SearchIndexer.exe
    L"9861576C544D24FB3F90E9A1E4B1AAC06FEDD6111F8B8D0F10DB49628DFBF511",  // SearchProtocolHost.exe
    L"56B59A0D0DCBBBA888B310570E6DCEEDDF6BBDD89E5814CC67B8904502E1CBF0",  // hxd.exe
};

std::unordered_set<std::wstring> g_ProcessHashWhitelist;

// Parse a JSON hash whitelist file in the format:
//   {"hash_whitelist": [{"name": "...", "sha256": "<hex64>"}, ...]}
// Falls back to a plain string array format if no "sha256" key is found.
bool LoadHashWhitelistFromFile(const std::wstring& configPath, std::unordered_set<std::wstring>& hashSet)
{
    wil::unique_handle hFile(::CreateFileW(
        configPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));

    if ( !hFile )
        return false;

    LARGE_INTEGER fileSize;
    if ( !::GetFileSizeEx(hFile.get(), &fileSize) || fileSize.QuadPart == 0 )
        return false;

    if ( fileSize.QuadPart > 1024 * 1024 )
    {
        warn(L"[CONFIG] Config file too large: %s", configPath.c_str());
        return false;
    }

    std::vector<char> buffer(static_cast<size_t>(fileSize.QuadPart) + 1);
    DWORD bytesRead = 0;
    if ( !::ReadFile(hFile.get(), buffer.data(), static_cast<DWORD>(fileSize.QuadPart), &bytesRead, nullptr) )
        return false;
    buffer[bytesRead] = '\0';

    int sizeNeeded = MultiByteToWideChar(CP_UTF8, 0, buffer.data(), -1, NULL, 0);
    if ( sizeNeeded <= 0 )
    {
        sizeNeeded = MultiByteToWideChar(CP_ACP, 0, buffer.data(), -1, NULL, 0);
        if ( sizeNeeded <= 0 )
            return false;
    }

    std::wstring wcontent(sizeNeeded, 0);
    MultiByteToWideChar(CP_UTF8, 0, buffer.data(), -1, &wcontent[0], sizeNeeded);
    wcontent.pop_back();

    size_t startPos = wcontent.find(L"\"hash_whitelist\"");
    if ( startPos == std::wstring::npos ) return false;
    startPos = wcontent.find(L'[', startPos);
    if ( startPos == std::wstring::npos ) return false;
    size_t endPos = wcontent.find(L']', startPos);
    if ( endPos == std::wstring::npos ) return false;

    std::wstring arrayContent = wcontent.substr(startPos + 1, endPos - startPos - 1);

    const std::wstring sha256Key = L"\"sha256\"";
    size_t pos = 0;

    while ( pos < arrayContent.length() )
    {
        size_t keyPos = arrayContent.find(sha256Key, pos);
        if ( keyPos != std::wstring::npos )
        {
            size_t colonPos = arrayContent.find(L':', keyPos + sha256Key.length());
            if ( colonPos == std::wstring::npos ) break;

            size_t q1 = arrayContent.find(L'\"', colonPos + 1);
            if ( q1 == std::wstring::npos ) break;
            size_t q2 = arrayContent.find(L'\"', q1 + 1);
            if ( q2 == std::wstring::npos ) break;

            std::wstring hash = arrayContent.substr(q1 + 1, q2 - q1 - 1);
            hash.erase(0, hash.find_first_not_of(L" \t\n\r"));
            hash.erase(hash.find_last_not_of(L" \t\n\r") + 1);

            if ( hash.length() == 64 )
            {
                std::transform(hash.begin(), hash.end(), hash.begin(), ::towupper);
                hashSet.insert(hash);
            }
            pos = q2 + 1;
        }
        else
        {
            // Fallback: plain string array ["hex1", "hex2", ...]
            size_t q1 = arrayContent.find(L'\"', pos);
            if ( q1 == std::wstring::npos ) break;
            size_t q2 = arrayContent.find(L'\"', q1 + 1);
            if ( q2 == std::wstring::npos ) break;

            std::wstring hash = arrayContent.substr(q1 + 1, q2 - q1 - 1);
            hash.erase(0, hash.find_first_not_of(L" \t\n\r"));
            hash.erase(hash.find_last_not_of(L" \t\n\r") + 1);

            if ( hash.length() == 64 )
            {
                std::transform(hash.begin(), hash.end(), hash.begin(), ::towupper);
                hashSet.insert(hash);
            }
            pos = q2 + 1;
        }
    }

    return !hashSet.empty();
}

void InitializeHashWhitelist()
{
    g_ProcessHashWhitelist = kDefaultProcessHashWhitelist;

    wchar_t exePath[MAX_PATH];
    if ( GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0 )
    {
        warn(L"[CONFIG] Failed to get executable path");
        return;
    }

    std::filesystem::path configPath = std::filesystem::path(exePath).parent_path() / L"hash_whitelist.json";

    std::unordered_set<std::wstring> fileHashes;
    if ( LoadHashWhitelistFromFile(configPath.wstring(), fileHashes) )
    {
        g_ProcessHashWhitelist.insert(fileHashes.begin(), fileHashes.end());
        ok(L"[CONFIG] Loaded %zu hashes from %s (total: %zu)",
           fileHashes.size(), configPath.wstring().c_str(), g_ProcessHashWhitelist.size());
    }
    else
    {
        dbg(L"[CONFIG] Using default hash whitelist (%zu hashes)", g_ProcessHashWhitelist.size());
    }
}

bool IsProcessHashWhitelisted(const std::wstring& hashHex)
{
    return g_ProcessHashWhitelist.count(hashHex) > 0;
}

} // anonymous namespace


// ---- SHA-256 hashing via BCrypt ----

bool ComputeFileSha256(const std::wstring& filePath, std::wstring& outHexString)
{
    outHexString.clear();

    wil::unique_handle hFile {::CreateFileW(
        filePath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};

    if ( !hFile )
    {
        warn(L"[HASH] Unable to open file: %s (Error=%lu)", filePath.c_str(), GetLastError());
        return false;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    NTSTATUS status = ::BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptOpenAlgorithmProvider failed (0x%08X)", status);
        return false;
    }

    DWORD objectLength = 0, hashLength = 0, cbData = 0;

    status = ::BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectLength), sizeof(objectLength), &cbData, 0);
    if ( !NT_SUCCESS(status) )
    {
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    status = ::BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hashLength), sizeof(hashLength), &cbData, 0);
    if ( !NT_SUCCESS(status) )
    {
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    std::vector<BYTE> hashObject(objectLength);
    std::vector<BYTE> hashBuffer(hashLength);

    BCRYPT_HASH_HANDLE hHash = nullptr;
    status = ::BCryptCreateHash(hAlg, &hHash, hashObject.data(),
        static_cast<ULONG>(hashObject.size()), nullptr, 0, 0);
    if ( !NT_SUCCESS(status) )
    {
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    constexpr DWORD READ_BUF = 1 << 20; // 1 MB chunks
    std::vector<BYTE> readBuffer(READ_BUF);
    DWORD bytesRead = 0;

    while ( true )
    {
        BOOL readOk = ::ReadFile(hFile.get(), readBuffer.data(), READ_BUF, &bytesRead, nullptr);
        if ( !readOk )
        {
            if ( GetLastError() == ERROR_HANDLE_EOF ) break;
            ::BCryptDestroyHash(hHash);
            ::BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
        if ( bytesRead == 0 ) break;

        status = ::BCryptHashData(hHash, readBuffer.data(), bytesRead, 0);
        if ( !NT_SUCCESS(status) )
        {
            ::BCryptDestroyHash(hHash);
            ::BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
    }

    status = ::BCryptFinishHash(hHash, hashBuffer.data(), static_cast<ULONG>(hashBuffer.size()), 0);
    ::BCryptDestroyHash(hHash);
    ::BCryptCloseAlgorithmProvider(hAlg, 0);

    if ( !NT_SUCCESS(status) )
        return false;

    std::wostringstream oss;
    oss << std::uppercase << std::hex << std::setfill(L'0');
    for ( BYTE b : hashBuffer )
        oss << std::setw(2) << static_cast<int>(b);
    outHexString = oss.str();
    return true;
}


// ---- Process resume helper ----

bool ResumeProcessIfNeeded(HANDLE hProcess, ULONG pid, ULONG needsResume)
{
    if ( needsResume == 1 )
    {
        NTSTATUS st = NtResumeProcess(hProcess);
        if ( NT_SUCCESS(st) )
        {
            g_SuspendTracker.MarkAsResumed(pid);
            ok(L"[RESUME] Success - PID=%lu", pid);
            return true;
        }
        err(L"[RESUME] Failed (Status=0x%08X) - PID=%lu", st, pid);
        return false;
    }

    warn(L"[RESUME] Skipped - keeping process suspended PID=%lu (use taskkill /PID %lu /F to terminate)", pid, pid);
    return false;
}


// ---- Canary file content verification ----
// Constructs a DOS path from the kernel-provided NT path and VolumeDosName,
// then reads up to 4 KB and checks that all bytes equal 0x41 ('A').
// A mismatch indicates that the canary file has been encrypted.

std::wstring ConvertNtPathToDosPath(const std::wstring& ntPath, const std::wstring& volumeDosName)
{
    if ( ntPath.empty() || ntPath[0] != L'\\' )
        return ntPath;

    if ( !volumeDosName.empty() )
    {
        std::wstring dosPath = volumeDosName + ntPath;
        DWORD attr = GetFileAttributesW(dosPath.c_str());
        if ( attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY) )
            return dosPath;
    }

    // Fallback: enumerate mounted drives rather than brute-forcing A-Z.
    wchar_t driveStrings[256];
    DWORD len = GetLogicalDriveStringsW(sizeof(driveStrings) / sizeof(wchar_t), driveStrings);
    if ( len == 0 || len >= sizeof(driveStrings) / sizeof(wchar_t) )
    {
        for ( wchar_t drive = L'A'; drive <= L'Z'; drive++ )
        {
            std::wstring dosPath = std::wstring(1, drive) + L":" + ntPath;
            DWORD attr = GetFileAttributesW(dosPath.c_str());
            if ( attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY) )
                return dosPath;
        }
        return ntPath;
    }

    wchar_t* drive = driveStrings;
    while ( *drive )
    {
        std::wstring dosPath = std::wstring(drive, 2) + ntPath;
        DWORD attr = GetFileAttributesW(dosPath.c_str());
        if ( attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY) )
            return dosPath;
        drive += wcslen(drive) + 1;
    }

    return ntPath;
}

bool VerifyCanaryFile(const wchar_t* ntPath, const wchar_t* volumeDosName)
{
    std::wstring volDos = volumeDosName ? volumeDosName : L"";
    std::wstring dosPath = ConvertNtPathToDosPath(ntPath, volDos);
    if ( dosPath.empty() || dosPath == ntPath )
        return false;

    HANDLE hFile = CreateFileW(
        dosPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    if ( hFile == INVALID_HANDLE_VALUE )
        return false;

    wil::unique_handle hFileGuard(hFile);

    // Flush memory-mapped writes before reading.
    FlushFileBuffers(hFile);

    const DWORD BUF_SIZE = 4096;
    BYTE buffer[BUF_SIZE];
    DWORD bytesRead = 0;

    if ( !ReadFile(hFile, buffer, BUF_SIZE, &bytesRead, nullptr) || bytesRead == 0 )
        return false;

    for ( DWORD i = 0; i < bytesRead; i++ )
    {
        if ( buffer[i] != 'A' )
            return false; // Content modified; canary is no longer intact.
    }

    return true;
}


// ---- Driver management ----

namespace Driver
{

// Open the named section created by the kernel; retry up to MAX_RETRIES times
// to tolerate the window between driver load and section creation.
bool OpenSharedMemory()
{
    const int MAX_RETRIES   = 10;
    const DWORD RETRY_DELAY = 500;

    for ( int retry = 0; retry < MAX_RETRIES; retry++ )
    {
        HANDLE hSection = ::OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, L"Global\\CanaryMonitorSharedMem");
        if ( hSection )
        {
            Context.hSharedSection.reset(hSection);
            PVOID pView = ::MapViewOfFile(Context.hSharedSection.get(), FILE_MAP_ALL_ACCESS, 0, 0, SHARED_MEMORY_SIZE);
            if ( !pView )
                return false;
            Context.pSharedData = static_cast<PCANARY_SHARED_DATA>(pView);
            return true;
        }
        if ( retry < MAX_RETRIES - 1 )
            Sleep(RETRY_DELAY);
    }
    return false;
}

bool Extract()
{
    const std::array<std::tuple<int, int, std::filesystem::path&>, 2> Resources = {{
        {IDR_DRIVER, DRIVER_DATAFILE, Context.DriverTempPath},
        {IDR_DRIVER_INF, DRIVER_DATAFILE_INF, Context.DriverInfTempPath},
    }};

    for ( auto const& [i, j, path] : Resources )
    {
        HRSRC hrRsc = ::FindResourceW(nullptr, MAKEINTRESOURCEW(i), MAKEINTRESOURCEW(j));
        if ( !hrRsc ) return false;

        DWORD dwRsrcSize = ::SizeofResource(nullptr, hrRsc);
        if ( !dwRsrcSize ) return false;

        HGLOBAL hgRsc = ::LoadResource(nullptr, hrRsc);
        if ( !hgRsc ) return false;

        wil::unique_handle hDriverFile(::CreateFileW(
            path.wstring().c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if ( !hDriverFile ) return false;

        DWORD dwWritten;
        if ( !::WriteFile(hDriverFile.get(), hgRsc, dwRsrcSize, &dwWritten, nullptr) )
            return false;
        if ( dwWritten != dwRsrcSize )
            return false;
    }
    return true;
}

bool Install()
{
    const std::wstring cmdLine =
        std::format(L"syssetup,SetupInfObjectInstallAction DefaultInstall 128 {}", Context.DriverInfTempPath.wstring());
    const std::wstring fullCmd = std::format(L"C:\\windows\\system32\\rundll32.exe {}", cmdLine);

    STARTUPINFOW si = {sizeof(si)};
    PROCESS_INFORMATION pi = {};

    if ( !::CreateProcessW(nullptr, const_cast<LPWSTR>(fullCmd.c_str()),
            nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi) )
        return false;

    DWORD waitResult = ::WaitForSingleObject(pi.hProcess, 30000);
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(pi.hThread);

    if ( waitResult != WAIT_OBJECT_0 )
    {
        err(L"INF installation timeout or failed");
        return false;
    }

    ok(L"MinifilterDriver installation completed");
    ::Sleep(1000);
    return true;
}

bool Load()
{
    {
        wil::unique_schandle hSCManager(::OpenSCManagerW(L"", SERVICES_ACTIVE_DATABASEW, SC_MANAGER_CREATE_SERVICE));
        if ( !hSCManager )
        {
            perror(L"OpenSCManager()");
            return false;
        }
        Context.hSCManager = std::move(hSCManager);
    }

    {
        wil::unique_schandle hServiceCreate(::CreateServiceW(
            Context.hSCManager.get(),
            Context.ServiceName.c_str(),
            Context.ServiceDescription.c_str(),
            SERVICE_START | DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS,
            SERVICE_FILE_SYSTEM_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_IGNORE,
            Context.DriverTempPath.c_str(),
            nullptr, nullptr, nullptr, nullptr, nullptr));

        if ( !hServiceCreate )
        {
            if ( ::GetLastError() != ERROR_SERVICE_EXISTS )
                return false;

            wil::unique_schandle hServiceOpen(::OpenServiceW(
                Context.hSCManager.get(), Context.ServiceName.c_str(),
                SERVICE_START | DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS));
            if ( !hServiceOpen )
                return false;
            Context.hService = std::move(hServiceOpen);
        }
        else
        {
            Context.hService = std::move(hServiceCreate);
        }
    }

    if ( !Context.hService )
        return false;

    SERVICE_STATUS_PROCESS ssp;
    DWORD dwBytesNeeded;
    if ( !QueryServiceStatusEx(Context.hService.get(), SC_STATUS_PROCESS_INFO,
            (LPBYTE)&ssp, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded) )
        return false;

    if ( ssp.dwCurrentState == SERVICE_RUNNING )
        return true;

    if ( ssp.dwCurrentState == SERVICE_START_PENDING )
    {
        DWORD dwStartTime = GetTickCount();
        while ( ssp.dwCurrentState == SERVICE_START_PENDING )
        {
            Sleep(ssp.dwWaitHint > 1000 ? ssp.dwWaitHint : 1000);
            if ( !QueryServiceStatusEx(Context.hService.get(), SC_STATUS_PROCESS_INFO,
                    (LPBYTE)&ssp, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded) )
                return false;
            if ( ssp.dwCurrentState == SERVICE_RUNNING )
                return true;
            if ( ssp.dwCurrentState == SERVICE_STOPPED )
                break;
            if ( GetTickCount() - dwStartTime > 30000 )
            {
                err(L"Service start timed out.");
                return false;
            }
        }
    }

    if ( !::StartServiceW(Context.hService.get(), 0, nullptr) )
    {
        if ( ::GetLastError() == ERROR_SERVICE_ALREADY_RUNNING )
            return true;
        return false;
    }

    ok(L"Service '%s' started successfully.", Context.ServiceName.c_str());
    return true;
}

bool Open()
{
    const int MAX_RETRIES   = 10;
    const DWORD RETRY_DELAY = 500;

    for ( int retry = 0; retry < MAX_RETRIES; retry++ )
    {
        wil::unique_handle hPort {[&]() {
            HANDLE port {nullptr};
            auto hRes = ::FilterConnectCommunicationPort(PORT_PATH_WIDE, 0, nullptr, 0, nullptr, &port);
            return (hRes != S_OK) ? nullptr : port;
        }()};

        if ( hPort )
        {
            Context.hPort = std::move(hPort);
            return true;
        }
        if ( retry < MAX_RETRIES - 1 )
            Sleep(RETRY_DELAY);
    }
    return false;
}

bool Ioctl(UINT32 Code, PVOID InputData, DWORD InputDataLength, PVOID OutputData = nullptr, size_t OutputDataLength = 0)
{
    using u8  = unsigned char;
    using u32 = unsigned int;

    u32 MessageSize = InputDataLength + sizeof(UINT32);
    auto Message    = std::make_unique<u8[]>(MessageSize);
    ::memset(Message.get(), 0, MessageSize);
    ::memcpy(Message.get(), &Code, sizeof(UINT32));
    if ( InputDataLength )
        ::memcpy(Message.get() + sizeof(UINT32), InputData, InputDataLength);

    DWORD dwBytesReturned {0};
    auto hRes = ::FilterSendMessage(
        Context.hPort.get(), Message.get(), MessageSize,
        OutputData, OutputDataLength, &dwBytesReturned);
    return (hRes == S_OK);
}

bool Uninstall()
{
    SERVICE_STATUS_PROCESS ssp;
    DWORD dwBytesNeeded;

    if ( !QueryServiceStatusEx(Context.hService.get(), SC_STATUS_PROCESS_INFO,
            (LPBYTE)&ssp, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded) )
        return false;

    if ( ssp.dwCurrentState == SERVICE_STOPPED )
        return true;

    if ( !ControlService(Context.hService.get(), SERVICE_CONTROL_STOP, (LPSERVICE_STATUS)&ssp) )
    {
        DWORD dwError = ::GetLastError();
        if ( dwError != ERROR_SERVICE_NOT_ACTIVE && dwError != ERROR_SERVICE_CANNOT_ACCEPT_CTRL )
            return false;
    }

    DWORD dwStartTime = GetTickCount();
    while ( ssp.dwCurrentState != SERVICE_STOPPED )
    {
        Sleep(ssp.dwWaitHint > 0 ? ssp.dwWaitHint : 1000);
        if ( !QueryServiceStatusEx(Context.hService.get(), SC_STATUS_PROCESS_INFO,
                (LPBYTE)&ssp, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded) )
            return false;
        if ( ssp.dwCurrentState == SERVICE_STOPPED )
        {
            ok(L"CanaryMonitor Service stopped successfully.");
            break;
        }
        if ( GetTickCount() - dwStartTime > 30000 )
            return false;
    }
    return true;
}

bool Delete()
{
    if ( !DeleteService(Context.hService.get()) )
    {
        if ( ::GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE )
            return true;
        return false;
    }
    ok(L"CanaryMonitor Service deleted successfully.");
    return true;
}

} // namespace Driver


GlobalContext::~GlobalContext()
{
    if ( pSharedData )
    {
        ::UnmapViewOfFile(pSharedData);
        pSharedData = nullptr;
    }
    if ( hService )
    {
        Driver::Uninstall();
        Driver::Delete();
    }
}

BOOL HandlerRoutine(DWORD CtrlType)
{
    switch ( CtrlType )
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
        break;
    default:
        return FALSE;
    }

    ::SetEvent(Context.hShutdownEvent.get());
    return TRUE;
}


// ---- IRP type name helper ----

const wchar_t* GetIrpTypeName(ULONG irpType, ULONG fileInfoClass = 0)
{
    switch ( irpType )
    {
    case 0x00: return L"CREATE";
    case 0x03: return L"READ";
    case 0x04: return L"WRITE";
    case 0x12: return L"CLEANUP";
    case 0x06:
        if ( fileInfoClass == 13 || fileInfoClass == 64 ) return L"DELETE";
        if ( fileInfoClass == 10 || fileInfoClass == 65 ) return L"RENAME";
        return L"SETINFO";
    default:   return L"UNKNOWN";
    }
}


// ---- Main event loop ----

int MainLoop()
{
    info(L"Waiting for ransomware to touch canary files...");

    const std::array Handles {
        Context.hShutdownEvent.get(),
        Context.hActivityEvent.get(),
    };

    while ( true )
    {
        DWORD dwWait = ::WaitForMultipleObjects(
            static_cast<DWORD>(Handles.size()), Handles.data(), FALSE, 100);

        switch ( dwWait )
        {
        case WAIT_TIMEOUT:
            // Poll for events that may have been written before the signal was delivered.
            if ( Context.pSharedData )
            {
                PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;
                if ( pQueue->ReadPos < pQueue->WritePos )
                    goto ProcessDetection;
            }
            continue;

        case WAIT_FAILED:
            err(L"WaitForMultipleObjects failed (Error=0x%lx), leaving", ::GetLastError());
            return -1;

        case WAIT_OBJECT_0 + 0: // shutdown signal
            return 0;

        case WAIT_OBJECT_0 + 1: // kernel activity signal
            ProcessDetection:
            if ( !Context.pSharedData )
                break;
            {
                PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;
                int processedCount = 0;
                const int MAX_BATCH = 100;

                while ( processedCount < MAX_BATCH )
                {
                    LONG currentRead  = pQueue->ReadPos;
                    LONG currentWrite = pQueue->WritePos;
                    if ( currentRead >= currentWrite )
                        break;

                    // Copy event to stack to avoid races with concurrent kernel writes.
                    LONG readIndex = currentRead % CANARY_QUEUE_SIZE;
                    PCANARY_EVENT pEvent = &pQueue->Events[readIndex];

                    ULONG pid           = pEvent->SuspendedPid;
                    ULONG irpType       = pEvent->IrpType;
                    ULONG fileInfoClass = pEvent->FileInformationClass;
                    ULONG needResume    = pEvent->NeedsResume;
                    WCHAR processName[64];
                    WCHAR filePath[128];
                    WCHAR volumeDosName[8];
                    wcscpy_s(processName, pEvent->ProcessName);
                    wcscpy_s(filePath, pEvent->CanaryFilePath);
                    wcscpy_s(volumeDosName, pEvent->VolumeDosName);
                    const wchar_t* displayName = (processName[0] != L'\0') ? processName : L"<unknown>";

                    pQueue->ReadPos = currentRead + 1;
                    processedCount++;

                    if ( g_SuspendTracker.IsAlreadySuspended(pid) )
                        continue;

                    if ( g_TrustedTracker.IsTrusted(pid) )
                    {
                        if ( !IsProcessAlive(pid) )
                            g_TrustedTracker.RemoveIfInvalid(pid);
                        continue;
                    }

                    if ( !g_IrpCounter.ShouldProcessIrp(pid, irpType) )
                        continue;

                    wil::unique_handle hProcess {
                        ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                                      PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME, false, pid)};
                    if ( !hProcess )
                    {
                        g_SuspendTracker.RemoveIfInvalid(pid);
                        g_TrustedTracker.RemoveIfInvalid(pid);
                        continue;
                    }

                    // Whitelist the monitor process itself to prevent self-suspension.
                    if ( pid == g_CanaryMonitorPid ||
                         _wcsicmp(displayName, L"CanaryMonitor.exe") == 0 ||
                         _wcsicmp(displayName, L"CanaryMonitor") == 0 ||
                         wcsstr(displayName, L"CanaryMonitor") != nullptr )
                    {
                        g_TrustedTracker.MarkAsTrusted(pid);
                        g_IrpCounter.ResetProcessCount(pid);
                        continue;
                    }

                    // Phase 1: digital signature verification.
                    std::wstring imagePath;
                    std::wstring signatureReason;
                    bool signatureValid = false;

                    if ( GetProcessImagePath(hProcess.get(), imagePath) )
                    {
                        signatureValid = VerifyFileSignature(imagePath, &signatureReason);
                        if ( signatureValid )
                        {
                            g_TrustedTracker.MarkAsTrusted(pid, imagePath);
                            g_IrpCounter.ResetProcessCount(pid);
                            continue;
                        }
                    }
                    else
                    {
                        signatureReason = L"Path unavailable";
                    }

                    // Phase 2: SHA-256 hash whitelist fallback.
                    bool hashWhitelistHit = false;
                    if ( !imagePath.empty() )
                    {
                        std::wstring fileHashHex;
                        if ( ComputeFileSha256(imagePath, fileHashHex) && IsProcessHashWhitelisted(fileHashHex) )
                        {
                            g_TrustedTracker.MarkAsTrusted(pid, imagePath);
                            g_IrpCounter.ResetProcessCount(pid);
                            hashWhitelistHit = true;
                        }
                    }

                    if ( hashWhitelistHit )
                        continue;

                    if ( signatureReason.empty() )
                        signatureReason = L"Invalid";

                    ok(L"[DETECTION] PID=%lu, Process=%s", pid, displayName);

                    // Suspend the suspect process before further analysis.
                    NTSTATUS suspendStatus = NtSuspendProcess(hProcess.get());
                    if ( NT_SUCCESS(suspendStatus) )
                    {
                        ok(L"[SUSPEND] Success - PID=%lu, Process=%s", pid, displayName);
                        g_SuspendTracker.MarkAsSuspended(pid);
                    }
                    else
                    {
                        err(L"[SUSPEND] Failed (Status=0x%08X) - PID=%lu, Process=%s", suspendStatus, pid, displayName);
                        continue;
                    }

                    // WRITE / CLEANUP: verify canary content before deciding to keep the process suspended.
                    if ( irpType == 0x04 || irpType == 0x12 )
                    {
                        if ( VerifyCanaryFile(filePath, volumeDosName) )
                        {
                            ResumeProcessIfNeeded(hProcess.get(), pid, 1);
                            continue;
                        }
                        // Content modified - ransomware confirmed; process remains suspended.
                    }

                    // Construct a unique dump file name.
                    const wchar_t* irpName = GetIrpTypeName(irpType, fileInfoClass);

                    std::wstring safeProcessName = displayName;
                    if ( safeProcessName.empty() )
                        safeProcessName = L"unknown";
                    for ( auto& ch : safeProcessName )
                    {
                        if ( ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' ||
                             ch == L'?' || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|' )
                            ch = L'_';
                    }

                    std::wstring dumpName = std::format(L"{}_{}_{}_{}.dmp", pid, safeProcessName, irpName, dumpSerial);
                    std::filesystem::path mzDir = L"C:\\Windows\\Temp\\MZ";
                    if ( !std::filesystem::exists(mzDir) )
                        std::filesystem::create_directories(mzDir);
                    std::filesystem::path DumpFilePath = mzDir / dumpName;

                    wil::unique_handle hDumpFile {::CreateFileW(
                        DumpFilePath.c_str(), GENERIC_WRITE, 0, nullptr,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr)};
                    if ( !hDumpFile )
                    {
                        err(L"[DUMP] Failed to create dump file - resuming process anyway");
                        ResumeProcessIfNeeded(hProcess.get(), pid, needResume);
                        continue;
                    }

                    MINIDUMP_EXCEPTION_INFORMATION ExceptionParam {};
                    MINIDUMP_USER_STREAM_INFORMATION UserStreamParam {};

                    if ( ::MiniDumpWriteDump(
                             hProcess.get(), pid, hDumpFile.get(),
                             (MINIDUMP_TYPE)(MiniDumpNormal | MiniDumpWithDataSegs |
                                             MiniDumpWithHandleData | MiniDumpWithFullMemory),
                             &ExceptionParam, &UserStreamParam, nullptr) )
                    {
                        ok(L"[DUMP] Success - PID=%lu dumped to: '%s'", pid, DumpFilePath.c_str());
                    }
                    else
                    {
                        err(L"[DUMP] MiniDumpWriteDump failed for PID=%lu (Error=%lu)", pid, GetLastError());
                    }

                    dumpSerial++;
                    ResumeProcessIfNeeded(hProcess.get(), pid, needResume);
                }

                pQueue->EventFlag = 0;
                ::ResetEvent(Context.hActivityEvent.get());
            }
            break;

        default:
            break;
        }
    }
    return 0;
}


int wmain(int argc, const wchar_t* argv[])
{
    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    InitializeHashWhitelist();

    if ( !Driver::Extract() )   { err(L"Driver extraction failed");   return -1; }
    if ( !Driver::Install() )   { err(L"Driver installation failed"); return -1; }
    if ( !Driver::Load() )      { err(L"Driver loading failed");      return -1; }
    if ( !Driver::Open() )      { err(L"Driver open failed");         return -1; }
    if ( !Driver::OpenSharedMemory() )
    {
        err(L"Shared memory open failed");
        return -1;
    }

    // Synchronize ReadPos to current WritePos so that events written between
    // driver load and this point are not replayed on startup.
    if ( Context.pSharedData )
    {
        PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;
        pQueue->ReadPos = pQueue->WritePos;
        ok(L"[QUEUE] Synced ReadPos=%ld (WritePos=%ld, TotalDetections=%lu, Overflows=%lu)",
           pQueue->ReadPos, pQueue->WritePos, pQueue->TotalDetections, pQueue->OverflowCount);
    }

    if ( !Driver::Ioctl(Comms::Ioctl::SetActivityEvent, Context.hActivityEvent.addressof(), sizeof(HANDLE)) )
    {
        err(L"Driver ioctl failed");
        return -1;
    }

    g_CanaryMonitorPid = static_cast<ULONG>(::GetCurrentProcessId());

    if ( !::SetConsoleCtrlHandler((PHANDLER_ROUTINE)HandlerRoutine, true) )
    {
        perror(L"SetConsoleCtrlHandler()");
        return -1;
    }

    auto bRes = MainLoop();
    ::SetConsoleCtrlHandler((PHANDLER_ROUTINE)HandlerRoutine, false);
    return bRes;
}
