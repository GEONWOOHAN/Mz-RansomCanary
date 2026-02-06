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
static ULONG g_CanaryMonitorPid = 0; // 현재 실행 중인 CanaryMonitor 프로세스의 PID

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
    //Shared Memory
    wil::unique_handle hSharedSection;
    PCANARY_SHARED_DATA pSharedData {nullptr};

    GlobalContext() = default;

    ~GlobalContext();

} Context;

class IrpCounterManager {
    private:
        std::map<ULONG, std::pair<int,int>> IrpCounts;
        enum {MAX_COUNT = 2};
    public:
        IrpCounterManager() = default;
        ~IrpCounterManager() = default;

        bool ShouldProcessIrp(ULONG pid, ULONG irpType)
        {
            if (irpType == 0x00) { //IRP_MJ_CREATE
                auto& counts = IrpCounts[pid];
                counts.first++;
                if (counts.first > MAX_COUNT) {
                  //warn(L"Process %lu: CREATE IRP #%d - skipping dump (limit=%d)", pid, counts.first, MAX_COUNT);
                  return false;
                }
              //ok(L"Process %lu: CREATE IRP #%d (allowed)", pid, counts.first);
              return true;
            }
            else if (irpType == 0x03) { // IRP_MJ_READ
                auto& counts = IrpCounts[pid];
                counts.second++;

                if (counts.second > MAX_COUNT)
                {
                    //warn(L"Process %lu: READ IRP #%d - skipping dump (limit=%d)",pid, counts.second, MAX_COUNT);
                    return false;
                }
                //ok(L"Process %lu: READ IRP #%d (allowed)", pid, counts.second);
                return true;
            }
            // WRITE, CLEANUP, SET_INFORMATION은 항상 덤프 (2회 제한 없음)
            return true;
        }

        void ResetProcessCount(ULONG pid)
        {
            auto it = IrpCounts.find(pid);
            if (it != IrpCounts.end()) {
                IrpCounts.erase(it);
                //ok(L"Process %lu: IRP counts reset", pid);
            }
        }

        void ResetAllCounts()
        {
            IrpCounts.clear();
            //ok(L"ALL IRP counts cleared");
        }

        /*
        //현재 Count 출력(Debug용)
        void PrintCounts()
        {
            if(IrpCounts.empty())
            {
                dbg(L"No IRP counts tracked");
                return;
            }
            for (auto it = IrpCounts.begin(); it != IrpCounts.end(); ++it)
            {
                dbg(L"PID %lu: CREATE=%d, READ=%d", it->first, it->second.first, it->second.second);
            }
        }
        */
};


IrpCounterManager g_IrpCounter;

// 이미 suspend된 프로세스 추적 (중복 suspend 방지)
class SuspendedProcessTracker {
private:
    std::set<ULONG> suspendedPids;
public:
    SuspendedProcessTracker() = default;
    ~SuspendedProcessTracker() = default;

    bool IsAlreadySuspended(ULONG pid)
    {
        return suspendedPids.find(pid) != suspendedPids.end();
    }

    void MarkAsSuspended(ULONG pid)
    {
        suspendedPids.insert(pid);
        //ok(L"Process %lu marked as SUSPENDED", pid);
    }

    void MarkAsResumed(ULONG pid)
    {
        auto it = suspendedPids.find(pid);
        if (it != suspendedPids.end())
        {
            suspendedPids.erase(it);
            //ok(L"Process %lu marked as RESUMED (removed from tracking)", pid);
        }
    }

    void RemoveIfInvalid(ULONG pid)
    {
        // 프로세스가 종료되었으면 추적 중단
        HANDLE hProc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc)
        {
            suspendedPids.erase(pid);
            //dbg(L"Process %lu no longer exists - removed from tracking", pid);
        }
        else
        {
            ::CloseHandle(hProc);
        }
    }

    void Clear()
    {
        suspendedPids.clear();
        //ok(L"All suspended process tracking cleared");
    }

    /*
    void PrintTracked()
    {
        if (suspendedPids.empty())
        {
            //dbg(L"No suspended processes tracked");
            return;
        }
        //dbg(L"Currently suspended PIDs:");
        for (ULONG pid : suspendedPids)
        {
            //dbg(L"  - PID %lu", pid);
        }
    }
    */
};

SuspendedProcessTracker g_SuspendTracker;

// 서명 검증 통과한 프로세스 추적 (로그 출력 방지)
class TrustedProcessTracker {
private:
    std::set<ULONG> trustedPids;
    std::map<ULONG, std::wstring> trustedImagePaths; // PID -> 이미지 경로 매핑
public:
    TrustedProcessTracker() = default;
    ~TrustedProcessTracker() = default;

    bool IsTrusted(ULONG pid)
    {
        return trustedPids.find(pid) != trustedPids.end();
    }

    void MarkAsTrusted(ULONG pid, const std::wstring& imagePath = L"")
    {
        trustedPids.insert(pid);
        if (!imagePath.empty())
        {
            trustedImagePaths[pid] = imagePath;
        }
    }

    void RemoveIfInvalid(ULONG pid)
    {
        // 프로세스가 종료되었으면 추적 중단
        HANDLE hProc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc)
        {
            trustedPids.erase(pid);
            trustedImagePaths.erase(pid);
        }
        else
        {
            ::CloseHandle(hProc);
        }
    }

    void Clear()
    {
        trustedPids.clear();
        trustedImagePaths.clear();
    }
};

TrustedProcessTracker g_TrustedTracker;

bool GetProcessImagePath(HANDLE hProcess, std::wstring& outPath)
{
    DWORD bufferSize = 0;
    if (!QueryFullProcessImageNameW(hProcess, 0, nullptr, &bufferSize))
    {
        DWORD errCode = GetLastError();
        if (errCode != ERROR_INSUFFICIENT_BUFFER)
        {
            err(L"[SIGNATURE] QueryFullProcessImageName(size) failed - PID=%lu (Error=0x%lx)", GetProcessId(hProcess), errCode);
            return false;
        }
    }

    std::wstring path(bufferSize ? bufferSize : MAX_PATH, L'\0');
    while (true)
    {
        DWORD size = static_cast<DWORD>(path.size());
        if (QueryFullProcessImageNameW(hProcess, 0, path.data(), &size))
        {
            path.resize(size);
            outPath = std::move(path);
            return true;
        }

        DWORD lastError = GetLastError();
        if (lastError == ERROR_INSUFFICIENT_BUFFER)
        {
            path.resize(path.size() * 2);
            continue;
        }

        err(L"[SIGNATURE] QueryFullProcessImageName failed - PID=%lu (Error=0x%lx)", GetProcessId(hProcess), lastError);
        return false;
    }
}

bool VerifyFileSignature(const std::wstring& filePath, std::wstring* outReason)
{
    if (outReason)
    {
        outReason->clear();
    }

    // 1. 먼저 embedded signature 검증
    WINTRUST_FILE_INFO fileInfo {};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA trustData {};
    trustData.cbStruct = sizeof(trustData);
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.dwProvFlags = WTD_REVOCATION_CHECK_NONE;

    GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG status = WinVerifyTrust(nullptr, &policyGUID, &trustData);

    if (trustData.hWVTStateData)
    {
        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policyGUID, &trustData);
    }

    if (status == ERROR_SUCCESS)
    {
        return true;  // Embedded signature 검증 성공
    }

    // 2. Embedded signature가 없거나 실패한 경우, 카탈로그 서명 검증 시도
    if (status == TRUST_E_NOSIGNATURE || status == TRUST_E_SUBJECT_NOT_TRUSTED)
    {
        // 카탈로그 서명 검증
        WINTRUST_CATALOG_INFO catalogInfo {};
        catalogInfo.cbStruct = sizeof(catalogInfo);
        catalogInfo.pcwszCatalogFilePath = nullptr;  // 자동으로 카탈로그 찾기
        catalogInfo.pcwszMemberFilePath = filePath.c_str();
        catalogInfo.pcwszMemberTag = nullptr;

        WINTRUST_DATA catalogTrustData {};
        catalogTrustData.cbStruct = sizeof(catalogTrustData);
        catalogTrustData.dwUIChoice = WTD_UI_NONE;
        catalogTrustData.fdwRevocationChecks = WTD_REVOKE_NONE;
        catalogTrustData.dwUnionChoice = WTD_CHOICE_CATALOG;
        catalogTrustData.pCatalog = &catalogInfo;
        catalogTrustData.dwStateAction = WTD_STATEACTION_VERIFY;
        catalogTrustData.dwProvFlags = WTD_REVOCATION_CHECK_NONE;

        LONG catalogStatus = WinVerifyTrust(nullptr, &policyGUID, &catalogTrustData);

        if (catalogTrustData.hWVTStateData)
        {
            catalogTrustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(nullptr, &policyGUID, &catalogTrustData);
        }

        if (catalogStatus == ERROR_SUCCESS)
        {
            return true;  // 카탈로그 서명 검증 성공
        }

        // 둘 다 실패한 경우
        if (status == TRUST_E_NOSIGNATURE && catalogStatus == TRUST_E_NOSIGNATURE)
        {
            if (outReason)
            {
                *outReason = L"No digital signature (embedded or catalog)";
            }
            return false;
        }

        if (outReason)
        {
            *outReason = std::format(L"Signature verification failed (embedded: 0x%08lx, catalog: 0x%08lx)", status, catalogStatus);
        }
        return false;
    }

    if (outReason)
    {
        *outReason = std::format(L"WinVerifyTrust failed (0x%08lx)", status);
    }
    return false;
}

bool PerformPreSuspendSignatureCheck(HANDLE hProcess, ULONG pid, const wchar_t* processName, std::wstring* outImagePath = nullptr)
{
    const wchar_t* displayName = (processName && *processName) ? processName : L"<unknown>";

    std::wstring imagePath;
    if (!GetProcessImagePath(hProcess, imagePath))
    {
        // 로그 출력 제거 (호출자에서 통합 출력)
        if ( outImagePath )
        {
            outImagePath->clear();
        }
        return false;
    }

    if ( outImagePath )
    {
        *outImagePath = imagePath;
    }

    std::wstring failureReason;
    bool isValid = VerifyFileSignature(imagePath, &failureReason);
    // 로그 출력 제거 (호출자에서 통합 출력)
    return isValid;
}

namespace
{
// 기본 하드코딩된 해시 (fallback)
const std::unordered_set<std::wstring> kDefaultProcessHashWhitelist = {
    L"2066651bcba4ba23b79b45c813994fe7e7b71a29e0f50915a9d0681bce4d4a50",  // explorer.exe
    L"3a39b900e3bfbf384acd13f0fc2329fa8d42b61e993d8ed5adf3a1428005d26",  // svchost.exe
    L"7acd545afee1c8c9210b4bb6aa73d93b35d6aad2e330ec94bbcd2732dc8008c0",  // msmpeng.exe
    L"6ee45d09b7b6c6de09b8cd68d83bc80ba442b5533894113ba543ecf7301cc0a5",  // SearchIndexer.exe
    L"9861576c544d24fb3f90e9a1e4b1aac06fedd6111f8b8d0f10db49628dfbf511",  // SearchProtocolHost.exe
    L"56b59a0d0dcbbba888b310570e6dceeddf6bbdd89e5814cc67b8904502e1cbf0",  // hxd.exe
};

// 런타임에 로드된 해시 화이트리스트 (전역 변수)
std::unordered_set<std::wstring> g_ProcessHashWhitelist;

// JSON 파일에서 해시 화이트리스트 로드
bool LoadHashWhitelistFromFile(const std::wstring& configPath, std::unordered_set<std::wstring>& hashSet)
{
    wil::unique_handle hFile(::CreateFileW(
        configPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    
    if (!hFile)
    {
        // 파일이 없으면 기본값 사용 (에러 아님)
        return false;
    }
    
    // 파일 크기 확인
    LARGE_INTEGER fileSize;
    if (!::GetFileSizeEx(hFile.get(), &fileSize) || fileSize.QuadPart == 0)
    {
        return false;
    }
    
    if (fileSize.QuadPart > 1024 * 1024) // 1MB 제한
    {
        warn(L"[CONFIG] Config file too large: %s", configPath.c_str());
        return false;
    }
    
    // 파일 내용 읽기
    std::vector<char> buffer(static_cast<size_t>(fileSize.QuadPart) + 1);
    DWORD bytesRead = 0;
    if (!::ReadFile(hFile.get(), buffer.data(), static_cast<DWORD>(fileSize.QuadPart), &bytesRead, nullptr))
    {
        return false;
    }
    buffer[bytesRead] = '\0';
    
    // UTF-8/ANSI를 UTF-16으로 변환
    int size_needed = MultiByteToWideChar(CP_UTF8, 0, buffer.data(), -1, NULL, 0);
    if (size_needed <= 0)
    {
        // UTF-8 실패 시 ANSI로 시도
        size_needed = MultiByteToWideChar(CP_ACP, 0, buffer.data(), -1, NULL, 0);
        if (size_needed <= 0)
        {
            return false;
        }
    }
    
    std::wstring wcontent(size_needed, 0);
    MultiByteToWideChar(CP_UTF8, 0, buffer.data(), -1, &wcontent[0], size_needed);
    wcontent.pop_back(); // null terminator 제거
    
    // 간단한 JSON 파싱: "hash_whitelist": ["hash1", "hash2", ...] 형식
    size_t startPos = wcontent.find(L"\"hash_whitelist\"");
    if (startPos == std::wstring::npos)
    {
        return false;
    }
    
    startPos = wcontent.find(L'[', startPos);
    if (startPos == std::wstring::npos)
    {
        return false;
    }
    
    size_t endPos = wcontent.find(L']', startPos);
    if (endPos == std::wstring::npos)
    {
        return false;
    }
    
    // 배열 내용 추출
    std::wstring arrayContent = wcontent.substr(startPos + 1, endPos - startPos - 1);
    
    // 각 해시 추출 (간단한 파싱)
    size_t pos = 0;
    while (pos < arrayContent.length())
    {
        // 따옴표 찾기
        size_t quoteStart = arrayContent.find(L'\"', pos);
        if (quoteStart == std::wstring::npos)
        {
            break;
        }
        
        size_t quoteEnd = arrayContent.find(L'\"', quoteStart + 1);
        if (quoteEnd == std::wstring::npos)
        {
            break;
        }
        
        // 해시 추출
        std::wstring hash = arrayContent.substr(quoteStart + 1, quoteEnd - quoteStart - 1);
        
        // 공백 제거 및 유효성 검사 (SHA-256은 64자 hex)
        hash.erase(0, hash.find_first_not_of(L" \t\n\r"));
        hash.erase(hash.find_last_not_of(L" \t\n\r") + 1);
        
        if (hash.length() == 64)
        {
            // 대문자로 변환
            std::transform(hash.begin(), hash.end(), hash.begin(), ::towupper);
            hashSet.insert(hash);
        }
        
        pos = quoteEnd + 1;
    }
    
    return !hashSet.empty();
}

// 해시 화이트리스트 초기화
void InitializeHashWhitelist()
{
    // 기본 해시 복사
    g_ProcessHashWhitelist = kDefaultProcessHashWhitelist;
    
    // 설정 파일 경로 (실행 파일과 같은 디렉토리)
    wchar_t exePath[MAX_PATH];
    if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0)
    {
        warn(L"[CONFIG] Failed to get executable path");
        return;
    }
    
    std::filesystem::path exeDir = std::filesystem::path(exePath).parent_path();
    std::filesystem::path configPath = exeDir / L"hash_whitelist.json";
    
    // JSON 파일에서 추가 해시 로드
    std::unordered_set<std::wstring> fileHashes;
    if (LoadHashWhitelistFromFile(configPath.wstring(), fileHashes))
    {
        // 파일에서 로드한 해시 병합
        g_ProcessHashWhitelist.insert(fileHashes.begin(), fileHashes.end());
        ok(L"[CONFIG] Loaded %zu hashes from %s (total: %zu)", 
           fileHashes.size(), configPath.wstring().c_str(), g_ProcessHashWhitelist.size());
    }
    else
    {
        // 파일이 없어도 기본값 사용하므로 경고만 출력
        dbg(L"[CONFIG] Using default hash whitelist (%zu hashes)", g_ProcessHashWhitelist.size());
    }
}

bool IsProcessHashWhitelisted(const std::wstring& hashHex)
{
    return g_ProcessHashWhitelist.find(hashHex) != g_ProcessHashWhitelist.end();
}
}

bool ComputeFileSha256(const std::wstring& filePath, std::wstring& outHexString)
{
    outHexString.clear();

    wil::unique_handle hFile {
        ::CreateFileW(
            filePath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            nullptr)};

    if ( !hFile )
    {
        warn(L"[HASH] Unable to open file for hashing: %s (Error=%lu)", filePath.c_str(), GetLastError());
        return false;
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    NTSTATUS status = ::BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptOpenAlgorithmProvider failed (Status=0x%08X)", status);
        return false;
    }

    DWORD objectLength = 0;
    DWORD hashLength   = 0;
    DWORD cbData       = 0;

    status = ::BCryptGetProperty(
        hAlg,
        BCRYPT_OBJECT_LENGTH,
        reinterpret_cast<PUCHAR>(&objectLength),
        sizeof(objectLength),
        &cbData,
        0);
    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptGetProperty(BCRYPT_OBJECT_LENGTH) failed (Status=0x%08X)", status);
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    status = ::BCryptGetProperty(
        hAlg,
        BCRYPT_HASH_LENGTH,
        reinterpret_cast<PUCHAR>(&hashLength),
        sizeof(hashLength),
        &cbData,
        0);
    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptGetProperty(BCRYPT_HASH_LENGTH) failed (Status=0x%08X)", status);
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    std::vector<BYTE> hashObject(objectLength);
    std::vector<BYTE> hashBuffer(hashLength);

    BCRYPT_HASH_HANDLE hHash = nullptr;
    status = ::BCryptCreateHash(
        hAlg,
        &hHash,
        hashObject.data(),
        static_cast<ULONG>(hashObject.size()),
        nullptr,
        0,
        0);

    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptCreateHash failed (Status=0x%08X)", status);
        ::BCryptCloseAlgorithmProvider(hAlg, 0);
        return false;
    }

    constexpr DWORD BUFFER_SIZE = 1 << 20; // 1 MB
    std::vector<BYTE> buffer(BUFFER_SIZE);
    DWORD bytesRead = 0;

    while ( true )
    {
        BOOL readResult = ::ReadFile(hFile.get(), buffer.data(), BUFFER_SIZE, &bytesRead, nullptr);
        if ( !readResult )
        {
            DWORD errCode = GetLastError();
            if ( errCode == ERROR_HANDLE_EOF )
            {
                break;
            }

            warn(L"[HASH] ReadFile failed while hashing (Error=%lu)", errCode);
            ::BCryptDestroyHash(hHash);
            ::BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }

        if ( bytesRead == 0 )
        {
            break;
        }

        status = ::BCryptHashData(hHash, buffer.data(), bytesRead, 0);
        if ( !NT_SUCCESS(status) )
        {
            err(L"[HASH] BCryptHashData failed (Status=0x%08X)", status);
            ::BCryptDestroyHash(hHash);
            ::BCryptCloseAlgorithmProvider(hAlg, 0);
            return false;
        }
    }

    status = ::BCryptFinishHash(hHash, hashBuffer.data(), static_cast<ULONG>(hashBuffer.size()), 0);
    ::BCryptDestroyHash(hHash);
    ::BCryptCloseAlgorithmProvider(hAlg, 0);

    if ( !NT_SUCCESS(status) )
    {
        err(L"[HASH] BCryptFinishHash failed (Status=0x%08X)", status);
        return false;
    }

    std::wostringstream oss;
    oss << std::uppercase << std::hex << std::setfill(L'0');
    for ( BYTE b : hashBuffer )
    {
        oss << std::setw(2) << static_cast<int>(b);
    }
    outHexString = oss.str();
    return true;
}

bool ResumeProcessIfNeeded(HANDLE hProcess, ULONG pid, ULONG needsResume)
{
    if (needsResume == 1)
    {
        NTSTATUS resumeStatus = NtResumeProcess(hProcess);
        if(NT_SUCCESS(resumeStatus))
        {
            g_SuspendTracker.MarkAsResumed(pid);  // 추적에서 제거
            ok(L"[RESUME] Success - PID=%lu", pid);
            return true;
        }
        else
        {
           err(L"[RESUME] Failed (Status=0x%08X) - PID=%lu", resumeStatus, pid);
           return false;
        }
    }
    else
    {
        // 영구 suspend - 추적은 유지
        warn(L"[RESUME] Skipped - keeping process suspended PID=%lu", pid);
        return false;
    }
}

// NT 볼륨 상대 경로를 DOS 경로로 변환
// 예: "\A\MZCOMPANY.DOC" → "C:\A\MZCOMPANY.DOC"
std::wstring ConvertNtPathToDosPath(const std::wstring& ntPath)
{
    if (ntPath.empty() || ntPath[0] != L'\\')
    {
        //warn(L"[ConvertPath] Invalid NT path: '%s'", ntPath.c_str());
        return ntPath;
    }

    // 모든 드라이브에서 파일 존재 확인
    for (wchar_t drive = L'A'; drive <= L'Z'; drive++)
    {
        std::wstring dosPath = std::wstring(1, drive) + L":" + ntPath;

        DWORD attr = GetFileAttributesW(dosPath.c_str());
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY))
        {
            //ok(L"[ConvertPath] Found file on drive %c: '%s'", drive, dosPath.c_str());
            return dosPath;
        }
    }

    // 찾기 실패
    //warn(L"[ConvertPath] File not found on any drive: '%s'", ntPath.c_str());
    return ntPath;
}

bool VerifyCanaryFile(const wchar_t* ntPath)
{
    // NT 경로 → DOS 경로 변환
    std::wstring dosPath = ConvertNtPathToDosPath(ntPath);

    if (dosPath.empty() || dosPath == ntPath)
    {
        //err(L"[VerifyCanaryFile] Path conversion failed for: %s", ntPath);
        return false;  // 변환 실패 = 변경된 것으로 간주
    }

    //ok(L"[VerifyCanaryFile] Opening file: %s", dosPath.c_str());

    // 커널 FltReadFile과 유사하게 동작하도록: flush 후 읽기
    HANDLE hFile = CreateFileW(
        dosPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,  // 다른 프로세스가 쓰고 있어도 읽기 가능
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,  // NO_BUFFERING 제거 (섹터 정렬 문제 해결)
        nullptr
    );

    if (hFile == INVALID_HANDLE_VALUE)
    {
        //err(L"[VerifyCanaryFile] Failed to open file: Error=%lu", GetLastError());
        return false;
    }

    wil::unique_handle hFileGuard(hFile);

    // 버퍼를 디스크로 강제 flush (memory-mapped write 반영)
    //ok(L"[VerifyCanaryFile] Flushing file buffers to disk...");
    if (!FlushFileBuffers(hFile))
    {
        DWORD flushError = GetLastError();
        //warn(L"[VerifyCanaryFile] FlushFileBuffers failed: Error=%lu (continuing anyway)", flushError);
        // flush 실패해도 계속 진행 (일부 파일은 flush를 지원하지 않음)
    }

    // 4KB 읽기 (커널과 동일한 크기)
    const DWORD BUFFER_SIZE = 4096;
    BYTE buffer[BUFFER_SIZE];
    DWORD bytesRead = 0;

    //ok(L"[VerifyCanaryFile] Reading file content...");
    if (!ReadFile(hFile, buffer, BUFFER_SIZE, &bytesRead, nullptr))
    {
        //err(L"[VerifyCanaryFile] ReadFile failed: Error=%lu", GetLastError());
        return false;  // 읽기 실패 = 변경된 것으로 간주
    }

    if (bytesRead == 0)
    {
        //warn(L"[VerifyCanaryFile] File is empty or unreadable");
        return false;  // 빈 파일 = 변경됨
    }

    //ok(L"[VerifyCanaryFile] Starting byte verification (bytesRead=%lu)...", bytesRead);

    // 모든 바이트가 'A' (0x41)인지 확인 (커널과 동일한 로직)
    for (DWORD i = 0; i < bytesRead; i++)
    {
        if (buffer[i] != 'A')
        {
            //warn(L"[VerifyCanaryFile] Non-'A' byte at offset %lu: 0x%02X", i, buffer[i]);
            //err(L"[VerifyCanaryFile] RANSOMWARE DETECTED!");
            return false;  // 변경됨!
        }
    }

    //ok(L"[VerifyCanaryFile] All bytes are 'A' - file unchanged");
    return true;  // 변경되지 않음
}

namespace Driver
{

    bool
    OpenSharedMemory()
    {
        const int MAX_RETRIES = 10;
        const DWORD RETRY_DELAY_MS = 500;
        for ( int retry = 0; retry < MAX_RETRIES; retry++ )
        {
            HANDLE hSection = ::OpenFileMappingW(
                FILE_MAP_ALL_ACCESS,
                FALSE,
                L"Global\\CanaryMonitorSharedMem" 
            );

            if ( hSection )
            {
                Context.hSharedSection.reset(hSection);

                PVOID pView =
                    ::MapViewOfFile(Context.hSharedSection.get(), FILE_MAP_ALL_ACCESS, 0, 0, SHARED_MEMORY_SIZE);
                if ( !pView )
                {
                    //perror(L"MapViewOfFile()");
                    return false;
                }
                Context.pSharedData = static_cast<PCANARY_SHARED_DATA>(pView);
                //ok(L"Shared memory mapped at %p", pView);
                return true;
            }

            if ( retry < MAX_RETRIES - 1 )
            {
                //warn(L"OpenFileMapping() failed, retry %d/%d...", retry + 1, MAX_RETRIES);
                Sleep(RETRY_DELAY_MS);
            }
        }

        //perror(L"OpenFileMapping() failed after retries");
        return false;
    }

    bool
    Extract()
    {
        //dbg(L"Extracting driver from resources...");

        const std::array<std::tuple<int, int, std::filesystem::path&>, 2> Resources = {{
            {IDR_DRIVER, DRIVER_DATAFILE, Context.DriverTempPath},
            {IDR_DRIVER_INF, DRIVER_DATAFILE_INF, Context.DriverInfTempPath},
        }};

        for ( auto const& [i, j, path] : Resources )
        {
            HRSRC hrRsc = ::FindResourceW(nullptr, MAKEINTRESOURCEW(i), MAKEINTRESOURCEW(j));
            if ( !hrRsc )
            {
                //perror(L"FindResource()");
                return false;
            }

            DWORD dwRsrcSize = ::SizeofResource(nullptr, hrRsc);
            if ( !dwRsrcSize )
            {
                //perror(L"SizeofResource()");
                return false;
            }

            HGLOBAL hgRsc = ::LoadResource(nullptr, hrRsc);
            if ( !hgRsc )
            {
                //perror(L"LoadResource()");
                return false;
            }

            //ok(L"Resource %d extracted", i);

            // TODO huge race here but osef

            wil::unique_handle hDriverFile(::CreateFileW(
                path.wstring().c_str(),
                GENERIC_WRITE,
                0,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr));
            if ( !hDriverFile )
            {
                //perror(L"CreateFile()");
                return false;
            }

            DWORD dwWritten;
            if ( !::WriteFile(hDriverFile.get(), hgRsc, dwRsrcSize, &dwWritten, nullptr) )
            {
                //perror(L"WriteFile()");
                return false;
            }

            if ( dwWritten != dwRsrcSize )
            {
                //err(L"Incomplete file write");
                return false;
            }

            //dbg(L"File written to '%s'", path.wstring().c_str());
        }

        return true;
    }

    bool
    Install()
    {
        //dbg(L"Installing FsDriver '%s'", Context.DriverInfTempPath.wstring().c_str());

        const std::wstring cmdLine =
            std::format(L"syssetup,SetupInfObjectInstallAction DefaultInstall 128 {}", Context.DriverInfTempPath.wstring());

        const std::wstring fullCmd = std::format(L"C:\\windows\\system32\\rundll32.exe {}", cmdLine);

        STARTUPINFOW si = {sizeof(si)};
        PROCESS_INFORMATION pi = {};

        if (!::CreateProcessW(nullptr,
            const_cast<LPWSTR>(fullCmd.c_str()),
            nullptr, nullptr, FALSE,
            CREATE_NO_WINDOW,
            nullptr, nullptr,
            &si, &pi))
        {
            //perror(L"CreateProcess() for INF installation");
            return false;
        }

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

    bool
    Load()
    {
        //dbg(L"Loading driver '%s'", Context.DriverTempPath.c_str());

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
                nullptr,
                nullptr,
                nullptr,
                nullptr,
                nullptr));
            if ( !hServiceCreate )
            {
                if ( ::GetLastError() != ERROR_SERVICE_EXISTS )
                {
                    //perror(L"CreateService()");
                    return false;
                }

                wil::unique_schandle hServiceOpen(::OpenServiceW(
                    Context.hSCManager.get(),
                    Context.ServiceName.c_str(),
                    SERVICE_START | DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS));
                if ( !hServiceOpen )
                {
                    //perror(L"OpenService()");
                    return false;
                }

                Context.hService = std::move(hServiceOpen);
            }
            else
            {
                Context.hService = std::move(hServiceCreate);
            }
        }

        if ( !Context.hService )
        {
            //err(L"nope");
            return false;
        }

        SERVICE_STATUS_PROCESS ssp;
        DWORD dwBytesNeeded;
        if ( !QueryServiceStatusEx(
                 Context.hService.get(),
                 SC_STATUS_PROCESS_INFO,
                 (LPBYTE)&ssp,
                 sizeof(SERVICE_STATUS_PROCESS),
                 &dwBytesNeeded) )
        {
            //perror(L"QueryServiceStatusEx()");
            return false;
        }

        if ( ssp.dwCurrentState == SERVICE_RUNNING )
        {
            //warn(L"Service '%s' is already running - skipping start", Context.ServiceName.c_str());
            //ok(L"Service '%s' is active.", Context.ServiceName.c_str());
            return true;
        }
        if ( ssp.dwCurrentState == SERVICE_START_PENDING )
        {
            //info(L"Service is stopping... waiting for it to stop completely");
            DWORD dwStartTime = GetTickCount();
            DWORD dwTimeout   = 30000;
            while ( ssp.dwCurrentState == SERVICE_START_PENDING )
            {
                Sleep(ssp.dwWaitHint > 1000 ? ssp.dwWaitHint : 1000);
                if ( !QueryServiceStatusEx(
                            Context.hService.get(),
                            SC_STATUS_PROCESS_INFO,
                            (LPBYTE)&ssp,
                            sizeof(SERVICE_STATUS_PROCESS),
                            &dwBytesNeeded) )
                {
                    //perror(L"QueryServiceStatusEx()");
                    return false;
                }
                if ( ssp.dwCurrentState == SERVICE_STOPPED )
                {
                    ok(L"CanaryMonitor Service stopped. Now starting...");
                    break;
                }
                if ( ssp.dwCurrentState == SERVICE_RUNNING )
                {
                    ok(L"CanaryMonitor Service started successfully.");
                    return true;
                }
                if ( GetTickCount() - dwStartTime > dwTimeout )
                {
                    err(L"Service start timed out.");
                    return false;
                }
            }
        } 
        //dbg(L"Starting service '%s'", Context.ServiceName.c_str());

        if ( !::StartServiceW(Context.hService.get(), 0, nullptr) )
        {
            DWORD dwError = ::GetLastError();
            if ( dwError == ERROR_SERVICE_ALREADY_RUNNING )
            {
                //warn(L"Service is already running (race condition detected)");
                //ok(L"Service '%s' is active.", Context.ServiceName.c_str());
                return true;
            }

            //perror(L"StartService()");
            return false;
        }

        ok(L"Service '%s' started successfully.", Context.ServiceName.c_str());
        return true;
    }

    bool
    Open()
    {
        const int MAX_RETRIES = 10;
        const DWORD RETRY_DELAY_MS = 500; // 0.5초
        for ( int retry = 0; retry < MAX_RETRIES; retry++ )
        {
            wil::unique_handle hPort {
                [&]()
                {
                    HANDLE port {nullptr};
                    auto hRes = ::FilterConnectCommunicationPort(PORT_PATH_WIDE, 0, nullptr, 0, nullptr, &port);
                    return (hRes != S_OK) ? nullptr : port;
                }()};

            if ( hPort )
            {
                //ok(L"CommPort open as %p", hPort.get());
                Context.hPort = std::move(hPort);
                return true;
            }
            if ( retry < MAX_RETRIES - 1 )
            {
                //warn(L"FilterConnectCommunicationPort() failed, retry %d/%d...", retry + 1, MAX_RETRIES);
                Sleep(RETRY_DELAY_MS);
            }
        }

        //perror(L"FilterConnectCommunicationPort() failed after retries");
        return false;
    }

    bool
    Ioctl(UINT32 Code, PVOID InputData, DWORD InputDataLength, PVOID OutputData = nullptr, size_t OutputDataLength = 0)
    {
        u32 MessageSize = InputDataLength + sizeof(UINT32);
        auto Message    = std::make_unique<u8[]>(MessageSize);
        ::memset(Message.get(), 0, MessageSize);
        ::memcpy(Message.get(), &Code, sizeof(UINT32));
        if ( InputDataLength )
            ::memcpy(Message.get() + sizeof(UINT32), InputData, InputDataLength);

        DWORD dwBytesReturned {0};
        auto hRes = ::FilterSendMessage(
            Context.hPort.get(),
            Message.get(),
            MessageSize,
            OutputData,
            OutputDataLength,
            &dwBytesReturned);
        if ( hRes != S_OK )
        {
            //err(L"FilterSendMessage() failed with %08x", hRes);
            return false;
        }

        return true;
    }


    bool
    Uninstall()
    {
        SERVICE_STATUS_PROCESS ssp;
        DWORD dwStartTime = GetTickCount();
        DWORD dwBytesNeeded;
        DWORD dwTimeout = 30000;
        if (!QueryServiceStatusEx(Context.hService.get(), SC_STATUS_PROCESS_INFO, (LPBYTE)&ssp, sizeof(SERVICE_STATUS_PROCESS), &dwBytesNeeded))
        {
            //perror(L"QueryServiceStatusEx failed");
            return false;
        }
        if ( ssp.dwCurrentState == SERVICE_STOPPED )
        {
            //ok(L"Service is already stopped.");
            return true;
        }
        if ( !ControlService(Context.hService.get(),SERVICE_CONTROL_STOP, (LPSERVICE_STATUS)&ssp) )
        {
            DWORD dwError = ::GetLastError();
            if ( dwError != ERROR_SERVICE_NOT_ACTIVE && dwError != ERROR_SERVICE_CANNOT_ACCEPT_CTRL )
            {
                //perror(L"ControlService failed");
                return false;
            }
            //warn(L"Service is already stopping or stopped");
        }
        while ( ssp.dwCurrentState != SERVICE_STOPPED )
        {
            Sleep(ssp.dwWaitHint > 0 ? ssp.dwWaitHint : 1000);  // 최소 1초 대기
            if ( !QueryServiceStatusEx(Context.hService.get(),SC_STATUS_PROCESS_INFO,(LPBYTE)&ssp,sizeof(SERVICE_STATUS_PROCESS), & dwBytesNeeded) )
            {
                //perror(L"QueryServiceStatusEx failed");
                return false;
            }
            if ( ssp.dwCurrentState == SERVICE_STOPPED )
            {
                ok(L"CanaryMonitor Service stopped successfully.");
                break;
            }
            if ( GetTickCount() - dwStartTime > dwTimeout ) 
            {
                //err(L"Service stop timed out.");
                return false;
            }
            
        }
        return true;
    }

    bool
    Delete()
    {
        if ( !DeleteService(Context.hService.get()) )
        {
            DWORD dwError = ::GetLastError();
            if ( dwError == ERROR_SERVICE_MARKED_FOR_DELETE )
            {
                //warn(L"Service already marked for deletion - will be removed on next reboot");
                return true; 
            }
            //perror(L"DeleteService failed");
            return false;
        }
        ok(L"CanaryMonitor Service deleted successfully.");
        return true;
    }

} 

GlobalContext::~GlobalContext()
{
    if (pSharedData)
    {
        ::UnmapViewOfFile(pSharedData);
        pSharedData = nullptr;
        //dbg(L"Sharedf memory unmapped");
    }
    if ( hService )
    {
        //dbg("Stopping driver");
        if ( !Driver::Uninstall() )
        {
            //err(L"Failed to uninstall");
        }
        //dbg(L"Deleting driver service...");
        if ( !Driver::Delete() )
        {
            //err(L"Failed to delete the service.");
        }
    }
}

BOOL
HandlerRoutine(DWORD CtrlType)
{
    switch ( CtrlType )
    {
    case CTRL_C_EVENT:
    case CTRL_BREAK_EVENT:
    case CTRL_CLOSE_EVENT:
        break;

    default:
        //err(L"Unknown CtrlType=%x", CtrlType);
        return FALSE;
    }

    //dbg(L"Received ShutDown event");
    if ( !::SetEvent(Context.hShutdownEvent.get()) )
    {
        //perror(L"SetEvent()");
    }

    return TRUE;
}

// IRP 타입을 문자열로 변환하는 헬퍼 함수
const wchar_t* GetIrpTypeName(ULONG irpType, ULONG fileInfoClass = 0) {
    switch (irpType) {
        case 0x00: return L"CREATE";
        case 0x03: return L"READ";
        case 0x04: return L"WRITE";
        case 0x12: return L"CLEANUP";
        case 0x06:
            if (fileInfoClass == 13 || fileInfoClass == 64)
                return L"DELETE";
            else if (fileInfoClass == 10 || fileInfoClass == 65)
                return L"RENAME";
            else
                return L"SETINFO";
        default: return L"UNKNOWN";
    }
}

int
MainLoop()
{
    //info(L"Starting ransomware detection loop with SHARED MEMORY...");
    info(L"Waiting for ransomware to touch canary files...");

    const std::array Handles {
        Context.hShutdownEvent.get(),
        Context.hActivityEvent.get(),
    };

    while ( true )
    {
        DWORD dwRes = ::WaitForMultipleObjects(Handles.size(), Handles.data(), false, 100 ) - WAIT_OBJECT_0;
        switch ( dwRes )
        {
        case WAIT_TIMEOUT:
            if ( Context.pSharedData )
            {
                PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;
                LONG currentRead = pQueue->ReadPos;
                LONG currentWrite = pQueue->WritePos;

                if (currentRead < currentWrite)
                {
                    //warn(L"Event not received, but data found in queue! (Read=%d, Write=%d)", currentRead, currentWrite);
                    goto ProcessDetection; // case 1 로직으로 이동
                }
            }
            continue; // 다시 대기
        case WAIT_FAILED:
            err(L"Received event=%x, leaving", dwRes);
            return -1;
        case 0:
            //ok(L"Received termination event");
            return 0;
        case 1:
            ProcessDetection:
            if ( Context.pSharedData )
            {
                // 큐 타입캐스팅
                PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;

                // 큐에서 모든 대기 중인 이벤트 소비
                int processedCount = 0;
                const int MAX_BATCH_SIZE = 100; // 무한 루프 방지

                // 큐에 이벤트가 있는 동안 계속 처리
                while (processedCount < MAX_BATCH_SIZE)
                {
                    // 매 루프마다 최신 값을 읽음 (race condition 방지)
                    LONG currentRead = pQueue->ReadPos;
                    LONG currentWrite = pQueue->WritePos;

                    if (currentRead >= currentWrite)
                    {
                        break; // 더 이상 처리할 이벤트가 없음
                    }

                    // 큐에서 이벤트 데이터 추출
                    LONG readIndex = currentRead % CANARY_QUEUE_SIZE;
                    PCANARY_EVENT pEvent = &pQueue->Events[readIndex];

                    // 로컬 변수에 복사 (race condition 방지)
                    ULONG pid = pEvent->SuspendedPid;
                    ULONG irpType = pEvent->IrpType;
                    ULONG fileInfoClass = pEvent->FileInformationClass;
                    ULONG needResume = pEvent->NeedsResume;
                    WCHAR processName[64];
                    WCHAR filePath[128];
                    wcscpy_s(processName, pEvent->ProcessName);
                    wcscpy_s(filePath, pEvent->CanaryFilePath);
                    const wchar_t* displayName = (processName[0] != L'\0') ? processName : L"<unknown>";

                    // ReadPos 증가 (다음 이벤트로 이동)
                    // 원자적으로 증가시켜 다른 스레드와의 경쟁 방지
                    LONG nextRead = currentRead + 1;
                    pQueue->ReadPos = nextRead;
                    processedCount++;

                    if (pQueue->OverflowCount > 0) {
                        //warn(L"WARNING: Queue overflow count = %lu (some events were overwritten)", pQueue->OverflowCount);
                    }

                    // 이미 suspend된 프로세스인지 확인 (중복 suspend 방지)
                    if (g_SuspendTracker.IsAlreadySuspended(pid))
                    {
                        //warn(L"Process %lu is ALREADY SUSPENDED - ignoring duplicate detection", pid);
                        continue;  // 다음 이벤트로
                    }

                    // 서명 검증 통과한 프로세스인지 확인 (로그 출력 방지)
                    if (g_TrustedTracker.IsTrusted(pid))
                    {
                        // 서명 검증 통과한 프로세스는 로그 출력 없이 조기 필터링
                        // 프로세스가 여전히 유효한지 확인
                        HANDLE hProcCheck = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
                        if (!hProcCheck)
                        {
                            // 프로세스가 종료되었으면 추적에서 제거
                            g_TrustedTracker.RemoveIfInvalid(pid);
                        }
                        else
                        {
                            ::CloseHandle(hProcCheck);
                        }
                        continue;  // 로그 출력 없이 다음 이벤트로
                    }

                    // CREATE/READ IRP 제한 체크 (Suspend 전에!)
                    if ( !g_IrpCounter.ShouldProcessIrp(pid, irpType) )
                    {
                        //warn(L"IRP limit exceeded for PID %lu - ignoring (no suspend/dump)", pid);
                        continue;  // 다음 이벤트로
                    }

                    wil::unique_handle hProcess {
                    ::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME, false, pid)};

                    if ( !hProcess )
                    {
                        //perror(L"OpenProcess()");
                        //warn(L"Process already suspended or no longer exists");
                        g_SuspendTracker.RemoveIfInvalid(pid);
                        g_TrustedTracker.RemoveIfInvalid(pid);
                        continue;  // 다음 이벤트로
                    }

                    // CanaryMonitor.exe는 자체 프로세스이므로 항상 화이트리스트
                    // 1. 현재 프로세스 PID 직접 비교 (가장 확실한 방법)
                    // 2. 프로세스 이름 비교 (백업)
                    if (pid == g_CanaryMonitorPid || 
                        _wcsicmp(displayName, L"CanaryMonitor.exe") == 0 || 
                        _wcsicmp(displayName, L"CanaryMonitor") == 0 ||
                        wcsstr(displayName, L"CanaryMonitor") != nullptr)
                    {
                        // CanaryMonitor.exe는 신뢰된 프로세스로 등록 (로그 출력 없이)
                        g_TrustedTracker.MarkAsTrusted(pid);
                        g_IrpCounter.ResetProcessCount(pid);
                        continue;  // 다음 이벤트로 (suspend/dump 생략, 로그 출력 없음)
                    }

                    std::wstring imagePath;
                    std::wstring signatureReason;
                    bool signatureValid = false;
                    
                    // 프로세스 이미지 경로 가져오기
                    if (GetProcessImagePath(hProcess.get(), imagePath))
                    {
                        // 서명 검증 (실패 이유도 함께 저장)
                        signatureValid = VerifyFileSignature(imagePath, &signatureReason);
                        if (signatureValid)
                        {
                            // 서명 검증 통과한 프로세스를 신뢰된 프로세스로 등록
                            g_TrustedTracker.MarkAsTrusted(pid, imagePath);
                            g_IrpCounter.ResetProcessCount(pid);
                            continue;  // 다음 이벤트로 (suspend/dump 생략)
                        }
                    }
                    else
                    {
                        signatureReason = L"Path unavailable";
                    }

                    // 해시 화이트리스트 검증 (서명 검증 실패 시)
                    bool hashWhitelistHit = false;
                    std::wstring fileHashHex;
                    std::wstring hashStatus = L"N/A";
                    
                    if (!imagePath.empty())
                    {
                        if ( ComputeFileSha256(imagePath, fileHashHex) )
                        {
                            if ( IsProcessHashWhitelisted(fileHashHex) )
                            {
                                // 해시 화이트리스트에 있는 프로세스도 신뢰된 프로세스로 등록
                                g_TrustedTracker.MarkAsTrusted(pid, imagePath);
                                g_IrpCounter.ResetProcessCount(pid);
                                hashWhitelistHit = true;
                                hashStatus = L"Whitelisted";
                            }
                            else
                            {
                                hashStatus = L"Not whitelisted";
                            }
                        }
                        else
                        {
                            hashStatus = L"Compute failed";
                        }
                    }
                    
                    if (signatureReason.empty())
                    {
                        signatureReason = L"Invalid";
                    }

                    // 해시 화이트리스트도 통과하지 못한 경우에만 로그 출력
                    if ( hashWhitelistHit )
                    {
                        // 화이트리스트 통과 시 로그 출력 없이 조기 종료
                        continue; // suspend/dump 생략
                    }
                    else
                    {
                        // DETECTION 로그 출력 (signature, hash 정보 제거)
                        ok(L"[DETECTION] PID=%lu, Process=%s", pid, displayName);
                    }

                    NTSTATUS suspendStatus = NtSuspendProcess(hProcess.get());
                    if ( NT_SUCCESS(suspendStatus) )
                    {
                        ok(L"[SUSPEND] Success - PID=%lu, Process=%s", pid, displayName);
                        g_SuspendTracker.MarkAsSuspended(pid);
                    }
                    else
                    {
                        err(L"[SUSPEND] Failed (Status=0x%08X) - PID=%lu, Process=%s", suspendStatus, pid, displayName);
                        continue;  // 다음 이벤트로
                    }

                    if (irpType == 0x04 || irpType == 0x12)  // IRP_MJ_WRITE or IRP_MJ_CLEANUP
                    {
                        //ok(L"[VERIFY] Starting file verification for NT path: %s", filePath);

                        bool fileUnchanged = VerifyCanaryFile(filePath);

                        if (fileUnchanged)
                        {
                            //ok(L"File unchanged - False alarm! Resuming process %lu", pid);
                            ResumeProcessIfNeeded(hProcess.get(), pid, 1);
                            continue;  // 다음 이벤트로
                        }
                        else
                        {
                            //err(L"FILE MODIFIED DETECTED! Ransomware encryption confirmed!");
                        }
                    }

                    // DUMP 로그는 성공/실패 시에만 출력 (생성 중 메시지 제거)

                    const wchar_t* irpName = GetIrpTypeName(irpType, fileInfoClass);

                    std::wstring safeProcessName = displayName;
                    if (safeProcessName.empty())
                    {
                        safeProcessName = L"unknown";
                    }
                    for (auto& ch : safeProcessName)
                    {
                        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' ||
                            ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|')
                        {
                            ch = L'_';
                        }
                    }

                    std::wstring dumpName = std::format(L"{}_{}_{}_{}.dmp", pid, safeProcessName, irpName, dumpSerial);
                    std::filesystem::path mzDir = L"C:\\Windows\\Temp\\MZ";
                    if (!std::filesystem::exists(mzDir)) {
                        std::filesystem::create_directories(mzDir);
                    }
                    std::filesystem::path DumpFilePath = mzDir / dumpName;
                    

                    wil::unique_handle hDumpFile {::CreateFileW(
                        DumpFilePath.c_str(),
                        GENERIC_WRITE,
                        0,
                        nullptr,
                        CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL,
                        nullptr)};
                    if ( !hDumpFile )
                    {
                        //perror(L"CreateFileW()");
                        err(L"[DUMP] Failed to create dump file - resuming process anyway");
                        ResumeProcessIfNeeded(hProcess.get(), pid, needResume);
                        continue;  // 다음 이벤트로
                    }

                    MINIDUMP_EXCEPTION_INFORMATION ExceptionParam {};
                    MINIDUMP_USER_STREAM_INFORMATION UserStreamParam {};

                     if ( ::MiniDumpWriteDump(
                             hProcess.get(),
                             pid,
                             hDumpFile.get(),
                             (MINIDUMP_TYPE)(MINIDUMP_TYPE::MiniDumpNormal | MINIDUMP_TYPE::MiniDumpWithDataSegs |
                                             MINIDUMP_TYPE::MiniDumpWithHandleData | MINIDUMP_TYPE::MiniDumpWithFullMemory),
                             &ExceptionParam,
                             &UserStreamParam,
                             nullptr) )
                     {
                        // Dump 성공
                        ok(L"[DUMP] Success - PID=%lu dumped to: '%s'",pid, DumpFilePath.c_str());
                        //ok(L"PID=%lu dumped to: '%s'", pid, DumpFilePath.c_str());
                        //ok(L"NEXT STEP: Analyze this dump file to extract encryption keys");
                        dumpSerial++;
                        ResumeProcessIfNeeded(hProcess.get(), pid, needResume);
                    }
                    else
                    {
                        //perror(L"MiniDumpWriteDump()");
                        err(L"[DUMP] MiniDumpWriteDump failed for PID=%lu (Error=%lu)", pid, GetLastError());
                        dumpSerial++;
                        ResumeProcessIfNeeded(hProcess.get(), pid, needResume);
                    }
                }
                /*
                if (processedCount > 0) {
                    ok(L"Batch processed %d events from queue", processedCount);
                }
                */

                // EventFlag 초기화 (모든 이벤트 처리 완료 후)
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


int
wmain(int argc, const wchar_t* argv)
{
    // 해시 화이트리스트 초기화 (설정 파일 로드)
    InitializeHashWhitelist();

    if ( !Driver::Extract() )
    {
        err(L"Driver extraction failed");
        return -1;
    }

    if ( !Driver::Install() )
    {
        err(L"Driver installation failed");
        return -1;
    }

    if ( !Driver::Load() )
    {
        err(L"Driver loading failed");
        return -1;
    }

    if ( !Driver::Open() )
    {
        err(L"Driver open failed");
        return -1;
    }

    if ( !Driver::OpenSharedMemory() )
    {
        err(L"Shared memory open failed");
        return -1;
    }

    if ( Context.pSharedData )
    {
        PCANARY_SHARED_QUEUE pQueue = (PCANARY_SHARED_QUEUE)Context.pSharedData;
        pQueue->WritePos = 0;
        pQueue->ReadPos = 0;
        pQueue->EventFlag = 0;
        pQueue->TotalDetections = 0;
        pQueue->OverflowCount = 0;
        //ok(L"Shared memory queue initialized (Read=0, Write=0)");
    }

    if ( !Driver::Ioctl(Comms::Ioctl::SetActivityEvent, Context.hActivityEvent.addressof(), sizeof(HANDLE)) )
    {
        err(L"Driver ioctl failed");
        return -1;
    }

    // 현재 실행 중인 CanaryMonitor 프로세스의 PID 저장
    g_CanaryMonitorPid = static_cast<ULONG>(::GetCurrentProcessId());
    //ok(L"CanaryMonitor PID: %lu", g_CanaryMonitorPid);

    //ok(L"Handshake with driver done...");
    if ( !::SetConsoleCtrlHandler((PHANDLER_ROUTINE)HandlerRoutine, true) )
    {
        perror(L"SetConsoleCtrlHandler()");
        return -1;
    }
    //ok(L"Starting main monitoring loop...");
    //ok(L"IRP Counter Manager initialized");
    auto bRes = MainLoop();
    if ( !::SetConsoleCtrlHandler((PHANDLER_ROUTINE)HandlerRoutine, false) )
    {
        perror(L"SetConsoleCtrlHandler()");
    }
    //ok(L"MainLoop exited");
    //g_IrpCounter.PrintCounts();  // 디버깅용
    return bRes;
}
