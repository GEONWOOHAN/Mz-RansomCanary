// UniversalCryptGenRandomMonitor.cpp
// 32/64비트 통합 모니터 (성능개선판)
// - 화이트리스트: unordered_set + 확장자 제거 매칭(O(1))
// - 로깅: 비동기 로그 쓰레드(버퍼링, 콘솔/파일 동시), 유닛버퍼 해제
// - 인젝션: 64비트/32비트 재시도 + 백오프 + 오류 코드 상세 로그
// - EnumProcs: 경량화(64비트 판별은 신규 PID에서만 지연 수행)

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <conio.h>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <set>
#include <unordered_set>
#include <unordered_map>
#include <deque>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <atomic>
#include <algorithm>
#include <cctype>
#include <chrono>
#include <shlwapi.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")
#include "CryptoNotify.h"
#include <WinTrust.h>
#include <SoftPub.h>
#include <ImageHlp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <mscat.h>
#define HP_HASHVALUE 0x0002

#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
//#pragma comment(lib, "mscat.lib")

// sstream 포함: GEMINI JSON 파싱 등을 위해 사용
#include <sstream>
// =============================================================
// [추가] 누락된 전역 변수 및 뮤텍스 정의
// =============================================================
#include <mutex>
#include <unordered_set>
#include <string>
#include <vector>


// 파일 복사본 경로 캐시 (이미 코드에 있다면 중복 선언 주의)
// static std::mutex g_lastCopyMutex;
// static std::unordered_map<std::string, std::wstring> g_lastCopyByName;
// NTSTATUS가 시스템 헤더에 없을 때 정의. NtCreateThreadEx 사용 시 필요.

// ===== HashLookup API 유틸 =====
// 해시룩업 API 응답 구조체
// ===== HashLookup API 유틸 =====
struct HashLookupResult {
    bool found;
    std::string filename;
    std::string filesize;
    std::string productname;
    std::string md5;
    std::string sha1;
    std::string errorMsg;
    long long elapsed_ns;
};

static bool IsValidSha256(const std::string& s) {
    if (s.size() != 64) return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
        });
}

// 간단 JSON 문자열 필드 추출 ("Key": "Value")
static bool ExtractJsonString(const std::string& json, const std::string& key, std::string& out) {
    const std::string pat = "\"" + key + "\"";
    size_t pos = json.find(pat);
    if (pos == std::string::npos) return false;

    pos = json.find(':', pos + pat.size());
    if (pos == std::string::npos) return false;

    // 공백 스킵
    while (pos < json.size() && (json[pos] == ':' || std::isspace((unsigned char)json[pos])))
        ++pos;

    if (pos >= json.size() || json[pos] != '"') {
        // 값이 문자열이 아닐 수도 있음(숫자 등). 여기선 문자열만 처리.
        return false;
    }
    ++pos;

    size_t end = pos;
    while (end < json.size()) {
        if (json[end] == '"' && json[end - 1] != '\\') break;
        ++end;
    }
    if (end >= json.size()) return false;

    out = json.substr(pos, end - pos);
    return true;
}

// WinHTTP handle RAII
struct WinHttpHandle {
    HINTERNET h{ nullptr };
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET handle) : h(handle) {}
    ~WinHttpHandle() { if (h) WinHttpCloseHandle(h); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    WinHttpHandle(WinHttpHandle&& other) noexcept : h(other.h) { other.h = nullptr; }
    WinHttpHandle& operator=(WinHttpHandle&& other) noexcept {
        if (this != &other) {
            if (h) WinHttpCloseHandle(h);
            h = other.h;
            other.h = nullptr;
        }
        return *this;
    }
    operator HINTERNET() const { return h; }
    bool valid() const { return h != nullptr; }
};

static HashLookupResult QueryHashLookupAPI(const std::string& sha256_hex) {
    HashLookupResult result{};
    result.found = false;
    result.elapsed_ns = 0;

    const auto start = std::chrono::high_resolution_clock::now();

    auto finish = [&]() {
        const auto end = std::chrono::high_resolution_clock::now();
        result.elapsed_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
        return result;
        };

    if (!IsValidSha256(sha256_hex)) {
        result.errorMsg = "Invalid SHA-256 format";
        return finish();
    }

    WinHttpHandle hSession(WinHttpOpen(
        L"CryptoMonitor/1.0",
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0));

    if (!hSession.valid()) {
        result.errorMsg = "WinHttpOpen failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    WinHttpHandle hConnect(WinHttpConnect(
        hSession,
        L"hashlookup.circl.lu",
        INTERNET_DEFAULT_HTTPS_PORT,
        0));

    if (!hConnect.valid()) {
        result.errorMsg = "WinHttpConnect failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    const std::wstring query_path = L"/lookup/sha256/" +
        std::wstring(sha256_hex.begin(), sha256_hex.end());

    WinHttpHandle hRequest(WinHttpOpenRequest(
        hConnect,
        L"GET",
        query_path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        nullptr,
        WINHTTP_FLAG_SECURE));

    if (!hRequest.valid()) {
        result.errorMsg = "WinHttpOpenRequest failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    // 타임아웃(ms)
    WinHttpSetTimeouts(hRequest, 3000, 3000, 3000, 5000);

    // 응답을 JSON으로 받고 싶다는 힌트
    const wchar_t* headers = L"Accept: application/json\r\n";

    if (!WinHttpSendRequest(
        hRequest,
        headers,
        (DWORD)-1,
        WINHTTP_NO_REQUEST_DATA,
        0,
        0,
        0)) {
        result.errorMsg = "WinHttpSendRequest failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    if (!WinHttpReceiveResponse(hRequest, nullptr)) {
        result.errorMsg = "WinHttpReceiveResponse failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(
        hRequest,
        WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_HEADER_NAME_BY_INDEX,
        &status,
        &statusSize,
        WINHTTP_NO_HEADER_INDEX)) {
        result.errorMsg = "WinHttpQueryHeaders(status) failed, GLE=" + std::to_string(GetLastError());
        return finish();
    }

    if (status == 404) {
        result.errorMsg = "Hash not found";
        return finish();
    }
    if (status == 429 || status >= 500) {
        result.errorMsg = "Server busy/error HTTP " + std::to_string(status);
        return finish();
    }
    if (status != 200) {
        result.errorMsg = "HTTP error " + std::to_string(status);
        return finish();
    }

    // 응답 읽기
    std::string response;

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hRequest, &avail)) {
            result.errorMsg = "WinHttpQueryDataAvailable failed, GLE=" +
                std::to_string(GetLastError());
            return finish();
        }
        if (avail == 0)
            break;

        std::string buf;
        buf.resize(avail);

        DWORD read = 0;
        if (!WinHttpReadData(hRequest, &buf[0], avail, &read)) {
            result.errorMsg = "WinHttpReadData failed, GLE=" +
                std::to_string(GetLastError());
            return finish();
        }

        if (read == 0)
            break;

        response.append(buf.c_str(), read);
    }


    // JSON 파싱(최소 보강)
    if (response.find("\"FileName\"") != std::string::npos) {
        result.found = true;
        ExtractJsonString(response, "FileName", result.filename);
        ExtractJsonString(response, "FileSize", result.filesize);
        ExtractJsonString(response, "ProductName", result.productname);
        ExtractJsonString(response, "MD5", result.md5);
        ExtractJsonString(response, "SHA1", result.sha1);
    }

    return finish();
}

// ===== GEMINI 분석 유틸 =====
// GEMINI 실행 결과를 담는 구조체
struct GeminiResult {
    int exit_code = -1;
    std::string stdout_text;
    DWORD elapsed_ms = 0;
};

// 간단한 JSON 필드 추출: "key": "value" 또는 숫자/리터럴
static std::string ExtractJsonFieldSimple(const std::string& s, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    size_t p = s.find(pat);
    if (p == std::string::npos) return "";
    p = s.find(':', p + pat.size());
    if (p == std::string::npos) return "";
    ++p;
    while (p < s.size() && std::isspace((unsigned char)s[p])) ++p;
    if (p >= s.size()) return "";

    if (s[p] == '"') {
        ++p;
        std::string out;
        while (p < s.size()) {
            if (s[p] == '"' && (p == 0 || s[p - 1] != '\\')) break;
            if (s[p] == '\\' && p + 1 < s.size()) {
                // 다음 글자 그대로 넣기(최소 처리)
                ++p;
            }
            out.push_back(s[p]);
            ++p;
        }
        return out;
    }

    size_t q = p;
    while (q < s.size() && s[q] != ',' && s[q] != '}' && !std::isspace((unsigned char)s[q])) ++q;
    return s.substr(p, q - p);
}

// HANDLE RAII
struct AutoHandle {
    HANDLE h{ NULL };
    AutoHandle() = default;
    explicit AutoHandle(HANDLE x) : h(x) {}
    ~AutoHandle() { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    AutoHandle(const AutoHandle&) = delete;
    AutoHandle& operator=(const AutoHandle&) = delete;
    AutoHandle(AutoHandle&& o) noexcept : h(o.h) { o.h = NULL; }
    AutoHandle& operator=(AutoHandle&& o) noexcept {
        if (this != &o) {
            if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
            h = o.h;
            o.h = NULL;
        }
        return *this;
    }
    bool valid() const { return h && h != INVALID_HANDLE_VALUE; }
    operator HANDLE() const { return h; }
};

// 파이프에 남은 데이터 최대한 읽기
static void DrainPipeToString(HANDLE hRead, std::string& out) {
    const DWORD bufSize = 4096;
    char buffer[bufSize];
    for (;;) {
        DWORD avail = 0;
        if (!PeekNamedPipe(hRead, NULL, 0, NULL, &avail, NULL) || avail == 0)
            break;

        DWORD toRead = (avail > bufSize) ? bufSize : avail;
        DWORD readBytes = 0;
        if (!ReadFile(hRead, buffer, toRead, &readBytes, NULL) || readBytes == 0)
            break;

        out.append(buffer, buffer + readBytes);
    }
}

// GEMINI.exe 호출 및 결과 캡처
static GeminiResult RunGeminiAnalysis(
    const std::wstring& geminiExePath,
    const std::wstring& targetFilePath,
    DWORD timeout_ms
) {
    GeminiResult res;
    // 64비트 틱 카운트 사용 (오버플로우 방지)
    const ULONGLONG startTick = GetTickCount64();

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    HANDLE rawRead = NULL, rawWrite = NULL;
    if (!CreatePipe(&rawRead, &rawWrite, &sa, 0)) {
        res.exit_code = -1;
        res.stdout_text = "";
        res.elapsed_ms = 0;
        return res;
    }

    AutoHandle hRead(rawRead);
    AutoHandle hWrite(rawWrite);

    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;
    si.wShowWindow = SW_HIDE;

    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + geminiExePath + L"\" \"" + targetFilePath + L"\"";

    BOOL ok = CreateProcessW(
        geminiExePath.c_str(),
        &cmd[0],
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi
    );

    hWrite = AutoHandle(NULL); // 파이프 닫기

    if (!ok) {
        res.exit_code = -1;
        res.stdout_text = "";
        res.elapsed_ms = static_cast<DWORD>(GetTickCount64() - startTick);
        return res;
    }

    AutoHandle hProc(pi.hProcess);
    AutoHandle hThread(pi.hThread);

    std::string output;

    for (;;) {
        DrainPipeToString(hRead, output);

        DWORD code = STILL_ACTIVE;
        if (GetExitCodeProcess(hProc, &code) && code != STILL_ACTIVE) {
            DrainPipeToString(hRead, output);
            res.exit_code = (int)code;
            break;
        }

        // 타임아웃 체크 (GetTickCount64 사용)
        if ((GetTickCount64() - startTick) > timeout_ms) {
            TerminateProcess(hProc, 0xFFFFFFFF);
            WaitForSingleObject(hProc, 2000);
            DrainPipeToString(hRead, output);
            res.exit_code = 2; // timeout
            break;
        }

        Sleep(30);
    }

    res.stdout_text = output;
    res.elapsed_ms = static_cast<DWORD>(GetTickCount64() - startTick);
    return res;
}

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shlwapi.lib")

// ===== 로그 매크로 =====
#define LOG_LINE(msg) \
    do { \
        std::string _m = "[" + Now() + "] " + (msg); \
        gLog.log(_m); \
    } while (0)

// ===== 설정 =====
#define LOG_TO_CONSOLE 1

constexpr wchar_t kLogPath[] = L".\\monitor.log";
constexpr int     kPollIntervalMs = 400;
constexpr int     kInjectRetry = 1;
constexpr DWORD   kRemoteThreadWaitMs = 15000;
constexpr DWORD   kHelperWaitMs = 20000;
constexpr DWORD   kRetryBackoffMs = 200;

// ===== 드라이버 =====
constexpr wchar_t kDriverServiceName[] = L"mzmz";
constexpr wchar_t kDriverDevicePath[] = L"\\\\.\\mzmz";

struct ProcessInfo {
    DWORD pid = 0;
    ULONGLONG createTime = 0;   // PID 재사용 방지용
    std::string name;
    std::string path;
    bool is64bit = false;
};
static ULONGLONG GetProcessCreateTime(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;

    FILETIME ftCreate{}, ftExit{}, ftKernel{}, ftUser{};
    ULONGLONG t = 0;

    if (GetProcessTimes(h, &ftCreate, &ftExit, &ftKernel, &ftUser)) {
        ULARGE_INTEGER ui;
        ui.LowPart = ftCreate.dwLowDateTime;
        ui.HighPart = ftCreate.dwHighDateTime;
        t = ui.QuadPart;
    }
    CloseHandle(h);
    return t;
}

static std::string Now() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char b[64];
    sprintf_s(
        b, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    );
    return b;
}

static void EnableSeDebug() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return;

    LUID luid{};
    if (!LookupPrivilegeValue(nullptr, SE_DEBUG_NAME, &luid)) {
        CloseHandle(tok);
        return;
    }

    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    // 반드시 확인
    if (GetLastError() != ERROR_SUCCESS) {
        // 권한 획득 실패
    }

    CloseHandle(tok);
}

// =============================================================
// [수정됨] 유니코드 -> 멀티바이트 변환 (데이터 손실 경고 해결)
// =============================================================
static std::string AfromW(const wchar_t* ws) {
    if (!ws) return "";

    // 길이 계산 (-1을 넣으면 null 종료 문자 포함하여 계산)
    int len = WideCharToMultiByte(CP_UTF8, 0, ws, -1, nullptr, 0, nullptr, nullptr);
    if (len <= 1) return "";

    std::string s;
    // [경고 해결] static_cast<size_t>로 명시적 변환
    s.resize(static_cast<size_t>(len) - 1);

    WideCharToMultiByte(CP_UTF8, 0, ws, -1, &s[0], len, nullptr, nullptr);
    return s;
}
// ===== 초고속 비동기 로거 =====
class AsyncLogger {
public:
    AsyncLogger() : stop_(false) {
        file_.open(kLogPath, std::ios::out | std::ios::app | std::ios::binary);
        worker_ = std::thread([this] { run(); });
    }

    ~AsyncLogger() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            stop_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable())
            worker_.join();

        // 최종 플러시 (worker 종료 후, mutex 보호)
        std::lock_guard<std::mutex> lk(mu_);
        flushUnlocked();
        if (file_.is_open())
            file_.close();
    }

    void log(const std::string& line) {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stop_) return;
            q_.push_back(line);
        }
        cv_.notify_one();
    }

private:
    void run() {
        for (;;) {
            std::deque<std::string> local;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait_for(
                    lk,
                    std::chrono::milliseconds(150),
                    [this] { return stop_ || !q_.empty(); }
                );

                if (!q_.empty())
                    local.swap(q_);

                if (stop_ && local.empty())
                    break;
            }

            for (auto& s : local) {
#if LOG_TO_CONSOLE
                std::cout << s << '\n';
#endif
                if (file_.is_open())
                    file_ << s << '\n';
            }

            if (file_.is_open())
                file_.flush();
        }
    }

    // mu_ 잡힌 상태에서만 호출
    void flushUnlocked() {
        for (auto& s : q_) {
#if LOG_TO_CONSOLE
            std::cout << s << '\n';
#endif
            if (file_.is_open())
                file_ << s << '\n';
        }
        q_.clear();
        if (file_.is_open())
            file_.flush();
    }

private:
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::string> q_;
    std::thread worker_;
    bool stop_;
    std::ofstream file_;
};

static AsyncLogger gLog;

// ===== 드라이버/프로세스 전역 =====
static HANDLE g_DriverHandle = INVALID_HANDLE_VALUE;
static std::atomic<bool> g_DriverRunning(true);
static std::thread g_DriverListener;

// PID 재사용 방지용 키
struct PidKey {
    DWORD pid;
    ULONGLONG createTime;
    bool operator==(const PidKey& o) const {
        return pid == o.pid && createTime == o.createTime;
    }
};

struct PidKeyHash {
    size_t operator()(const PidKey& k) const noexcept {
        return (size_t(k.pid) << 1) ^ size_t(k.createTime);
    }
};

static std::unordered_set<PidKey, PidKeyHash> gInjected;
static std::unordered_set<PidKey, PidKeyHash> gProcessed;
static std::mutex gPidMutex;
static std::unordered_set<DWORD> gInjectedPidOnly;
static std::unordered_set<DWORD> gProcessedPidOnly;

// 카나리 모니터 실행
// 카나리 모니터 실행 (중복 실행 방지)
void RunCanaryMonitor() {
    static std::atomic<bool> gCanaryLaunched{ false };
    if (gCanaryLaunched.exchange(true)) {
        LOG_LINE("[CANARY] Already launched, skipping");
        return;
    }

    wchar_t exePath[MAX_PATH]{};
    DWORD len = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) {
        LOG_LINE("[CANARY] GetModuleFileNameW failed");
        return;
    }

    std::wstring dir(exePath);
    size_t pos = dir.find_last_of(L"\\/");
    if (pos == std::wstring::npos) {
        LOG_LINE("[CANARY] Failed to determine executable directory");
        return;
    }
    dir = dir.substr(0, pos + 1);

    std::wstring canaryPath;
    bool found = false;

    // 1) 정확한 이름 우선
    std::wstring testPath = dir + L"canarymonitor.exe";
    DWORD attr = GetFileAttributesW(testPath.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES &&
        !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        canaryPath = testPath;
        found = true;
        LOG_LINE("[CANARY] Found: canarymonitor.exe (exact match)");
    }

    // 2) fallback: 디렉토리 스캔 (대소문자 무시)
    if (!found) {
        WIN32_FIND_DATAW fd{};
        HANDLE hFind = FindFirstFileW((dir + L"*.exe").c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    continue;

                std::wstring lower = fd.cFileName;
                std::transform(lower.begin(), lower.end(), lower.begin(), ::towlower);
                if (lower == L"canarymonitor.exe") {
                    canaryPath = dir + fd.cFileName;
                    found = true;
                    LOG_LINE("[CANARY] Found (case-insensitive): " + AfromW(fd.cFileName));
                    break;
                }
            } while (FindNextFileW(hFind, &fd));
            FindClose(hFind);
        }
    }

    if (!found) {
        LOG_LINE("[CANARY] canarymonitor.exe not found in directory: " + AfromW(dir.c_str()));
        return;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    std::wstring cmdLine = L"\"" + canaryPath + L"\"";
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    BOOL ok = CreateProcessW(
        canaryPath.c_str(),
        cmdBuf.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP,
        nullptr,
        nullptr,
        &si,
        &pi
    );

    if (ok) {
        LOG_LINE("[CANARY] Launched: " + AfromW(canaryPath.c_str()) +
            " (PID: " + std::to_string(pi.dwProcessId) + ")");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    else {
        DWORD err = GetLastError();
        LOG_LINE("[CANARY] CreateProcess failed (GLE: " + std::to_string(err) + ")");
    }
}


// === 새 복사본 추적 ===
static std::unordered_map<std::string, std::wstring> g_lastCopyByName;
static std::mutex g_lastCopyMutex;

// 경로가 파일인지 최소 검증
static bool IsValidFilePath(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) return false;
    return true;
}

// 복사본과 후킹 결과(json/txt)를 삭제
static void DeleteCopyAndHookFiles(const std::wstring& copyPath) {
    if (!IsValidFilePath(copyPath))
        return;

    std::wstring base = copyPath;
    size_t dot = base.find_last_of(L'.');
    if (dot != std::wstring::npos)
        base = base.substr(0, dot);

    const std::wstring paths[] = {
        base + L".json",
        base + L".txt",
        copyPath + L".json",
        copyPath + L".txt",
        copyPath
    };

    for (const auto& p : paths) {
        DeleteFileW(p.c_str());
    }

    // Mutex 보호 범위를 블록 {}으로 명확히 지정
    {
        std::lock_guard<std::mutex> lk(g_lastCopyMutex);

        // 반복자를 안전하게 사용하여 삭제
        for (auto it = g_lastCopyByName.begin(); it != g_lastCopyByName.end(); ) {
            if (it->second == copyPath) {
                it = g_lastCopyByName.erase(it);
            }
            else {
                ++it;
            }
        }
    } // 여기서 lock_guard 소멸 (잠금 해제)
}

// JSON 문자열 최소 escape
static std::string JsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n";  break;
        case '\r': out += "\\r";  break;
        case '\t': out += "\\t";  break;
        default:   out += c;      break;
        }
    }
    return out;
}

// GEMINI 결과 JSON append
static void AppendGeminiResultToJson(
    const std::wstring& copyPath,
    const std::string& label,
    const std::string& score,
    DWORD elapsed_ms
) {
    if (copyPath.empty())
        return;

    std::wstring jsonPath = copyPath + L".json";

    // entry (NDJSON 형태 유지)
    std::string entry =
        std::string("{\"label\":\"") +
        JsonEscape(label) +
        "\",\"score\":" +
        score +
        ",\"time_ms\":" +
        std::to_string(elapsed_ms) +
        "}\n";

    HANDLE hFile = CreateFileW(
        jsonPath.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE, // 필수
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (hFile == INVALID_HANDLE_VALUE)
        return;

    DWORD pos = SetFilePointer(hFile, 0, NULL, FILE_END);
    if (pos == INVALID_SET_FILE_POINTER && GetLastError() != NO_ERROR) {
        CloseHandle(hFile);
        return;
    }

    DWORD written = 0;
    BOOL ok = WriteFile(hFile, entry.data(), (DWORD)entry.size(), &written, NULL);
    (void)ok; // 실패해도 여기서는 무시 (필수 정책 유지)

    CloseHandle(hFile);
}

// ===== 64비트 판별 =====
typedef BOOL(WINAPI* LPFN_IsWow64Process2)(HANDLE, USHORT*, USHORT*);

static bool IsProc64ByHandle(HANDLE h) {
    if (!h || h == INVALID_HANDLE_VALUE)
        return false;

    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    auto p = (LPFN_IsWow64Process2)(k ? GetProcAddress(k, "IsWow64Process2") : nullptr);

    if (p) {
        USHORT pm = 0, nm = 0;
        if (p(h, &pm, &nm)) {
            bool host64 = (nm == IMAGE_FILE_MACHINE_AMD64 || nm == IMAGE_FILE_MACHINE_ARM64);
            bool native = (pm == IMAGE_FILE_MACHINE_UNKNOWN);
            return host64 && native;
        }
    }

    BOOL wow = FALSE;
    if (IsWow64Process(h, &wow)) {
        BOOL selfWow = FALSE;
        IsWow64Process(GetCurrentProcess(), &selfWow);
        bool host64 = selfWow;
        return (!wow && host64);
    }
    return false;
}

// 신속 스냅샷
static std::vector<ProcessInfo> EnumProcs() {
    std::vector<ProcessInfo> v;
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (s == INVALID_HANDLE_VALUE)
        return v;

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);

    if (Process32FirstW(s, &pe)) {
        do {
            if (pe.th32ProcessID == 0)
                continue;

            ProcessInfo pi;
            pi.pid = pe.th32ProcessID;
            pi.name = AfromW(pe.szExeFile);
            v.push_back(pi);
        } while (Process32NextW(s, &pe));
    }
    CloseHandle(s);
    return v;
}

// ===== SHA1 =====
static bool ComputeFileSHA1(const std::wstring& filePath, BYTE* hash, DWORD hashSize) {
    if (!hash || hashSize < 20)
        return false;

    DWORD attr = GetFileAttributesW(filePath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY))
        return false;

    HCRYPTPROV hCryptProv = NULL;
    if (!CryptAcquireContextW(&hCryptProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return false;

    HCRYPTHASH hHash = NULL;
    if (!CryptCreateHash(hCryptProv, CALG_SHA1, 0, 0, &hHash)) {
        CryptReleaseContext(hCryptProv, 0);
        return false;
    }

    HANDLE hFile = CreateFileW(
        filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        CryptDestroyHash(hHash);
        CryptReleaseContext(hCryptProv, 0);
        return false;
    }

    const DWORD BUFSIZE = 1024 * 1024;
    std::vector<BYTE> buffer(BUFSIZE);
    DWORD bytesRead = 0;
    bool success = true;

    while (ReadFile(hFile, buffer.data(), BUFSIZE, &bytesRead, NULL) && bytesRead > 0) {
        if (!CryptHashData(hHash, buffer.data(), bytesRead, 0)) {
            success = false;
            break;
        }
    }

    if (success) {
        DWORD hashLen = hashSize;
        success = CryptGetHashParam(hHash, HP_HASHVALUE, hash, &hashLen, 0);
    }

    CloseHandle(hFile);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hCryptProv, 0);
    return success;
}

// ===== SHA256 =====
static bool ComputeFileSHA256(const std::wstring& filePath, BYTE* hash, DWORD hashSize) {
    if (!hash || hashSize < 32) {
        LOG_LINE("[HASH_CALC] Invalid hash buffer");
        return false;
    }

    DWORD attr = GetFileAttributesW(filePath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        LOG_LINE("[HASH_CALC] Invalid file: " + AfromW(filePath.c_str()));
        return false;
    }

    HCRYPTPROV hCryptProv = NULL;
    if (!CryptAcquireContextW(&hCryptProv, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        if (!CryptAcquireContextW(&hCryptProv, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            LOG_LINE("[HASH_CALC] CryptAcquireContextW failed");
            return false;
        }
    }

    HCRYPTHASH hHash = NULL;
    if (!CryptCreateHash(hCryptProv, CALG_SHA_256, 0, 0, &hHash)) {
        CryptReleaseContext(hCryptProv, 0);
        return false;
    }

    HANDLE hFile = CreateFileW(
        filePath.c_str(), GENERIC_READ, FILE_SHARE_READ,
        NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        LOG_LINE("[HASH_CALC] CreateFileW failed: " + AfromW(filePath.c_str()));
        CryptDestroyHash(hHash);
        CryptReleaseContext(hCryptProv, 0);
        return false;
    }

    const DWORD BUFSIZE = 1024 * 1024;
    std::vector<BYTE> buffer(BUFSIZE);
    DWORD bytesRead = 0;
    bool success = true;

    while (ReadFile(hFile, buffer.data(), BUFSIZE, &bytesRead, NULL) && bytesRead > 0) {
        if (!CryptHashData(hHash, buffer.data(), bytesRead, 0)) {
            success = false;
            break;
        }
    }

    DWORD hashLen = hashSize;
    bool result = false;
    if (success) {
        result = CryptGetHashParam(hHash, HP_HASHVALUE, hash, &hashLen, 0);
    }

    CloseHandle(hFile);
    CryptDestroyHash(hHash);
    CryptReleaseContext(hCryptProv, 0);
    return result;
}

// ===== 디지털 서명 유효성 검증 함수 =====
// 디지털 서명 검증 결과를 담는 구조체
struct SignatureVerifyResult {
    bool isValid;           // 서명 유효 여부
    bool isSigned;          // 서명 존재 여부
    LONG errorCode;         // WinVerifyTrust 반환 코드
    std::string errorMsg;   // 오류 메시지
};

static bool VerifyCatalogSignature(const std::wstring& filePath) {
    // ===== SHA256 카탈로그 검증 =====
    HCATADMIN hCatAdminSHA256 = NULL;
    HMODULE hWinTrust = GetModuleHandleW(L"wintrust.dll");
    // CryptCATAdminAcquireContext2 런타임 로딩
    auto pAcquire2 = (hWinTrust) ?
        reinterpret_cast<decltype(&CryptCATAdminAcquireContext2)>(
            GetProcAddress(hWinTrust, "CryptCATAdminAcquireContext2")
            ) : nullptr;

    if (pAcquire2) {
        if (pAcquire2(&hCatAdminSHA256, NULL, BCRYPT_SHA256_ALGORITHM, NULL, 0)) {
            BYTE sha256Hash[32];

            if (ComputeFileSHA256(filePath, sha256Hash, sizeof(sha256Hash))) {
                HCATINFO hCatInfo = NULL;

                hCatInfo = CryptCATAdminEnumCatalogFromHash(
                    hCatAdminSHA256,
                    sha256Hash,
                    sizeof(sha256Hash),
                    0,
                    &hCatInfo
                );

                if (hCatInfo != NULL) {
                    WINTRUST_CATALOG_INFO ci{};
                    ci.cbStruct = sizeof(ci);
                    ci.pcwszMemberFilePath = filePath.c_str();
                    ci.pbCalculatedFileHash = sha256Hash;
                    ci.cbCalculatedFileHash = sizeof(sha256Hash);

                    WINTRUST_DATA wd{};
                    wd.cbStruct = sizeof(wd);
                    wd.dwUIChoice = WTD_UI_NONE;
                    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
                    wd.dwUnionChoice = WTD_CHOICE_CATALOG;
                    wd.dwStateAction = WTD_STATEACTION_VERIFY;
                    wd.pCatalog = &ci;

                    GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
                    LONG status = WinVerifyTrust(NULL, &guid, &wd);

                    wd.dwStateAction = WTD_STATEACTION_CLOSE;
                    WinVerifyTrust(NULL, &guid, &wd);

                    CryptCATAdminReleaseContext(hCatAdminSHA256, 0);

                    if (status == ERROR_SUCCESS)
                        return true;
                }
            }
            CryptCATAdminReleaseContext(hCatAdminSHA256, 0);
        }
    }

    // ===== SHA1 카탈로그 검증 (폴백) =====
    HCATADMIN hCatAdminSHA1 = NULL;
    if (!CryptCATAdminAcquireContext(&hCatAdminSHA1, NULL, 0))
        return false;

    BYTE sha1Hash[20];
    if (ComputeFileSHA1(filePath, sha1Hash, sizeof(sha1Hash))) {
        HCATINFO hCatInfo = NULL;

        hCatInfo = CryptCATAdminEnumCatalogFromHash(
            hCatAdminSHA1,
            sha1Hash,
            sizeof(sha1Hash),
            0,
            &hCatInfo
        );

        if (hCatInfo != NULL) {
            WINTRUST_CATALOG_INFO ci{};
            ci.cbStruct = sizeof(ci);
            ci.pcwszMemberFilePath = filePath.c_str();
            ci.pbCalculatedFileHash = sha1Hash;
            ci.cbCalculatedFileHash = sizeof(sha1Hash);

            WINTRUST_DATA wd{};
            wd.cbStruct = sizeof(wd);
            wd.dwUIChoice = WTD_UI_NONE;
            wd.fdwRevocationChecks = WTD_REVOKE_NONE;
            wd.dwUnionChoice = WTD_CHOICE_CATALOG;
            wd.dwStateAction = WTD_STATEACTION_VERIFY;
            wd.pCatalog = &ci;

            GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            LONG status = WinVerifyTrust(NULL, &guid, &wd);

            wd.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(NULL, &guid, &wd);

            CryptCATAdminReleaseContext(hCatAdminSHA1, 0);

            if (status == ERROR_SUCCESS)
                return true;
        }
    }

    CryptCATAdminReleaseContext(hCatAdminSHA1, 0);
    return false;
}

// ==================== 옵션: 고급 버전 (카탈로그 명시적 경로 지정) ====================
// 
// 만약 위 함수가 작동 안 하면 이 버전 사용:
// 카탈로그 파일을 명시적으로 검색해서 경로를 지정하는 방식
// 

static bool VerifyCatalogSignatureAdvanced(const std::wstring& filePath) {
    HCATADMIN hCatAdminSHA1 = NULL;
    if (!CryptCATAdminAcquireContext(&hCatAdminSHA1, NULL, 0)) {
        return false;
    }

    BYTE sha1Hash[20];
    if (!ComputeFileSHA1(filePath, sha1Hash, sizeof(sha1Hash))) {
        CryptCATAdminReleaseContext(hCatAdminSHA1, 0);
        return false;
    }

    // 해시로 카탈로그를 "열거" (반복 호출로 다음 카탈로그 얻는 방식)
    HCATINFO hPrev = NULL;
    for (;;) {
        HCATINFO hCatInfo = CryptCATAdminEnumCatalogFromHash(
            hCatAdminSHA1,
            sha1Hash,
            sizeof(sha1Hash),
            0,
            &hPrev
        );

        if (!hCatInfo)
            break;

        // 카탈로그 경로 얻기
        CATALOG_INFO ciCat{};
        ciCat.cbStruct = sizeof(ciCat);
        if (!CryptCATCatalogInfoFromContext(hCatInfo, &ciCat, 0)) {
            continue;
        }

        WINTRUST_CATALOG_INFO ci{};
        ci.cbStruct = sizeof(ci);
        ci.pcwszCatalogFilePath = ciCat.wszCatalogFile; // ★ 실제 매칭된 카탈로그 경로
        ci.pcwszMemberFilePath = filePath.c_str();
        ci.pbCalculatedFileHash = sha1Hash;
        ci.cbCalculatedFileHash = sizeof(sha1Hash);

        WINTRUST_DATA wd{};
        wd.cbStruct = sizeof(wd);
        wd.dwUIChoice = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice = WTD_CHOICE_CATALOG;
        wd.dwStateAction = WTD_STATEACTION_VERIFY;
        wd.pCatalog = &ci;

        GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG status = WinVerifyTrust(NULL, &guid, &wd);

        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &guid, &wd);

        if (status == ERROR_SUCCESS) {
            CryptCATAdminReleaseContext(hCatAdminSHA1, 0);
            return true;
        }
    }

    CryptCATAdminReleaseContext(hCatAdminSHA1, 0);
    return false;
}

// WinVerifyTrust를 사용하여 PE 파일의 디지털 서명을 검증합니다.
static SignatureVerifyResult VerifyDigitalSignature(const std::wstring& filePath) {
    SignatureVerifyResult result{ false, false, 0, "" };

    DWORD attr = GetFileAttributesW(filePath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        result.errorCode = ERROR_FILE_NOT_FOUND;
        result.errorMsg = "File not found: " + AfromW(filePath.c_str());
        return result;
    }

    // ===== 1단계: 임베드 서명 검증 =====
    WINTRUST_FILE_INFO fi{};
    fi.cbStruct = sizeof(fi);
    fi.pcwszFilePath = filePath.c_str();

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.pFile = &fi;

    GUID guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    LONG lStatus = WinVerifyTrust(NULL, &guid, &wd);

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &guid, &wd);

    switch (lStatus) {
    case ERROR_SUCCESS:
        result.isValid = true;
        result.isSigned = true;
        result.errorCode = ERROR_SUCCESS;
        result.errorMsg = "Signature is valid and trusted (embedded)";
        return result;

    case TRUST_E_NOSIGNATURE:
    case TRUST_E_SUBJECT_FORM_UNKNOWN:
    case TRUST_E_PROVIDER_UNKNOWN:
        // 임베드 서명 없음 → 카탈로그 검증으로
        break;

    default:
        result.isValid = false;
        result.isSigned = true; // 서명 시도는 했으나 신뢰 실패/손상 등
        result.errorCode = lStatus;
        result.errorMsg = "Embedded signature verification failed: " + std::to_string(lStatus);
        return result;
    }

    // ===== 2단계: 카탈로그 서명 검증 =====
    if (VerifyCatalogSignature(filePath)) {
        result.isValid = true;
        result.isSigned = true;
        result.errorCode = ERROR_SUCCESS;
        result.errorMsg = "Signature is valid and trusted (catalog)";
        return result;
    }

    // (선택) advanced까지 쓰고 싶으면 여기서 호출
    // if (VerifyCatalogSignatureAdvanced(filePath)) { ... }

    // ===== 3단계: 모든 검증 실패 =====
    result.isValid = false;
    result.isSigned = false;
    result.errorCode = TRUST_E_NOSIGNATURE;
    result.errorMsg = "No valid signature found (neither embedded nor catalog)";
    return result;
}

// 프로세스 실행파일의 디지털 서명을 검증합니다.
// 이 함수는 핸들로부터 프로세스 경로를 얻고 서명을 검증합니다.
static SignatureVerifyResult VerifyProcessSignature(HANDLE hProcess, DWORD pid) {
    SignatureVerifyResult result{ false, false, 0, "" };

    if (!hProcess || hProcess == INVALID_HANDLE_VALUE) {
        result.errorCode = ERROR_INVALID_HANDLE;
        result.errorMsg = "Invalid process handle";
        return result;
    }

    wchar_t procPath[MAX_PATH]{};
    DWORD pathLen = MAX_PATH;

    // 방법 1: QueryFullProcessImageNameW
    pathLen = MAX_PATH;
    BOOL ok = QueryFullProcessImageNameW(hProcess, 0, procPath, &pathLen);
    if (!ok || pathLen == 0) {
        DWORD gle1 = GetLastError();

        // 방법 2: GetModuleFileNameExW
        procPath[0] = L'\0';
        DWORD len2 = GetModuleFileNameExW(hProcess, NULL, procPath, MAX_PATH);
        if (len2 == 0) {
            DWORD gle2 = GetLastError();

            // 방법 3: 스냅샷 (여기서는 "경로"를 얻을 수 없으므로 실패 처리)
            // 스냅샷 코드는 유지하되, 실제 경로 획득은 불가하니 의미 있는 에러를 반환
            PROCESSENTRY32W pe{ sizeof(pe) };
            HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnap != INVALID_HANDLE_VALUE) {
                if (Process32FirstW(hSnap, &pe)) {
                    do {
                        if (pe.th32ProcessID == pid) {
                            // exe 이름만 얻을 수 있음(전체 경로 불가)
                            break;
                        }
                    } while (Process32NextW(hSnap, &pe));
                }
                CloseHandle(hSnap);
            }

            // 두 API 모두 실패한 경우의 오류 코드: 더 신뢰할 수 있는 gle2 우선
            result.errorCode = (gle2 != 0) ? (LONG)gle2 : (LONG)gle1;
            result.errorMsg = "Failed to get process image path (QueryFullProcessImageNameW/GetModuleFileNameExW failed)";
            return result;
        }
    }

    if (procPath[0] == L'\0') {
        result.errorCode = ERROR_PATH_NOT_FOUND;
        result.errorMsg = "Process path is empty";
        return result;
    }

    return VerifyDigitalSignature(std::wstring(procPath));
}

// ===== DLL 경로 유틸 =====
static bool FileExistsA(const char* p) {
    DWORD a = GetFileAttributesA(p);
    return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY));
}
static ULONGLONG FileSizeA(const char* p) {
    WIN32_FILE_ATTRIBUTE_DATA f{};
    if (!GetFileAttributesExA(p, GetFileExInfoStandard, &f)) return 0;
    ULARGE_INTEGER u; u.HighPart = f.nFileSizeHigh; u.LowPart = f.nFileSizeLow;
    return u.QuadPart;
}

// (필수 안정성) wide 버전도 제공: 한글 경로/유니코드 경로 대비
static bool FileExistsW(const wchar_t* p) {
    DWORD a = GetFileAttributesW(p);
    return (a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY));
}
static ULONGLONG FileSizeW(const wchar_t* p) {
    WIN32_FILE_ATTRIBUTE_DATA f{};
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &f)) return 0;
    ULARGE_INTEGER u; u.HighPart = f.nFileSizeHigh; u.LowPart = f.nFileSizeLow;
    return u.QuadPart;
}

static std::wstring GetExeDir() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return L"";
    }

    std::wstring path(buf);
    size_t lastSlash = path.find_last_of(L"\\/");
    if (lastSlash != std::wstring::npos)
        path = path.substr(0, lastSlash);
    return path;
}

static std::wstring GetDllPath(bool is64) {
    std::wstring dir = GetExeDir();
    if (dir.empty()) return L"";
    return dir + L"\\" + (is64 ? L"64.dll" : L"32.dll");
}

// ===== 화이트리스트(O(1)) =====
static std::unordered_set<std::string> g_wl_set;
static std::once_flag g_wl_once_flag;

static std::string ToLower(const std::string& s) {
    std::string r = s;
    std::transform(r.begin(), r.end(), r.begin(),
        [](unsigned char c) { return (char)std::tolower(c); });
    return r;
}

static std::string BaseNameLower(const std::string& name) {
    std::string b = name;
    auto pos = b.find_last_of("\\/");
    if (pos != std::string::npos) b = b.substr(pos + 1);
    b = ToLower(b);
    if (b.size() > 4 && b.substr(b.size() - 4) == ".exe")
        b = b.substr(0, b.size() - 4);
    return b;
}

static void WLInsert(const char* s) {
    if (!s || !*s) return;
    std::string base = BaseNameLower(s);
    if (!base.empty())
        g_wl_set.insert(base);
}

static void InitWLSet() {
    // 시스템
    WLInsert("System");
    WLInsert("Idle");
    WLInsert("Registry");

    const char* wl_raw[] = {
        // ⚠️ 아래는 “콤마 누락 전부 수정된 상태”
        "smss.exe","lsass.exe","csrss.exe","services.exe","wininit.exe","winlogon.exe","svchost.exe",
        "explorer.exe","conhost.exe","dllhost.exe","audiodg.exe","OpenConsole.exe",
        "WindowsTerminal.exe","UniversalCryptGenRandomMonitor.exe",
        "OneDriveUpdaterService.exe","vsce-sign.exe","OpenWith.exe","Bandizip.exe",
        "DataExchangeHost.exe","Tracker.exe","wermgr.exe","ida64.exe","Cursor.exe",
        "appidcertstorecheck.exe","clangd.exe","upfc.exe","SIHClient.exe",
        "browserhost.exe","tpm2emu.exe","mksSandbox.exe","vmware-vmx.exe",
        "MicrosoftEdgeUpdate.exe","OneDrivePatcher.exe","OneDriveSetup.exe",
        "FileSyncConfig.exe","FileCoAuth.exe","RNIdleTask.exe",
        "BackgroundDownload.exe","OfficeC2RClient.exe",
        "AppHostRegistrationVerifier.exe","MpCmdRun.exe",
        "cleanmgr.exe","ngentask.exe","DismHost.exe","SrTasks.exe","VSSVC.exe",
        "LGAppCountObserver.exe","csc.exe","UIEOrchestrator.exe",
        "URUpdate.exe","URAlarm.exe","URCounting.exe","web32.exe",
        "SpatialAudioLicenseSrv.exe","nearby_share_launcher.exe",
        "NvOAWrapperCache.exe","PLUGScheduler.exe","RUXIMICS.exe",
        "BackgroundTransferHost.exe","bash.exe","less.exe",
        "git-remote-https.exe","Notion.exe","OneDriveLauncher.exe",
        "ActionsServer.exe","AppActions.exe","sdbinst.exe",
        "URPreCheck.exe","extrac32.exe","NvSHIM.exe","OAWrapper.exe",
        "ms-teams.exe","ms-teamsupdate.exe","msteams_autostarter.exe",
        "DeviceCensus.exe","mscorsvw.exe","code-tunnel.exe","rg.exe",
        "vmwp.exe","vmmemWSL","ida-pro-mcp.exe",
        "monitorv8.exe","cmd.exe","sc.exe","pet.exe","rizin.exe"
    };

    for (auto* s : wl_raw)
        WLInsert(s);
}

static bool IsWL(const std::string& name) {
    std::call_once(g_wl_once_flag, InitWLSet);
    if (name.empty()) return false;
    return g_wl_set.find(BaseNameLower(name)) != g_wl_set.end();
}

static std::unordered_set<std::string> g_WhitelistHashes;
static std::mutex g_WhitelistMutex;
static std::atomic<bool> g_WhitelistLoaded{ false };

static bool LoadWhitelistFromTXT(const std::wstring& filePath) {
    FILE* fp = nullptr;

    // _wfopen_s(&파일포인터, 경로, 모드) : 성공 시 0 반환
    if (_wfopen_s(&fp, filePath.c_str(), L"rt") != 0 || fp == nullptr) {
        return false;
    }

    std::lock_guard<std::mutex> lk(g_WhitelistMutex);
    g_WhitelistHashes.clear();

    char buf[256];
    int loadCount = 0;

    while (fgets(buf, sizeof(buf), fp)) {
        std::string line(buf);
        // 공백 제거
        line.erase(std::remove_if(line.begin(), line.end(), ::isspace), line.end());

        if (line.empty() || line[0] == '#')
            continue;

        if (line.size() != 64)
            continue;

        // 16진수 검증
        bool ok = std::all_of(line.begin(), line.end(), [](char c) {
            return std::isxdigit((unsigned char)c);
            });

        if (!ok)
            continue;

        std::transform(line.begin(), line.end(), line.begin(), ::toupper);
        g_WhitelistHashes.insert(line);
        loadCount++;
    }

    fclose(fp);
    g_WhitelistLoaded = (loadCount > 0);
    return g_WhitelistLoaded;
}
static bool IsHashInWhitelist(const std::string& sha256_hex) {
    if (!g_WhitelistLoaded.load())
        return false;

    if (sha256_hex.size() != 64)
        return false;

    std::string key = sha256_hex;
    std::transform(key.begin(), key.end(), key.begin(), ::toupper);

    std::lock_guard<std::mutex> lk(g_WhitelistMutex);
    return g_WhitelistHashes.find(key) != g_WhitelistHashes.end();
}

static void InitializeWhitelist() {
    std::wstring path = GetExeDir() + L"\\whitelist.txt";
    LoadWhitelistFromTXT(path);
}


// ===== exe 복사 유틸 =====
static bool EnsureDirectoryExists(const wchar_t* dirPath) {
    if (!dirPath || !*dirPath)
        return false;

    DWORD attr = GetFileAttributesW(dirPath);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
        return true;

    // 부모 경로 생성 시도
    std::wstring path(dirPath);
    size_t pos = path.find_last_of(L"\\/");
    if (pos != std::wstring::npos) {
        std::wstring parent = path.substr(0, pos);
        if (!parent.empty())
            EnsureDirectoryExists(parent.c_str());
    }

    if (!CreateDirectoryW(dirPath, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            LOG_LINE("WARNING: Failed to create directory: " +
                AfromW(dirPath) + " (GLE=" + std::to_string(err) + ")");
            return false;
        }
    }
    return true;
}

static std::string ExtractFileNameOnly(const std::string& fullPath) {
    // 전체 경로에서 파일명만 추출 (C:\path\to\file.exe -> file.exe)
    size_t lastSlash = fullPath.find_last_of("\\/");
    if (lastSlash != std::string::npos) {
        return fullPath.substr(lastSlash + 1);
    }
    return fullPath;
}

static std::string SanitizeFileName(const std::string& fileName) {
    std::string result;
    for (unsigned char c : fileName) {
        if ((c >= 'A' && c <= 'Z') ||
            (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') ||
            c == '.' || c == '_' || c == '-') {
            result += (char)c;
        }
    }
    if (result.empty())
        result = "proc";
    return result;
}

static std::wstring GetSafeFileCopyPath(DWORD pid, const std::string& procNameA) {
    const wchar_t* basePath = L"C:\\Windows\\Temp\\MZ";
    if (!EnsureDirectoryExists(basePath))
        return L"";

    std::string fileNameOnly = ExtractFileNameOnly(procNameA);
    fileNameOnly = SanitizeFileName(fileNameOnly);

    if (fileNameOnly.size() < 4 ||
        fileNameOnly.substr(fileNameOnly.size() - 4) != ".exe") {
        fileNameOnly += ".exe";
    }

    std::string baseName = std::to_string(pid) + "_" + fileNameOnly;
    std::wstring fullPath;

    for (int counter = 0; counter < 1000; ++counter) {
        std::string name = baseName;
        if (counter > 0) {
            name = std::to_string(pid) + "_" +
                SanitizeFileName(fileNameOnly.substr(0, fileNameOnly.size() - 4)) +
                "_" + std::to_string(counter) + ".exe";
        }
        fullPath = std::wstring(basePath) + L"\\" +
            std::wstring(name.begin(), name.end());

        if (GetFileAttributesW(fullPath.c_str()) == INVALID_FILE_ATTRIBUTES)
            break;
    }
    return fullPath;
}

static bool CopyProcessExecutableToMZ(
    DWORD pid,
    const std::string& procNameA,
    std::wstring& outCopyPath
) {
    outCopyPath.clear();

    std::wstring copyPath = GetSafeFileCopyPath(pid, procNameA);
    if (copyPath.empty()) {
        LOG_LINE("  [x] Failed to create safe copy path for PID " + std::to_string(pid));
        return false;
    }

    HANDLE hProc = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
        FALSE,
        pid
    );
    if (!hProc) {
        DWORD err = GetLastError();
        LOG_LINE("  [!] OpenProcess denied for PID " +
            std::to_string(pid) + " (GLE=" + std::to_string(err) + ")");
        return false;
    }

    wchar_t procPath[MAX_PATH]{};
    DWORD pathLen = MAX_PATH;
    BOOL ok = QueryFullProcessImageNameW(hProc, 0, procPath, &pathLen);
    CloseHandle(hProc);

    if (!ok || procPath[0] == L'\0') {
        LOG_LINE("  [x] QueryFullProcessImageNameW failed for PID " +
            std::to_string(pid));
        return false;
    }

    DWORD srcAttr = GetFileAttributesW(procPath);
    if (srcAttr == INVALID_FILE_ATTRIBUTES ||
        (srcAttr & FILE_ATTRIBUTE_DIRECTORY)) {
        LOG_LINE("  [x] Invalid source file: " + AfromW(procPath));
        return false;
    }

    if (!CopyFileW(procPath, copyPath.c_str(), FALSE)) {
        DWORD err = GetLastError();
        LOG_LINE("  [!] CopyFile failed: " +
            AfromW(procPath) + " -> " +
            AfromW(copyPath.c_str()) +
            " (GLE=" + std::to_string(err) + ")");
        return false;
    }

    outCopyPath = copyPath;
    return true;
}


// ===== 인젝션 =====
static bool Inject64_Local_Once(DWORD pid, const std::wstring& wfull, DWORD& lastErr, DWORD& remoteRet) {
    // 초기화
    lastErr = 0;
    remoteRet = 0;

    // 1. 프로세스 핸들 열기
    // PROCESS_QUERY_LIMITED_INFORMATION을 추가하여 일부 보안 프로세스에 대한 접근성 향상
    HANDLE hp = OpenProcess(
        PROCESS_CREATE_THREAD |
        PROCESS_QUERY_INFORMATION |
        PROCESS_QUERY_LIMITED_INFORMATION |
        PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE |
        PROCESS_VM_READ,
        FALSE, pid);

    if (!hp) {
        lastErr = GetLastError();
        return false;
    }

    // 2. 원격 메모리 할당 (DLL 경로 쓰기용)
    SIZE_T bytes = (wfull.size() + 1) * sizeof(wchar_t);
    LPVOID remote = VirtualAllocEx(hp, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        lastErr = GetLastError();
        CloseHandle(hp);
        return false;
    }

    // 3. DLL 경로 쓰기
    SIZE_T written = 0;
    if (!WriteProcessMemory(hp, remote, wfull.c_str(), bytes, &written) || written != bytes) {
        lastErr = GetLastError();
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
        CloseHandle(hp);
        return false;
    }

    // 4. LoadLibraryW 주소 확보
    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    FARPROC pLLW = hK32 ? GetProcAddress(hK32, "LoadLibraryW") : nullptr;

    if (!pLLW) {
        lastErr = ERROR_PROC_NOT_FOUND;
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
        CloseHandle(hp);
        return false;
    }

    // 5. 인젝션 시도 1: CreateRemoteThread (표준 방식)
    bool injectionSucceeded = false;
    HANDLE th = CreateRemoteThread(hp, nullptr, 0, (LPTHREAD_START_ROUTINE)pLLW, remote, 0, nullptr);

    // 스레드 생성 자체가 실패한 경우 (보안 프로그램 차단 등)에만 Fallback 필요
    bool needFallback = (th == NULL);

    if (th) {
        // 스레드 대기
        DWORD waitRes = WaitForSingleObject(th, kRemoteThreadWaitMs);
        if (waitRes == WAIT_OBJECT_0) {
            if (GetExitCodeThread(th, &remoteRet)) {
                // remoteRet가 0이 아니면(HMODULE 핸들) 로드 성공
                if (remoteRet != 0) {
                    injectionSucceeded = true;
                }
                else {
                    // 스레드는 돌았으나 LoadLibraryW가 실패함 (DLL 문제)
                    // 이 경우 NtCreateThreadEx로 해도 실패할 확률이 매우 높음
                    lastErr = ERROR_MOD_NOT_FOUND; // 적절한 에러 코드로 설정
                }
            }
            else {
                lastErr = GetLastError();
            }
        }
        else {
            lastErr = WAIT_TIMEOUT;
        }
        CloseHandle(th);
    }
    else {
        lastErr = GetLastError();
    }

    // 6. 인젝션 시도 2: NtCreateThreadEx (Fallback - 스레드 생성 실패 시에만)
    if (!injectionSucceeded && needFallback) {
        typedef NTSTATUS(NTAPI* PFN_NtCreateThreadEx)(
            PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID,
            BOOL, SIZE_T, SIZE_T, SIZE_T, PVOID
            );

        HMODULE hNt = GetModuleHandleW(L"ntdll.dll");
        auto pNtCreateThreadEx = (PFN_NtCreateThreadEx)(hNt ? GetProcAddress(hNt, "NtCreateThreadEx") : nullptr);

        if (pNtCreateThreadEx) {
            HANDLE hNew = nullptr;
            NTSTATUS status = pNtCreateThreadEx(
                &hNew,
                THREAD_ALL_ACCESS,
                nullptr,
                hp,
                (LPTHREAD_START_ROUTINE)pLLW,
                remote,
                FALSE,
                0, 0, 0, nullptr
            );

            if (status >= 0 && hNew) {
                DWORD wret = WaitForSingleObject(hNew, kRemoteThreadWaitMs);
                if (wret == WAIT_OBJECT_0) {
                    if (GetExitCodeThread(hNew, &remoteRet)) {
                        if (remoteRet != 0) {
                            injectionSucceeded = true;
                            lastErr = 0; // 성공했으므로 에러 클리어
                        }
                        else {
                            // 스레드 실행은 성공했으나 DLL 로드 실패
                            lastErr = ERROR_MOD_NOT_FOUND;
                        }
                    }
                    else {
                        lastErr = GetLastError();
                    }
                }
                else {
                    lastErr = WAIT_TIMEOUT;
                }
                CloseHandle(hNew);
            }
        }
    }

    // 7. 정리 (메모리 해제 및 핸들 닫기)
    // 주의: LoadLibraryW가 끝난 후(WaitForSingleObject 이후)에 해제해야 안전함
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    CloseHandle(hp);

    return injectionSucceeded;
}

static bool Inject64_Local_Retry(DWORD pid, const std::wstring& dll) {
    DWORD err = 0, ret = 0;

    // 파일 존재 여부 선행 체크 (불필요한 인젝션 시도 방지)
    DWORD attr = GetFileAttributesW(dll.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        // 로그를 남길 수 있다면 여기서 남기는 것이 좋음
        return false;
    }

    for (int i = 0; i <= kInjectRetry; ++i) {
        bool ok = Inject64_Local_Once(pid, dll, err, ret);
        if (ok) return true;

        // 단순히 실패 로그만 남기는 것이 아니라, 원인을 분석
        std::string errReason;
        if (ret == 0 && err == 0) errReason = "LoadLibraryW returned NULL (DLL load failed)";
        else if (err == ERROR_ACCESS_DENIED) errReason = "Access Denied (Security Block?)";
        else errReason = "GLE=" + std::to_string(err);

        LOG_LINE("  [x64] inject fail (try " + std::to_string(i + 1) + "/" + std::to_string(kInjectRetry + 1) +
            ") " + errReason);

        // 백오프 시간 대기
        Sleep(kRetryBackoffMs);
    }
    return false;
}
static bool Inject32_ViaHelper_Once(DWORD pid, DWORD& exitCode, DWORD& lastErr) {
    lastErr = 0;
    exitCode = (DWORD)-1;

    std::wstring dir = GetExeDir();
    std::wstring helper = dir + L"\\Injector32.exe";
    std::wstring dllPath = dir + L"\\32.dll";

    // 1. 헬퍼 EXE 존재 확인
    if (GetFileAttributesW(helper.c_str()) == INVALID_FILE_ATTRIBUTES) {
        lastErr = ERROR_FILE_NOT_FOUND;
        return false;
    }

    // 2. 주입할 DLL 존재 확인 (불필요한 프로세스 생성 방지)
    if (GetFileAttributesW(dllPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        lastErr = ERROR_FILE_NOT_FOUND; // DLL이 없으면 실패 처리
        return false;
    }

    // 3. 명령줄 구성 (swprintf_s로 안전하게)
    wchar_t cmd[2048];
    // 포맷: "Injector32.exe" /pid:1234 /dll:"C:\Path\To\32.dll"
    swprintf_s(cmd, L"\"%s\" /pid:%u /dll:\"%s\"", helper.c_str(), pid, dllPath.c_str());

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};

    // 4. 프로세스 생성
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        lastErr = GetLastError();
        return false;
    }

    // 5. 종료 대기
    DWORD waitResult = WaitForSingleObject(pi.hProcess, kHelperWaitMs);
    if (waitResult == WAIT_TIMEOUT) {
        TerminateProcess(pi.hProcess, 0); // 타임아웃 시 강제 종료
        lastErr = WAIT_TIMEOUT;
    }
    else {
        GetExitCodeProcess(pi.hProcess, &exitCode);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    // Injector32.exe는 성공 시 0을 반환한다고 가정
    return (lastErr == 0 && exitCode == 0);
}

// =============================================================
// [수정됨] NT 경로 -> DOS 경로 변환 (정확한 API 사용)
// =============================================================

// 내부 유틸: Device Path 캐싱을 통해 속도 최적화 가능하지만, 
// 여기서는 정확성을 위해 매번 조회하거나 간단히 루프를 돕니다.
static std::wstring NtPathToWindowsPath(const std::wstring& ntPath) {
    if (ntPath.empty()) return L"";

    // 이미 "C:" 등으로 시작하면 변환 불필요
    if (ntPath.length() >= 2 && ntPath[1] == L':') {
        return ntPath;
    }

    static wchar_t driveStrings[512] = { 0 };

    // 드라이브 목록 가져오기 (A:\0C:\0D:\0...)
    if (GetLogicalDriveStringsW(511, driveStrings) == 0) {
        return L"";
    }

    wchar_t deviceName[MAX_PATH];
    wchar_t* drive = driveStrings;

    while (*drive) {
        // 드라이브 이름 (예: C:\)
        std::wstring driveNameStr = drive;

        // 백슬래시 제거 (C:\ -> C:)
        if (!driveNameStr.empty() && driveNameStr.back() == L'\\') {
            driveNameStr.pop_back();
        }

        // Device Path 조회 (C: -> \Device\HarddiskVolume3)
        if (QueryDosDeviceW(driveNameStr.c_str(), deviceName, MAX_PATH) != 0) {
            std::wstring deviceNameStr = deviceName;

            // NT 경로가 해당 Device Path로 시작하는지 확인
            if (ntPath.find(deviceNameStr) == 0) {
                // 매칭됨! 뒷부분 경로 추출
                std::wstring remainder = ntPath.substr(deviceNameStr.length());

                // 결과: "C:" + "\Windows\..."
                return driveNameStr + remainder;
            }
        }

        // 다음 드라이브 문자열로 이동 (null 문자로 구분됨)
        // [경고 해결] wcslen은 size_t를 반환하므로 포인터 연산은 안전하지만
        // 경고가 뜬다면 drive += (wcslen(drive) + 1); 그대로 사용
        drive += (wcslen(drive) + 1);
    }

    return L"";
}
// std::string 래퍼 함수 (기존 코드 호환성 유지)
static std::string SimplifyNtPath(const std::string& ntPath) {
    if (ntPath.empty()) return "";

    // [경고 해결] string length(size_t) -> int 변환 시 static_cast 사용
    int inputLen = static_cast<int>(ntPath.length());

    // 1. MultiByte(char) -> WideChar(wchar_t)
    int wLen = MultiByteToWideChar(CP_UTF8, 0, ntPath.c_str(), -1, NULL, 0);
    if (wLen == 0) return ntPath;

    std::vector<wchar_t> wBuf(wLen);
    MultiByteToWideChar(CP_UTF8, 0, ntPath.c_str(), -1, wBuf.data(), wLen);

    // 2. 변환 실행 (WideChar 상태에서 처리)
    std::wstring wResult = NtPathToWindowsPath(wBuf.data());

    if (wResult.empty()) return ntPath;

    // 3. WideChar(wchar_t) -> MultiByte(char)
    int aLen = WideCharToMultiByte(CP_UTF8, 0, wResult.c_str(), -1, NULL, 0, NULL, NULL);
    if (aLen == 0) return ntPath;

    std::string result;
    // [경고 해결] int -> size_t 명시적 변환
    result.resize(static_cast<size_t>(aLen) - 1);
    WideCharToMultiByte(CP_UTF8, 0, wResult.c_str(), -1, &result[0], aLen, NULL, NULL);

    return result;
}
// exe 필터링 함수
static bool IsExeFile(const std::string& procName) {
    if (procName.length() < 4) return false;

    // 문자열 전체를 복사/변환하지 않고, 끝부분 포인터만 가져와서 비교
    const char* suffix = procName.c_str() + procName.length() - 4;

    // _strnicmp: 대소문자 구분 없는 비교 (Windows 전용 API)
    // 메모리 할당 없이 즉시 비교하므로 훨씬 빠름
    return (_strnicmp(suffix, ".exe", 4) == 0);
}

// =============================================================
// [수정됨] 32비트 인젝션 재시도 로직 (프로세스 생존 확인 추가)
// =============================================================
static bool IsProcessRunning(DWORD pid) {
    HANDLE hProc = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!hProc) return false;

    // 핸들이 열려도 이미 종료된(Signaled) 상태일 수 있음
    DWORD ret = WaitForSingleObject(hProc, 0);
    CloseHandle(hProc);

    // WAIT_TIMEOUT이면 아직 실행 중(Not Signaled)
    return (ret == WAIT_TIMEOUT);
}

static bool Inject32_ViaHelper_Retry(DWORD pid) {
    DWORD ec = 0, err = 0;

    for (int i = 0; i <= kInjectRetry; ++i) {
        // 1. 인젝션 시도
        bool ok = Inject32_ViaHelper_Once(pid, ec, err);
        if (ok) return true;

        // 2. 실패 시 로그 기록
        LOG_LINE("  [x86] inject fail (try " + std::to_string(i + 1) + "/" + std::to_string(kInjectRetry + 1) +
            ") exit=" + std::to_string(ec) + " GLE=" + std::to_string(err));

        // 3. 재시도 전, 프로세스가 아직 살아있는지 확인 (중요)
        // 프로세스가 죽었는데 계속 retry하는 것은 무의미함
        if (!IsProcessRunning(pid)) {
            LOG_LINE("  [x86] Process " + std::to_string(pid) + " seems terminated. Stopping retry.");
            return false;
        }

        // 4. 마지막 시도가 아니면 대기 후 재시도
        if (i < kInjectRetry) {
            Sleep(kRetryBackoffMs);
        }
    }
    return false;
}
// 해시값을 16진수 문자열로 변환
// 해시 바이트 배열을 대문자 16진수 문자열로 변환
static std::string BytesToHexString(const unsigned char* bytes, size_t length) {
    if (!bytes || length == 0)
        return std::string();

    std::string result;
    result.reserve(length * 2);

    char hex[3] = { 0 };

    for (size_t i = 0; i < length; ++i) {
        sprintf_s(hex, sizeof(hex), "%02X", bytes[i]);
        result.append(hex, 2);
    }

    return result;
}

// ===== 드라이버 설치 및 시작 =====
static bool LoadDriverService() {
    std::wstring driverPath = GetExeDir() + L"\\PsSetLoadImageNotifyRoutine.sys";

    DWORD attr = GetFileAttributesW(driverPath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        LOG_LINE("ERROR: Driver file not found: " + AfromW(driverPath.c_str()));
        return false;
    }

    SC_HANDLE hSCManager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
    if (!hSCManager) {
        LOG_LINE("ERROR: OpenSCManager failed (GLE=" + std::to_string(GetLastError()) + ")");
        return false;
    }

    const wchar_t* serviceName = kDriverServiceName;

    SC_HANDLE hService = CreateServiceW(
        hSCManager,
        serviceName,
        serviceName,
        SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_CONFIG,
        SERVICE_KERNEL_DRIVER,
        SERVICE_DEMAND_START,
        SERVICE_ERROR_IGNORE,
        driverPath.c_str(),
        NULL, NULL, NULL, NULL, NULL
    );

    if (!hService) {
        DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            hService = OpenServiceW(hSCManager, serviceName,
                SERVICE_START | SERVICE_STOP | DELETE | SERVICE_QUERY_CONFIG);
            if (!hService) {
                LOG_LINE("ERROR: OpenService failed (GLE=" + std::to_string(GetLastError()) + ")");
                CloseServiceHandle(hSCManager);
                return false;
            }

            // ✅ 필수: 기존 서비스가 다른 sys 경로면 오동작 방지
            DWORD need = 0;
            // 첫 호출은 버퍼 크기를 알기 위함이므로 실패가 정상이지만, 에러 코드는 확인
            if (!QueryServiceConfigW(hService, nullptr, 0, &need) && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                std::vector<BYTE> buf(need);
                QUERY_SERVICE_CONFIGW* cfg = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buf.data());

                // 실제 호출
                if (QueryServiceConfigW(hService, cfg, need, &need) && cfg->lpBinaryPathName) {
                    std::wstring existingPath = cfg->lpBinaryPathName;
                    if (existingPath.find(driverPath) == std::wstring::npos) {
                        LOG_LINE("ERROR: Driver service path mismatch.");
                        CloseServiceHandle(hService);
                        CloseServiceHandle(hSCManager);
                        return false;
                    }
                }
            }
        }
        else {
            LOG_LINE("ERROR: CreateService failed (GLE=" + std::to_string(err) + ")");
            CloseServiceHandle(hSCManager);
            return false;
        }
    }

    if (!StartServiceW(hService, 0, NULL)) {
        DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            LOG_LINE("ERROR: StartService failed (GLE=" + std::to_string(err) + ")");
            CloseServiceHandle(hService);
            CloseServiceHandle(hSCManager);
            return false;
        }
        else {
            LOG_LINE("Driver service already running");
        }
    }
    else {
        LOG_LINE("Driver service started successfully");
    }

    CloseServiceHandle(hService);
    CloseServiceHandle(hSCManager);
    return true;
}

// ===== 드라이버 연결 =====
static bool ConnectToDriver() {
    // ✅ 필수: 기존 핸들 정리
    if (g_DriverHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_DriverHandle);
        g_DriverHandle = INVALID_HANDLE_VALUE;
    }

    // ✅ 필수: 경로/네임스페이스 통일 + share 허용
    for (int i = 0; i < 50; ++i) { // 약 5초(100ms * 50) 정도의 짧은 대기
        HANDLE h = CreateFileW(
            kDriverDevicePath,                  // "\\\\.\\mzmz"
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, // ✅
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr
        );

        if (h != INVALID_HANDLE_VALUE) {
            g_DriverHandle = h;
            return true;
        }

        Sleep(100);
    }

    LOG_LINE("ERROR: Failed to connect to driver " + AfromW(kDriverServiceName) +
        " (GLE=" + std::to_string(GetLastError()) + ")");
    return false;
}

// ===== 드라이버 리스너 스레드 =====
// =============================================================
// [수정됨] 드라이버 리스너 스레드 (안전성 및 로직 최적화)
// =============================================================
// =============================================================
// [수정됨] 드라이버 리스너 스레드 (시스템 폴더 필터링 복구)
// =============================================================
static void DriverListenerThreadProc()
{
    // ------------------------------------------------------------
    // [Init] GEMINI API Key Check (1회)
    // ------------------------------------------------------------
    static bool s_EnvChecked = false;
    static bool s_HasApiKey = false;

    if (!s_EnvChecked) {
        wchar_t tmp[2];
        s_HasApiKey = (GetEnvironmentVariableW(L"GEMINI_API_KEY", tmp, 0) > 0);
        s_EnvChecked = true;
    }

    LOG_LINE("Driver listener thread started.");

    // ============================================================
    // Main Loop
    // ============================================================
    while (g_DriverRunning)
    {
        CRYPTO_NOTIFICATION notif{};
        DWORD bytesReturned = 0;

        AutoHandle hEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        if (!hEvent.valid()) {
            Sleep(10);
            continue;
        }

        OVERLAPPED ov{};
        ov.hEvent = hEvent;

        BOOL ok = DeviceIoControl(
            g_DriverHandle,
            IOCTL_GET_CRYPTO_NOTIFICATION,
            nullptr, 0,
            &notif, sizeof(notif),
            &bytesReturned,
            &ov
        );

        // --------------------------------------------------------
        // Async wait
        // --------------------------------------------------------
        if (!ok && GetLastError() == ERROR_IO_PENDING)
        {
            DWORD w = WaitForSingleObject(ov.hEvent, 1000);

            if (w == WAIT_OBJECT_0) {
                if (!GetOverlappedResult(g_DriverHandle, &ov, &bytesReturned, FALSE))
                    continue;
            }
            else if (w == WAIT_TIMEOUT) {
                if (!g_DriverRunning) {
                    CancelIoEx(g_DriverHandle, &ov);
                    WaitForSingleObject(ov.hEvent, 500);
                    break;
                }
                continue;
            }
            else {
                continue;
            }
        }

        if (!ok || bytesReturned != sizeof(CRYPTO_NOTIFICATION))
            continue;

        // ========================================================
        // [Filter 0] Basic sanity
        // ========================================================
        DWORD pid = notif.ProcessId;
        if (pid == 0 || pid == GetCurrentProcessId())
            continue;

        ULONGLONG ct = GetProcessCreateTime(pid);
        PidKey key{ pid, ct };

        // ========================================================
        // [Filter 1] Duplicate handling (ct==0 fallback)
        // ========================================================
        {
            std::lock_guard<std::mutex> lk(gPidMutex);
            if (ct != 0) {
                if (gInjected.count(key) || gProcessed.count(key))
                    continue;
            }
            else {
                if (gInjectedPidOnly.count(pid) || gProcessedPidOnly.count(pid))
                    continue;
            }
        }

        // ========================================================
        // [Filter 2] Name / extension
        // ========================================================
        std::string ntPathA = AfromW(notif.ProcessName);
        std::string fileName = ExtractFileNameOnly(ntPathA);

        if (!IsExeFile(ntPathA))
            continue;

        // ========================================================
        // [Special] CanaryMonitor
        // ========================================================
        if (_strnicmp(fileName.c_str(), "canarymonitor.exe", 17) == 0)
        {
            std::wstring dll = GetDllPath(true);
            if (Inject64_Local_Retry(pid, dll)) {
                LOG_LINE("[CANARY] CanaryMonitor injected.");
                std::lock_guard<std::mutex> lk(gPidMutex);
                if (ct != 0) gInjected.insert(key);
                else         gInjectedPidOnly.insert(pid);
            }
            continue;
        }

        // ========================================================
        // [Filter 3] Windows path
        // ========================================================
        std::string lower = ntPathA;
        std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);

        if (lower.find("\\windows\\") != std::string::npos)
            continue;

        // ========================================================
        // [Filter 4] NT → Win32 Path
        // ========================================================
        std::wstring winPath = NtPathToWindowsPath(notif.ExecutablePath);
        if (winPath.empty())
            continue;

        // ========================================================
        // [Filter 5] Signature
        // ========================================================
        SignatureVerifyResult sig = VerifyDigitalSignature(winPath);
        if (sig.isValid && sig.errorCode == ERROR_SUCCESS) {
            {
                std::lock_guard<std::mutex> lk(gPidMutex);
                if (ct != 0) gProcessed.insert(key);
                else         gProcessedPidOnly.insert(pid);
            }
            continue;
        }

        // ========================================================
        // [Filter 6] Hash whitelist
        // ========================================================
        BYTE sha[32];
        if (ComputeFileSHA256(winPath, sha, sizeof(sha))) {
            std::string hex = BytesToHexString(sha, 32);
            if (IsHashInWhitelist(hex)) {
                {
                    std::lock_guard<std::mutex> lk(gPidMutex);
                    if (ct != 0) gProcessed.insert(key);
                    else         gProcessedPidOnly.insert(pid);
                }
                continue;
            }
        }

        // ========================================================
        // [Action] Injection
        // ========================================================
        LOG_LINE("");
        LOG_LINE("PROCESS: " + AfromW(winPath.c_str()) +
            " (PID: " + std::to_string(pid) + ")");

        bool injected = false;

        AutoHandle hProc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (hProc.valid())
        {
            bool is64 = IsProc64ByHandle(hProc);
            if (is64) {
                injected = Inject64_Local_Retry(pid, GetDllPath(true));
                LOG_LINE(injected ? " -> Injection OK (64-bit)" : " -> Injection FAILED (64-bit)");
            }
            else {
                injected = Inject32_ViaHelper_Retry(pid);
                LOG_LINE(injected ? " -> Injection OK (32-bit)" : " -> Injection FAILED (32-bit)");
            }
        }
        else {
            LOG_LINE(" -> OpenProcess failed");
        }

        if (injected) {
            std::lock_guard<std::mutex> lk(gPidMutex);
            if (ct != 0) gInjected.insert(key);
            else         gInjectedPidOnly.insert(pid);
        }

        // ========================================================
        // [Analysis] Copy & Gemini
        // ========================================================
        std::wstring copiedPath;
        if (CopyProcessExecutableToMZ(pid, AfromW(winPath.c_str()), copiedPath))
        {
            GeminiResult gr = RunGeminiAnalysis(
                GetExeDir() + L"\\GEMINI.exe",
                copiedPath,
                15000
            );

            if (!gr.stdout_text.empty()) {
                std::string label = ExtractJsonFieldSimple(gr.stdout_text, "label");
                std::string score = ExtractJsonFieldSimple(gr.stdout_text, "score");

                if (label.empty()) label = "unknown";
                if (score.empty()) score = "0";

                LOG_LINE("[GEMINI] Label: " + label +
                    " | Score: " + score +
                    " | Time: " + std::to_string(gr.elapsed_ms) + "ms");

                std::string lowerLabel = label;
                std::transform(lowerLabel.begin(), lowerLabel.end(), lowerLabel.begin(), ::tolower);

                if (lowerLabel == "normal") {
                    DeleteCopyAndHookFiles(copiedPath);
                    {
                        std::lock_guard<std::mutex> lk(gPidMutex);
                        if (ct != 0) gProcessed.insert(key);
                        else         gProcessedPidOnly.insert(pid);
                    }
                }
                else {
                    AppendGeminiResultToJson(copiedPath, label, score, gr.elapsed_ms);
                }
            }
        }
    }

    LOG_LINE("Driver listener thread terminated.");
}


int GetConsoleWidth() {
    HANDLE hStdOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hStdOut == INVALID_HANDLE_VALUE || hStdOut == nullptr) {
        return 80; // 안전한 기본값
    }

    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (!GetConsoleScreenBufferInfo(hStdOut, &csbi)) {
        return 80;
    }

    int width = csbi.srWindow.Right - csbi.srWindow.Left + 1;
    return (width > 0) ? width : 80;
}

std::string CenterText(const std::string& text) {
    int width = GetConsoleWidth();

    // 텍스트가 콘솔보다 길면 그대로 출력
    if ((int)text.length() >= width) {
        return text;
    }

    int padding = (width - (int)text.length()) / 2;
    if (padding < 0) padding = 0;

    return std::string(padding, ' ') + text;
}

void PrintCenteredBorder(const std::string& text) {
    // 필요 시 상하 라인도 쉽게 복구 가능
    // gLog.log(std::string(GetConsoleWidth(), '='));
    gLog.log(CenterText(text));
    // gLog.log(std::string(GetConsoleWidth(), '='));
}


int main() {

    // 카나리 모니터 로드
    RunCanaryMonitor();

    // 콘솔/스트림 버퍼링 최적화
    SetConsoleOutputCP(CP_UTF8);
    std::ios::sync_with_stdio(false);

    EnableSeDebug();

    PrintCenteredBorder("=== MZ RANSOMWARE DETECTION MONITOR ===");
    gLog.log("Supports both 32-bit and 64-bit processes");
    gLog.log("Kernel-mode driver support enabled");
    gLog.log(std::string("Started at ") + Now());

    // ===== Whitelist 로드 (NEW) =====
    InitializeWhitelist();

    // 드라이버 로드 시도
    LOG_LINE("Attempting to load driver service...");
    bool driverLoaded = LoadDriverService();

    if (driverLoaded) {
        Sleep(500); // 드라이버 초기화 대기
    }

    // 드라이버 연결 시도
    bool driverConnected = ConnectToDriver();

    // 드라이버 연결 성공 시 리스너 스레드 시작
    if (driverConnected) {
        g_DriverListener = std::thread(DriverListenerThreadProc);
        //LOG_LINE("Waiting for driver notifications...");
    }
    else {
        LOG_LINE("WARNING: Driver not connected. Only process monitoring will be logged.");
    }

    std::set<DWORD> seen;
    for (auto& p : EnumProcs()) seen.insert(p.pid);

    // 신규 PID에 대해서만 64비트 여부 지연판별 (캐시)
    std::unordered_map<DWORD, bool> is64_cache;

    // 과도한 로그 억제를 위한 최근 알림 시각
    std::unordered_map<DWORD, DWORD> lastLogTick;

    while (true) {
        auto list = EnumProcs();
        for (auto& p : list) {
            if (seen.count(p.pid)) continue;
            if (p.pid <= 4) { seen.insert(p.pid); continue; }

            seen.insert(p.pid);
        }

        if (_kbhit()) {
            int c = _getch();
            if (c == 27) { // ESC
                LOG_LINE("Stopping monitor by user input.");
                break;
            }
        }
        Sleep(kPollIntervalMs);
    }

    // 종료 처리
    g_DriverRunning = false;
    if (driverConnected) {
        if (g_DriverHandle != INVALID_HANDLE_VALUE) {
            CloseHandle(g_DriverHandle);
        }
        if (g_DriverListener.joinable()) {
            g_DriverListener.join();
        }
    }

    LOG_LINE("Monitor stopped");
    return 0;
}