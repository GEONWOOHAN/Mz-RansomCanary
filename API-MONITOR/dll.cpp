// UniversalCryptGenRandomHook.cpp
// 32비트와 64비트 모두 지원하는 통합 CryptGenRandom 후킹 DLL
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <shlobj.h>
#include <iostream>
#include <fstream>
#include <iomanip>
#include <ctime>
#include <string>
#include <sstream>
#include <functional>
#include <algorithm>
#include <cstdint>
#include <vector>
#include "detours.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "detours.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "user32.lib")

// 아키텍처 감지
#ifdef _WIN64
#define ARCHITECTURE "x64" // 64비트도 바탕화면의 logs 사용
#else
#define ARCHITECTURE "x86" // 32비트는 바탕화면의 logs 사용
#endif

// 원본 함수 포인터
BOOL(WINAPI* OriginalCryptGenRandom)(HCRYPTPROV hProv, DWORD dwLen, BYTE* pbBuffer) = NULL;
NTSTATUS(WINAPI* OriginalBCryptGenRandom)(BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags) = NULL;
BOOL(WINAPI* OriginalCryptSetKeyParam)(HCRYPTKEY hKey, DWORD dwParam, const BYTE* pbData, DWORD dwFlags) = NULL;
BOOL(WINAPI* OriginalCryptGetKeyParam)(HCRYPTKEY hKey, DWORD dwParam, BYTE* pbData, DWORD* pdwDataLen, DWORD dwFlags) = NULL;
BOOL(WINAPI* OriginalCryptExportKey)(HCRYPTKEY hKey, HCRYPTKEY hExpKey, DWORD dwBlobType, DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen) = NULL;
BOOL(WINAPI* OriginalCryptImportKey)(HCRYPTPROV hProv, const BYTE* pbData, DWORD dwDataLen, HCRYPTKEY hPubKey, DWORD dwFlags, HCRYPTKEY* phKey) = NULL;

// 후킹된 함수가 호출되었는지 확인하는 플래그
bool g_hooked_CryptGenRandom = false;
bool g_hooked_BCryptGenRandom = false;
bool g_hooked_CryptKeyApis = false;
bool g_called_CryptGenRandom = false;
bool g_called_BCryptGenRandom = false;
bool g_called_CryptKeyApis = false;

// 카나리모니터 여부
bool g_IsCanaryMonitor = false;

// 전역 변수
CRITICAL_SECTION g_cs;

std::string g_logFilePath;
std::string g_processName;
DWORD g_processId = 0;
bool g_logInitialized = false;

std::vector<std::string> g_eventBuffer;
std::vector<std::string> g_metadataNotes;
std::string g_hookStartedTimestamp;

static constexpr bool kPrettyPrintJson = true;

static std::string JsonEscape(const std::string& input)
{
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char ch : input)
    {
        switch (ch)
        {
        case '\\': out += "\\\\"; break;
        case '"': out += "\\\""; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (ch < 0x20)
            {
                char buf[7];
                sprintf_s(buf, "\\u%04X", ch);
                out += buf;
            }
            else
            {
                out += static_cast<char>(ch);
            }
            break;
        }
    }
    return out;
}

class JsonBuilder
{
public:
    void addString(const char* key, const std::string& value)
    {
        prefix();
        oss_ << '"' << EscapeKey(key) << "\": \""
            << JsonEscape(value) << '"';
    }

    void addNumber(const char* key, uint64_t value)
    {
        prefix();
        oss_ << '"' << EscapeKey(key) << "\": " << value;
    }

    void addBool(const char* key, bool value)
    {
        prefix();
        oss_ << '"' << EscapeKey(key) << "\": "
            << (value ? "true" : "false");
    }

    // rawJson은 반드시 유효한 JSON 조각이어야 함
    // (깨지면 전체 로그 파싱 불가 → 실패처럼 보이는 원인)
    void addRaw(const char* key, const std::string& rawJson)
    {
        prefix();
        oss_ << '"' << EscapeKey(key) << "\": ";

        if (!rawJson.empty() && IsLikelyValidJson(rawJson))
        {
            oss_ << rawJson;
        }
        else
        {
            // 방어: raw가 깨졌으면 문자열로라도 남김
            oss_ << '"' << JsonEscape(rawJson) << '"';
        }
    }

    void addStringArray(const char* key,
        const std::vector<std::string>& values)
    {
        prefix();
        oss_ << '"' << EscapeKey(key) << "\": [";

        for (size_t i = 0; i < values.size(); ++i)
        {
            oss_ << '"' << JsonEscape(values[i]) << '"';
            if (i + 1 < values.size())
                oss_ << ", ";
        }
        oss_ << ']';
    }

    std::string str() const
    {
        return std::string("{") + oss_.str() + "}";
    }

private:
    void prefix()
    {
        if (!first_)
            oss_ << ", ";
        first_ = false;
    }

    // key는 보통 상수지만, 안전하게 escape
    static std::string EscapeKey(const char* key)
    {
        return JsonEscape(key ? key : "");
    }

    // 최소한의 JSON 조각 유효성 판단
    static bool IsLikelyValidJson(const std::string& s)
    {
        if (s.empty())
            return false;

        char c = s.front();
        return (c == '{' || c == '[' || c == '"' ||
            (c >= '0' && c <= '9') ||
            c == 't' || c == 'f' || c == 'n');
    }

    std::ostringstream oss_;
    bool first_ = true;
};

static std::string PrettyJson(const std::string& input)
{
    if (!kPrettyPrintJson)
    {
        return input;
    }

    std::string output;
    output.reserve(input.size() + input.size() / 2);

    int indent = 0;
    bool inString = false;
    bool escape = false;

    auto appendIndent = [&](int level)
        {
            if (level <= 0) return;
            output.append(static_cast<std::size_t>(level * 2), ' ');
        };

    for (size_t i = 0; i < input.size(); ++i)
    {
        char ch = input[i];

        // 문자열 내부 처리
        if (inString)
        {
            output.push_back(ch);

            // 직전 문자가 '\'였으면 이번 문자는 escape된 문자로 처리하고 escape 플래그 해제
            if (escape)
            {
                escape = false;
                continue;
            }

            // escape 시작
            if (ch == '\\')
            {
                escape = true;
                continue;
            }

            // 문자열 종료
            if (ch == '"')
            {
                inString = false;
            }

            continue;
        }

        // 문자열 시작
        if (ch == '"')
        {
            inString = true;
            escape = false;
            output.push_back(ch);
            continue;
        }

        switch (ch)
        {
        case '{':
        case '[':
            output.push_back(ch);
            output.push_back('\n');
            ++indent;
            appendIndent(indent);
            break;

        case '}':
        case ']':
            output.push_back('\n');
            if (indent > 0) --indent; // 음수 방지
            appendIndent(indent);
            output.push_back(ch);
            break;

        case ',':
            output.push_back(ch);
            output.push_back('\n');
            appendIndent(indent);
            break;

        case ':':
            output.push_back(ch);
            output.push_back(' ');
            break;

        default:
            // 줄 시작의 공백만 제거(나머지 공백은 유지)
            if (ch == ' ')
            {
                if (!output.empty() && output.back() == '\n')
                {
                    // skip leading spaces
                    break;
                }
            }
            output.push_back(ch);
            break;
        }
    }

    return output;
}

static std::string IndentLines(const std::string& text, int spaces)
{
    if (spaces <= 0 || text.empty())
        return text;

    std::string indent(static_cast<std::size_t>(spaces), ' ');
    std::string result;
    result.reserve(text.size() + spaces * 4);

    bool atLineStart = true;

    for (char ch : text)
    {
        if (atLineStart)
        {
            result += indent;
            atLineStart = false;
        }

        result.push_back(ch);

        if (ch == '\n')
        {
            atLineStart = true;
        }
    }

    return result;
}

static std::string BuildMetadataJson()
{
    JsonBuilder meta;

    meta.addString("process", g_processName);
    meta.addNumber("pid", g_processId);
    meta.addString("architecture", ARCHITECTURE);

    if (!g_hookStartedTimestamp.empty())
    {
        meta.addString("hook_started", g_hookStartedTimestamp);
    }

    if (!g_logFilePath.empty())
    {
        meta.addString("log_path", g_logFilePath);
    }

    // ===== 설치 여부 (DetourAttach 성공 기준) =====
    bool hookInstalled =
        g_hooked_CryptGenRandom ||
        g_hooked_BCryptGenRandom ||
        g_hooked_CryptKeyApis;

    // ===== 실제 호출 여부 (HookedXXX 진입 기준) =====
    bool hookCalled =
        g_called_CryptGenRandom ||
        g_called_BCryptGenRandom ||
        g_called_CryptKeyApis;

    // ===== 요약 메타 =====
    meta.addBool("hook_installed", hookInstalled);
    meta.addBool("hook_called", hookCalled);

    // ===== 상세 상태 (진단용) =====
    meta.addBool("hooked_CryptGenRandom", g_hooked_CryptGenRandom);
    meta.addBool("hooked_BCryptGenRandom", g_hooked_BCryptGenRandom);
    meta.addBool("hooked_CryptKeyApis", g_hooked_CryptKeyApis);

    meta.addBool("called_CryptGenRandom", g_called_CryptGenRandom);
    meta.addBool("called_BCryptGenRandom", g_called_BCryptGenRandom);
    meta.addBool("called_CryptKeyApis", g_called_CryptKeyApis);

    if (!g_metadataNotes.empty())
    {
        meta.addStringArray("notes", g_metadataNotes);
    }

    if (!hookInstalled)
    {
        g_metadataNotes.push_back("no_hooks_attached");
    }


    return meta.str();
}

static bool FlushLogFileLocked()
{
    if (g_logFilePath.empty())
    {
        g_metadataNotes.push_back("flush: logFilePath empty");
        return false;
    }

    std::ofstream file(g_logFilePath, std::ios::out | std::ios::trunc | std::ios::binary);
    if (!file.is_open())
    {
        g_metadataNotes.push_back("flush: failed to open log file");
        return false;
    }

    // PrettyJson이 깨진 입력 때문에 전체 로그를 망치는 경우를 줄이기 위한 최소 방어
    auto SafePretty = [](const std::string& s) -> std::string
        {
            if (!kPrettyPrintJson)
                return s;

            if (s.empty())
                return s;

            // JSON 오브젝트/배열만 pretty 시도 (그 외는 그대로)
            char c = s.front();
            if (c != '{' && c != '[')
                return s;

            // PrettyJson 자체는 내부에서 깨진 JSON을 완벽히 복구 못하므로,
            // "최소한" 오브젝트/배열 아닌 입력은 안 건드린다.
            return PrettyJson(s);
        };

    std::string metadataPretty = SafePretty(BuildMetadataJson());

    file << "{\n";
    file << "  \"metadata\": ";
    if (metadataPretty.find('\n') != std::string::npos)
        file << "\n" << IndentLines(metadataPretty, 4);
    else
        file << metadataPretty;
    file << ",\n";

    file << "  \"events\": [\n";
    for (size_t i = 0; i < g_eventBuffer.size(); ++i)
    {
        const std::string& rawEvent = g_eventBuffer[i];

        // 최소 검증: 이벤트가 JSON 오브젝트 형태인지(깨짐 방지)
        bool looksJsonObj = !rawEvent.empty() && rawEvent.front() == '{';

        std::string eventPretty =
            looksJsonObj
            ? SafePretty(rawEvent)
            : SafePretty(std::string("{\"invalid_event\":\"") + JsonEscape(rawEvent) + "\"}");

        std::string indented = IndentLines(eventPretty, 4);
        if (!indented.empty() && indented.back() == '\n')
            indented.pop_back();

        file << indented;
        if (i + 1 < g_eventBuffer.size())
            file << ",";
        file << "\n";
    }
    file << "  ]\n";
    file << "}\n";

    if (!file.good())
    {
        g_metadataNotes.push_back("flush: write failed (stream bad)");
        return false;
    }

    return true;
}

static void AppendEvent(const JsonBuilder& builder)
{
    if (g_IsCanaryMonitor || g_logFilePath.empty())
    {
        return;
    }

    std::string eventStr = builder.str();

    // =========================
    // "후킹이 안 된 것처럼 보이는" 착시를 만드는 주범 완화
    // - 기존: payload_hex 없으면 무조건 버림
    // - 개선: payload_hex가 없더라도 event 필드가 있으면 기록 허용
    //   (흐름은 동일: 버퍼 push 후 flush)
    // =========================
    const bool hasPayloadHex = (eventStr.find("\"payload_hex\"") != std::string::npos);
    const bool hasEventField = (eventStr.find("\"event\"") != std::string::npos);

    if (!hasPayloadHex && !hasEventField)
    {
        return;
    }

    EnterCriticalSection(&g_cs);
    g_eventBuffer.push_back(eventStr);

    if (!FlushLogFileLocked())
    {
        g_metadataNotes.push_back("append: flush failed");
    }

    LeaveCriticalSection(&g_cs);
}

static std::string CurrentTimestamp()
{
    SYSTEMTIME st;
    GetLocalTime(&st);

    char buf[40] = { 0 };
    sprintf_s(
        buf,
        sizeof(buf),
        "%04d-%02d-%02dT%02d:%02d:%02d.%03d",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds
    );
    return std::string(buf);
}

static bool SafeCopyBytesSEH(const void* src, void* dst, size_t len)
{
    __try {
        if (!src || !dst || len == 0) return false;
        std::memcpy(dst, src, len);
        return true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}
// ✅ BytesToHex는 __try 없이 동작 (C2712 회피)
static std::string BytesToHex(const BYTE* data, size_t len)
{
    if (data == nullptr || len == 0)
        return std::string();

    constexpr size_t kMaxHexBytes = 4096; // 4KB까지만 기록
    if (len > kMaxHexBytes)
        len = kMaxHexBytes;

    // 1) 먼저 안전하게 복사 (원본 포인터가 잘못돼도 여기서만 잡힘)
    std::vector<BYTE> local(len);
    if (!SafeCopyBytesSEH(data, local.data(), len))
        return std::string(); // 접근 실패 시 조용히 포기

    // 2) 복사된 안전 버퍼를 hex로 변환 (여긴 절대 AV 안 남)
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);

    for (size_t i = 0; i < len; ++i)
    {
        unsigned char b = static_cast<unsigned char>(local[i]);
        out[2 * i] = kHex[b >> 4];
        out[2 * i + 1] = kHex[b & 0x0F];
    }

    return out;
}

static std::string FormatHexPointer(std::uintptr_t value)
{
#if defined(_WIN64)
    char buf[19] = { 0 }; // "0x" + 16 hex + null
    sprintf_s(
        buf,
        "0x%016llX",
        static_cast<unsigned long long>(value)
    );
#else
    char buf[11] = { 0 }; // "0x" + 8 hex + null
    sprintf_s(
        buf,
        "0x%08lX",
        static_cast<unsigned long>(value)
    );
#endif
    return std::string(buf);
}

static std::string FormatHexDword(DWORD value)
{
    char buf[16] = { 0 };
    sprintf_s(buf, "0x%08X", value);
    return std::string(buf);
}

static void LogHookStatus(const std::string& level, const std::string& message)
{
    if (g_IsCanaryMonitor) return;

    std::string timestamp = CurrentTimestamp();

    JsonBuilder event;
    event.addString("timestamp", timestamp);
    event.addString("type", "status");
    event.addString("event", "HookStatus");              // ✅ AppendEvent 필터/진단 일관성 확보
    event.addBool("diagnostic", true);
    event.addString("level", level);
    event.addString("message", message);

    if (!g_processName.empty())
    {
        event.addString("process_name", g_processName);
        event.addNumber("process_id", g_processId);
    }

    const std::string eventStr = event.str();

    // hook_started 설정은 기존 흐름 유지
    if (g_hookStartedTimestamp.empty() && level == "INFO" && message == "Hook OK")
    {
        EnterCriticalSection(&g_cs);
        if (g_hookStartedTimestamp.empty())
        {
            g_hookStartedTimestamp = timestamp;
        }

        // ✅ status는 payload_hex 없어도 저장 (기존 의도 유지)
        g_eventBuffer.push_back(eventStr);

        if (!FlushLogFileLocked())
        {
            g_metadataNotes.push_back("status: flush failed");
        }
        LeaveCriticalSection(&g_cs);
    }
    else
    {
        AppendEvent(event);
    }
}


static void LogSimpleMessage(const std::string& message)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "log");
    event.addString("event", "SimpleMessage");           // ✅ AppendEvent 통과 안정화
    event.addBool("diagnostic", true);
    event.addString("message", message);

    if (!g_processName.empty())
    {
        event.addString("process_name", g_processName);
        event.addNumber("process_id", g_processId);
    }

    AppendEvent(event);
}


static void LogHookTrace(const char* apiName,
    const std::function<void(JsonBuilder&)>& fn)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "hook_event");
    event.addString("event", "HookTrace");               // ✅ AppendEvent 정책과 일관
    event.addBool("diagnostic", true);
    event.addString("api", apiName ? apiName : "");

    if (!g_processName.empty())
    {
        event.addString("process_name", g_processName);
        event.addNumber("process_id", g_processId);
    }

    if (fn)
    {
        fn(event);
    }

    AppendEvent(event);
}

// HookProc 함수 (SetWindowsHookEx용)
// HookProc 함수 (SetWindowsHookEx용)
LRESULT CALLBACK HookProc(int nCode, WPARAM wParam, LPARAM lParam)
{
    if (nCode >= 0)
    {
        // Hook이 트리거되었을 때 아무것도 하지 않음 (스텔스)
    }
    return CallNextHookEx(NULL, nCode, wParam, lParam);
}

// 파일명에 부적절한 문자 최소 제거
static std::string SanitizeFileName(std::string s)
{
    static const char* kBad = "<>:\"/\\|?*";
    s.erase(std::remove_if(s.begin(), s.end(), [&](char c) {
        return (c >= 0 && c < 32) || std::strchr(kBad, c) != nullptr;
        }), s.end());

    if (s.empty()) s = "UNKNOWN";
    return s;
}

// 로그 파일 경로 생성 (아키텍처별)
std::string GetLogFilePath()
{
    char processPath[MAX_PATH]{};
    DWORD size = MAX_PATH;
    std::string procName = "UNKNOWN";

    if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processPath, &size))
    {
        std::string full = processPath;
        size_t p = full.find_last_of('\\');
        procName = (p != std::string::npos) ? full.substr(p + 1) : full;
    }

    procName = SanitizeFileName(procName);

    DWORD pid = GetCurrentProcessId();

    // 🔥 목표 디렉토리
    std::string dir = "C:\\Windows\\Temp\\mz";
    CreateDirectoryA(dir.c_str(), nullptr);

    std::ostringstream oss;
    oss << pid << "_" << procName << ".json";

    return dir + "\\" + oss.str();
}

// 로그 파일 초기화
void InitializeLogFile()
{
    std::string logFilePath = GetLogFilePath();

    // ✅ CS 1회 초기화 (레이스 방지)
    static INIT_ONCE g_csInitOnce = INIT_ONCE_STATIC_INIT;
    InitOnceExecuteOnce(
        &g_csInitOnce,
        [](PINIT_ONCE, PVOID, PVOID*) -> BOOL {
            InitializeCriticalSection(&g_cs);
            return TRUE;
        },
        nullptr,
        nullptr
    );

    DWORD pid = GetCurrentProcessId();

    // 프로세스명 계산(지역 변수로)
    char processPath[MAX_PATH] = { 0 };
    DWORD size = MAX_PATH;
    std::string procName = "UNKNOWN";
    if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processPath, &size))
    {
        std::string fullPath = processPath;
        size_t nameSlash = fullPath.find_last_of('\\');
        procName = (nameSlash != std::string::npos) ? fullPath.substr(nameSlash + 1) : fullPath;
    }
    procName = SanitizeFileName(procName);

    bool ok = false;

    EnterCriticalSection(&g_cs);

    g_logFilePath = logFilePath;
    g_processId = pid;
    g_processName = procName;

    g_eventBuffer.clear();
    g_metadataNotes.clear();
    g_hookStartedTimestamp.clear();

    std::string timestamp = CurrentTimestamp();
    g_metadataNotes.push_back("=== FILE CREATION TEST ===");
    g_metadataNotes.push_back("This file was created successfully! [" + timestamp + "]");

    ok = FlushLogFileLocked();
    g_logInitialized = ok;

    LeaveCriticalSection(&g_cs);

    if (ok)
        std::cout << "[SUCCESS] JSON log file ready: " << logFilePath << std::endl;
    else
        std::cout << "[ERROR] Failed to create log file: " << logFilePath << std::endl;
}


// BCryptGenRandom용 간소화된 로깅 함수
void LogBCryptGenRandomCall(DWORD pid, const std::string& processName, ULONG cbBuffer, PUCHAR pbBuffer)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "BCryptGenRandom");
    event.addString("api", "BCryptGenRandom");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addNumber("length_bytes", cbBuffer);

    if (pbBuffer && cbBuffer > 0)
    {
        // BytesToHex는 내부에서 SafeCopyBytesSEH로 안전 복사 후 변환하므로
        // 여기서 __try/__except가 필요 없습니다.
        std::string hex = BytesToHex(reinterpret_cast<const BYTE*>(pbBuffer),
            static_cast<size_t>(cbBuffer));
        if (!hex.empty())
        {
            event.addString("payload_hex", hex);
        }
        // 실패(접근 불가)면 hex가 empty로 돌아오고 payload_hex 없이 기록됨
    }

    AppendEvent(event);
}
// 간소화된 로깅 함수
void LogCryptGenRandomCall(DWORD pid, const std::string& processName, DWORD dwLen, BYTE* pbBuffer)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "CryptGenRandom");
    event.addString("api", "CryptGenRandom");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addNumber("length_bytes", dwLen);

    if (pbBuffer && dwLen > 0)
    {
        std::string hex = BytesToHex(
            reinterpret_cast<const BYTE*>(pbBuffer),
            static_cast<size_t>(dwLen)
        );

        if (!hex.empty())
        {
            event.addString("payload_hex", hex);
        }
        // 접근 실패면 hex가 empty로 돌아오고 payload_hex 없이 기록됨
    }

    AppendEvent(event);
}
// Key parameter 이름 변환 유틸
const char* KeyParamToString(DWORD dwParam)
{
    switch (dwParam)
    {
    case KP_IV: return "KP_IV";
    case KP_SALT: return "KP_SALT";
    case KP_PADDING: return "KP_PADDING";
    case KP_MODE: return "KP_MODE";
    case KP_MODE_BITS: return "KP_MODE_BITS";
    case KP_PERMISSIONS: return "KP_PERMISSIONS";
    case KP_ALGID: return "KP_ALGID";
    case KP_BLOCKLEN: return "KP_BLOCKLEN";
    case KP_KEYLEN: return "KP_KEYLEN";
#ifdef KP_PUB_PARAMS
    case KP_PUB_PARAMS: return "KP_PUB_PARAMS";
#endif
#ifdef KP_X
    case KP_X: return "KP_X";
#endif
#ifdef KP_Y
    case KP_Y: return "KP_Y";
#endif
    default: return "CUSTOM";
    }
}

// CryptSetKeyParam용 로깅 함수
void LogCryptSetKeyParamCall(
    DWORD pid,
    const std::string& processName,
    HCRYPTKEY hKey,
    DWORD dwParam,
    const BYTE* pbData,
    DWORD dwFlags)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "CryptSetKeyParam");
    event.addString("api", "CryptSetKeyParam");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addString("parameter", KeyParamToString(dwParam));
    event.addString("hkey", FormatHexPointer(static_cast<std::uintptr_t>(hKey)));
    event.addString("flags", FormatHexDword(dwFlags));

    if (pbData)
    {
        // ⚠️ pbData 실제 길이를 모름 → 최소 프리뷰만
        const size_t preview = (dwParam == KP_IV) ? 16u : 8u;

        std::string hex = BytesToHex(
            reinterpret_cast<const BYTE*>(pbData),
            preview
        );

        if (!hex.empty())
        {
            event.addString("data_preview_hex", hex);
            event.addNumber("data_preview_length", static_cast<uint64_t>(preview));
        }
        // 접근 실패면 hex가 empty로 돌아와 preview 필드 없이 기록됨
    }

    AppendEvent(event);
}
// CryptGetKeyParam용 로깅 함수
void LogCryptGetKeyParamCall(
    DWORD pid, const std::string& processName, HCRYPTKEY hKey, DWORD dwParam,
    const BYTE* pbData, DWORD cbData, DWORD dwFlags,
    BOOL result, DWORD lastError, DWORD requestedLen)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "CryptGetKeyParam");
    event.addString("api", "CryptGetKeyParam");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addString("parameter", KeyParamToString(dwParam));
    event.addString("hkey", FormatHexPointer(static_cast<std::uintptr_t>(hKey)));
    event.addString("flags", FormatHexDword(dwFlags));
    event.addNumber("requestedLen", requestedLen);
    event.addNumber("returnedLen", cbData);
    event.addString("result", result ? "SUCCESS" : "FAILED");
    event.addNumber("error", lastError);

    if (pbData && cbData > 0)
    {
        std::string dataHex = BytesToHex(
            reinterpret_cast<const BYTE*>(pbData),
            static_cast<size_t>(cbData)
        );

        // dataHex가 비어있으면(접근 실패 등) data 필드를 생략 (기존 정책 유지)
        if (!dataHex.empty())
        {
            JsonBuilder dataObj;
            dataObj.addString("value", dataHex);
            dataObj.addNumber("length_bytes", cbData);

            event.addRaw("data", dataObj.str());
        }
    }

    AppendEvent(event);
}
// CryptExportKey용 로깅 함수
void LogCryptExportKeyCall(
    DWORD pid, const std::string& processName,
    HCRYPTKEY hKey, DWORD dwBlobType,
    const BYTE* pbData, DWORD dwDataLen)
{
    if (g_IsCanaryMonitor) return;

    const char* blobType = "CUSTOM";
    switch (dwBlobType)
    {
    case SIMPLEBLOB:           blobType = "SIMPLEBLOB"; break;
    case PUBLICKEYBLOB:        blobType = "PUBLICKEYBLOB"; break;
    case PRIVATEKEYBLOB:       blobType = "PRIVATEKEYBLOB"; break;
    case PLAINTEXTKEYBLOB:     blobType = "PLAINTEXTKEYBLOB"; break;
    case OPAQUEKEYBLOB:        blobType = "OPAQUEKEYBLOB"; break;
    case PUBLICKEYBLOBEX:      blobType = "PUBLICKEYBLOBEX"; break;
    case SYMMETRICWRAPKEYBLOB: blobType = "SYMMETRICWRAPKEYBLOB"; break;
    }

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "CryptExportKey");
    event.addString("api", "CryptExportKey");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addString("blob_type", blobType);
    event.addString("hkey", FormatHexPointer(static_cast<std::uintptr_t>(hKey)));
    event.addNumber("length_bytes", dwDataLen);

    if (pbData && dwDataLen > 0)
    {
        std::string hex = BytesToHex(
            reinterpret_cast<const BYTE*>(pbData),
            static_cast<size_t>(dwDataLen)
        );

        if (!hex.empty())
        {
            event.addString("payload_hex", hex);
        }
    }

    AppendEvent(event);
}
// CryptImportKey용 로깅 함수
void LogCryptImportKeyCall(
    DWORD pid, const std::string& processName,
    const BYTE* pbData, DWORD dwDataLen, DWORD dwFlags)
{
    if (g_IsCanaryMonitor) return;

    JsonBuilder event;
    event.addString("timestamp", CurrentTimestamp());
    event.addString("type", "api_call");
    event.addString("event", "CryptImportKey");
    event.addString("api", "CryptImportKey");
    event.addNumber("process_id", pid);
    event.addString("process_name", processName);
    event.addNumber("length_bytes", dwDataLen);
    event.addString("flags", FormatHexDword(dwFlags));

    if (pbData && dwDataLen > 0)
    {
        std::string hex = BytesToHex(
            reinterpret_cast<const BYTE*>(pbData),
            static_cast<size_t>(dwDataLen)
        );

        if (!hex.empty())
        {
            event.addString("payload_hex", hex);
        }
    }

    AppendEvent(event);
}
// 후킹된 BCryptGenRandom 함수
// 후킹된 BCryptGenRandom 함수
NTSTATUS WINAPI HookedBCryptGenRandom(BCRYPT_ALG_HANDLE hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags)
{
    g_called_BCryptGenRandom = true;

    // ✅ 콘솔 출력은 DLL 인젝션 환경에서 막히거나 느려질 수 있음 → DebugString 사용(흐름 동일)
    {
        char dbg[128] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] BCryptGenRandom called: %lu bytes\n", (unsigned long)cbBuffer);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어 (NULL이면 크래시 → 후킹 안 되는 것처럼 보임)
    if (!OriginalBCryptGenRandom)
    {
        LogHookStatus("ERROR", "OriginalBCryptGenRandom is NULL");
        return (NTSTATUS)0xC000000D; // STATUS_INVALID_PARAMETER (대체값)
    }

    // 원본 함수 호출
    NTSTATUS result = OriginalBCryptGenRandom(hAlgorithm, pbBuffer, cbBuffer, dwFlags);

    {
        char dbg[128] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] BCryptGenRandom result: %s\n", (BCRYPT_SUCCESS(result) ? "SUCCESS" : "FAILED"));
        OutputDebugStringA(dbg);
    }

    // 후킹이 설치되었고 실행된 경우 로깅 (성공/실패 상관없이)
    if (g_hooked_BCryptGenRandom)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogBCryptGenRandomCall(pid, shortName, cbBuffer, pbBuffer);
        }
        else
        {
            LogBCryptGenRandomCall(pid, "UNKNOWN_PROCESS", cbBuffer, pbBuffer);
        }
    }

    return result;
}

// 후킹된 CryptGenRandom 함수 (강화된 버전)
BOOL WINAPI HookedCryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE* pbBuffer)
{
    g_called_CryptGenRandom = true;

    {
        char dbg[128] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptGenRandom called: %lu bytes\n", (unsigned long)dwLen);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어
    if (!OriginalCryptGenRandom)
    {
        LogHookStatus("ERROR", "OriginalCryptGenRandom is NULL");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    // 원본 함수 호출
    BOOL result = OriginalCryptGenRandom(hProv, dwLen, pbBuffer);

    {
        char dbg[128] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptGenRandom result: %s\n", (result ? "SUCCESS" : "FAILED"));
        OutputDebugStringA(dbg);
    }

    // 후킹이 설치되었고 실행된 경우 로깅 (성공/실패 상관없이)
    if (g_hooked_CryptGenRandom)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogCryptGenRandomCall(pid, shortName, dwLen, pbBuffer);
        }
        else
        {
            LogCryptGenRandomCall(pid, "UNKNOWN_PROCESS", dwLen, pbBuffer);
        }
    }

    return result;
}

// 후킹된 CryptSetKeyParam 함수
// 후킹된 CryptSetKeyParam 함수
BOOL WINAPI HookedCryptSetKeyParam(HCRYPTKEY hKey, DWORD dwParam, const BYTE* pbData, DWORD dwFlags)
{
    g_called_CryptKeyApis = true;

    {
        char dbg[160] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptSetKeyParam called: dwParam=%lu\n", (unsigned long)dwParam);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어 (NULL이면 크래시 → 후킹 안 되는 것처럼 보임)
    if (!OriginalCryptSetKeyParam)
    {
        LogHookStatus("ERROR", "OriginalCryptSetKeyParam is NULL");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    // 원본 함수 호출
    BOOL result = OriginalCryptSetKeyParam(hKey, dwParam, pbData, dwFlags);
    DWORD lastErr = GetLastError();

    {
        char dbg[160] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptSetKeyParam result: %s\n", (result ? "SUCCESS" : "FAILED"));
        OutputDebugStringA(dbg);
    }

    // 후킹이 설치되었고 실행된 경우 로깅 (성공/실패 상관없이)
    if (g_hooked_CryptKeyApis)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogCryptSetKeyParamCall(pid, shortName, hKey, dwParam, pbData, dwFlags);
        }
        else
        {
            LogCryptSetKeyParamCall(pid, "UNKNOWN_PROCESS", hKey, dwParam, pbData, dwFlags);
        }
    }

    SetLastError(lastErr);
    return result;
}

// 후킹된 CryptGetKeyParam 함수
BOOL WINAPI HookedCryptGetKeyParam(HCRYPTKEY hKey, DWORD dwParam, BYTE* pbData, DWORD* pdwDataLen, DWORD dwFlags)
{
    g_called_CryptKeyApis = true;   // ✅ 오타/버그 수정: hooked가 아니라 called 플래그

    DWORD requestedLen = (pdwDataLen ? *pdwDataLen : 0);

    {
        char dbg[200] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptGetKeyParam called: dwParam=%lu requested=%lu\n",
            (unsigned long)dwParam, (unsigned long)requestedLen);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어
    if (!OriginalCryptGetKeyParam)
    {
        LogHookStatus("ERROR", "OriginalCryptGetKeyParam is NULL");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    BOOL result = OriginalCryptGetKeyParam(hKey, dwParam, pbData, pdwDataLen, dwFlags);
    DWORD lastErr = GetLastError();
    DWORD returnedLen = (pdwDataLen ? *pdwDataLen : requestedLen);

    {
        char dbg[240] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptGetKeyParam result: %s len=%lu error=%lu\n",
            (result ? "SUCCESS" : "FAILED"), (unsigned long)returnedLen, (unsigned long)lastErr);
        OutputDebugStringA(dbg);
    }

    // ✅ 기존 흐름 유지: "called 플래그" 기준으로 로깅
    if (g_called_CryptKeyApis)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogCryptGetKeyParamCall(pid, shortName, hKey, dwParam, pbData, returnedLen, dwFlags, result, lastErr, requestedLen);
        }
        else
        {
            LogCryptGetKeyParamCall(pid, "UNKNOWN_PROCESS", hKey, dwParam, pbData, returnedLen, dwFlags, result, lastErr, requestedLen);
        }
    }

    SetLastError(lastErr);
    return result;
}

// 후킹된 CryptExportKey 함수
BOOL WINAPI HookedCryptExportKey(HCRYPTKEY hKey, HCRYPTKEY hExpKey, DWORD dwBlobType, DWORD dwFlags, BYTE* pbData, DWORD* pdwDataLen)
{
    g_called_CryptKeyApis = true;   // ✅ 오타/버그 수정

    DWORD oldLen = pdwDataLen ? *pdwDataLen : 0;

    {
        char dbg[160] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptExportKey called: dwBlobType=%lu\n", (unsigned long)dwBlobType);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어
    if (!OriginalCryptExportKey)
    {
        LogHookStatus("ERROR", "OriginalCryptExportKey is NULL");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    BOOL result = OriginalCryptExportKey(hKey, hExpKey, dwBlobType, dwFlags, pbData, pdwDataLen);
    DWORD lastErr = GetLastError();

    {
        char dbg[200] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptExportKey result: %s error=%lu\n",
            (result ? "SUCCESS" : "FAILED"), (unsigned long)lastErr);
        OutputDebugStringA(dbg);
    }

    DWORD newLen = pdwDataLen ? *pdwDataLen : 0;

    LogHookTrace("CryptExportKey", [&](JsonBuilder& evt)
        {
            evt.addString("buffer_state", pbData ? "NOTNULL" : "NULL");
            evt.addNumber("old_length", oldLen);
            evt.addNumber("new_length", newLen);
            evt.addString("result", result ? "SUCCESS" : "FAILED");
            evt.addNumber("error_code", lastErr);
        });

    // ✅ 성공 여부/길이/버퍼 상태 기준은 유지하되, newLen을 안전하게 사용
    if (g_called_CryptKeyApis && pbData && pdwDataLen && newLen > 0)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogCryptExportKeyCall(pid, shortName, hKey, dwBlobType, pbData, newLen);
        }
        else
        {
            LogCryptExportKeyCall(pid, "UNKNOWN_PROCESS", hKey, dwBlobType, pbData, newLen);
        }
    }

    SetLastError(lastErr);
    return result;
}

// 후킹된 CryptImportKey 함수
BOOL WINAPI HookedCryptImportKey(HCRYPTPROV hProv, const BYTE* pbData, DWORD dwDataLen, HCRYPTKEY hPubKey, DWORD dwFlags, HCRYPTKEY* phKey)
{
    g_called_CryptKeyApis = true;   // ✅ 오타/버그 수정

    {
        char dbg[180] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptImportKey called: dwDataLen=%lu\n", (unsigned long)dwDataLen);
        OutputDebugStringA(dbg);
    }

    // ✅ 원본 포인터 방어
    if (!OriginalCryptImportKey)
    {
        LogHookStatus("ERROR", "OriginalCryptImportKey is NULL");
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }

    BOOL result = OriginalCryptImportKey(hProv, pbData, dwDataLen, hPubKey, dwFlags, phKey);
    DWORD lastErr = GetLastError();

    {
        char dbg[180] = { 0 };
        sprintf_s(dbg, sizeof(dbg), "[DEBUG] CryptImportKey result: %s\n", (result ? "SUCCESS" : "FAILED"));
        OutputDebugStringA(dbg);
    }

    LogHookTrace("CryptImportKey", [&](JsonBuilder& evt)
        {
            evt.addNumber("data_length", dwDataLen);
            evt.addString("result", result ? "SUCCESS" : "FAILED");
            evt.addNumber("error_code", lastErr);
        });

    if (g_called_CryptKeyApis && pbData && dwDataLen > 0)
    {
        DWORD pid = GetCurrentProcessId();

        char processName[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;

        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, processName, &size))
        {
            std::string fullPath = processName;
            size_t lastSlash = fullPath.find_last_of("\\");
            std::string shortName = (lastSlash != std::string::npos) ? fullPath.substr(lastSlash + 1) : fullPath;

            LogCryptImportKeyCall(pid, shortName, pbData, dwDataLen, dwFlags);
        }
        else
        {
            LogCryptImportKeyCall(pid, "UNKNOWN_PROCESS", pbData, dwDataLen, dwFlags);
        }
    }

    SetLastError(lastErr);
    return result;
}

// DLL 진입점
static void InstallHooks()
{
    DetourRestoreAfterWith();

    if (DetourTransactionBegin() != NO_ERROR)
    {
        LogHookStatus("ERROR", "DetourTransactionBegin failed");
        return;
    }

    DetourUpdateThread(GetCurrentThread());

    // =========================
    // advapi32.dll
    // =========================
    HMODULE hAdvapi32 = GetModuleHandleA("advapi32.dll");
    if (hAdvapi32)
    {
        OriginalCryptGenRandom =
            (decltype(OriginalCryptGenRandom))GetProcAddress(hAdvapi32, "CryptGenRandom");

        OriginalCryptSetKeyParam =
            (decltype(OriginalCryptSetKeyParam))GetProcAddress(hAdvapi32, "CryptSetKeyParam");

        OriginalCryptGetKeyParam =
            (decltype(OriginalCryptGetKeyParam))GetProcAddress(hAdvapi32, "CryptGetKeyParam");

        OriginalCryptExportKey =
            (decltype(OriginalCryptExportKey))GetProcAddress(hAdvapi32, "CryptExportKey");

        OriginalCryptImportKey =
            (decltype(OriginalCryptImportKey))GetProcAddress(hAdvapi32, "CryptImportKey");

        if (OriginalCryptGenRandom &&
            DetourAttach(&(PVOID&)OriginalCryptGenRandom, HookedCryptGenRandom) == NO_ERROR)
            g_hooked_CryptGenRandom = true;

        bool keyApiAttached = false;

        if (OriginalCryptSetKeyParam &&
            DetourAttach(&(PVOID&)OriginalCryptSetKeyParam, HookedCryptSetKeyParam) == NO_ERROR)
            keyApiAttached = true;

        if (OriginalCryptGetKeyParam &&
            DetourAttach(&(PVOID&)OriginalCryptGetKeyParam, HookedCryptGetKeyParam) == NO_ERROR)
            keyApiAttached = true;

        if (OriginalCryptExportKey &&
            DetourAttach(&(PVOID&)OriginalCryptExportKey, HookedCryptExportKey) == NO_ERROR)
            keyApiAttached = true;

        if (OriginalCryptImportKey &&
            DetourAttach(&(PVOID&)OriginalCryptImportKey, HookedCryptImportKey) == NO_ERROR)
            keyApiAttached = true;

        if (keyApiAttached)
            g_hooked_CryptKeyApis = true;
    }

    // =========================
    // bcrypt.dll
    // =========================
    HMODULE hBcrypt = GetModuleHandleA("bcrypt.dll");
    if (hBcrypt)
    {
        OriginalBCryptGenRandom =
            (decltype(OriginalBCryptGenRandom))GetProcAddress(hBcrypt, "BCryptGenRandom");

        if (OriginalBCryptGenRandom &&
            DetourAttach(&(PVOID&)OriginalBCryptGenRandom, HookedBCryptGenRandom) == NO_ERROR)
            g_hooked_BCryptGenRandom = true;
    }

    if (DetourTransactionCommit() != NO_ERROR)
    {
        LogHookStatus("ERROR", "DetourTransactionCommit failed");
    }
    else
    {
        LogHookStatus("INFO", "Hooks installed");
    }
}



static void UninstallHooks()
{
    DetourTransactionBegin();
    DetourUpdateThread(GetCurrentThread());

    if (OriginalCryptGenRandom)
        DetourDetach(&(PVOID&)OriginalCryptGenRandom, HookedCryptGenRandom);

    if (OriginalCryptSetKeyParam)
        DetourDetach(&(PVOID&)OriginalCryptSetKeyParam, HookedCryptSetKeyParam);

    if (OriginalCryptGetKeyParam)
        DetourDetach(&(PVOID&)OriginalCryptGetKeyParam, HookedCryptGetKeyParam);

    if (OriginalCryptExportKey)
        DetourDetach(&(PVOID&)OriginalCryptExportKey, HookedCryptExportKey);

    if (OriginalCryptImportKey)
        DetourDetach(&(PVOID&)OriginalCryptImportKey, HookedCryptImportKey);

    if (OriginalBCryptGenRandom)
        DetourDetach(&(PVOID&)OriginalBCryptGenRandom, HookedBCryptGenRandom);

    DetourTransactionCommit();
}

static DWORD WINAPI InstallHooksThread(LPVOID)
{
    InstallHooks();
    return 0;
}

// ✅ 추가
static DWORD WINAPI UninstallHooksThread(LPVOID)
{
    UninstallHooks();
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    switch (ul_reason_for_call)
    {
    case DLL_PROCESS_ATTACH:
    {
        DisableThreadLibraryCalls(hModule);

        static INIT_ONCE g_csInitOnce = INIT_ONCE_STATIC_INIT;
        InitOnceExecuteOnce(
            &g_csInitOnce,
            [](PINIT_ONCE, PVOID, PVOID*) -> BOOL
            {
                InitializeCriticalSection(&g_cs);
                return TRUE;
            },
            nullptr,
            nullptr
        );

        g_processId = GetCurrentProcessId();
        g_processName = "unknown";

        char path[MAX_PATH] = { 0 };
        DWORD size = MAX_PATH;
        if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, path, &size))
        {
            std::string full = path;
            size_t p = full.find_last_of("\\/");
            g_processName = (p != std::string::npos) ? full.substr(p + 1) : full;
        }

        std::transform(
            g_processName.begin(),
            g_processName.end(),
            g_processName.begin(),
            [](unsigned char c) { return (char)std::tolower(c); }
        );

        if (g_processName == "canarymonitor.exe")
        {
            g_IsCanaryMonitor = true;
            return TRUE;
        }

        InitializeLogFile();

        HANDLE hThread = CreateThread(nullptr, 0, InstallHooksThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);

        break;
    }

    case DLL_PROCESS_DETACH:
    {
        if (lpReserved != nullptr)
        {
            return TRUE; // process exit
        }

        HANDLE hThread = CreateThread(nullptr, 0, UninstallHooksThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);

        break;
    }
    }

    return TRUE;
}
