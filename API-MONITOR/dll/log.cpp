/*
 * log.cpp  Structured JSON event logger for the hook DLL.
 * Appends per-API records to C:\Windows\Temp\mz\<pid>.json; flush is atomic.
 */

// Windows headers must precede all others.
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>
#include "log.h"

#pragma comment(lib, "advapi32.lib")

#ifdef _WIN64
#define ARCHITECTURE "x64"
#else
#define ARCHITECTURE "x86"
#endif

static constexpr bool kPrettyPrint = true;

// ── Globals ───────────────────────────────────────────────────────────────

std::string g_logFilePath;
std::string g_processName;
DWORD g_processId = 0;
bool g_logInitialized = false;
bool g_IsCanaryMonitor = false;
CRITICAL_SECTION g_cs;

static std::vector<std::string> g_eventBuffer;
static std::vector<std::string> g_metadataNotes;
static std::string g_hookStartedTs;

extern bool g_hooked_CryptGenRandom;
extern bool g_hooked_BCryptGenRandom;
extern bool g_hooked_CryptKeyApis;
extern bool g_called_CryptGenRandom;
extern bool g_called_BCryptGenRandom;
extern bool g_called_CryptKeyApis;

// ── Utilities ─────────────────────────────────────────────────────────────

static std::string CurrentTimestamp() {
  SYSTEMTIME st;
  GetLocalTime(&st);
  char buf[40]{};
  sprintf_s(buf, "%04d-%02d-%02dT%02d:%02d:%02d.%03d", st.wYear, st.wMonth,
            st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
  return buf;
}

static bool SafeCopy(const void *src, void *dst, size_t n) {
  __try {
    if (!src || !dst || !n)
      return false;
    std::memcpy(dst, src, n);
    return true;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return false;
  }
}

static std::string BytesToHex(const BYTE *data, size_t len) {
  if (!data || !len)
    return {};
  constexpr size_t kMax = 4096;
  if (len > kMax)
    len = kMax;
  std::vector<BYTE> local(len);
  if (!SafeCopy(data, local.data(), len))
    return {};
  static const char h[] = "0123456789abcdef";
  std::string out;
  out.resize(len * 2);
  for (size_t i = 0; i < len; ++i) {
    out[2 * i] = h[local[i] >> 4];
    out[2 * i + 1] = h[local[i] & 0xF];
  }
  return out;
}

static std::string FormatHexPtr(std::uintptr_t v) {
#ifdef _WIN64
  char b[19]{};
  sprintf_s(b, "0x%016llX", (unsigned long long)v);
#else
  char b[11]{};
  sprintf_s(b, "0x%08lX", (unsigned long)v);
#endif
  return b;
}
static std::string FormatHexDword(DWORD v) {
  char b[16]{};
  sprintf_s(b, "0x%08X", v);
  return b;
}

static const char *KeyParamStr(DWORD p) {
  switch (p) {
  case KP_IV:
    return "KP_IV";
  case KP_SALT:
    return "KP_SALT";
  case KP_PADDING:
    return "KP_PADDING";
  case KP_MODE:
    return "KP_MODE";
  case KP_MODE_BITS:
    return "KP_MODE_BITS";
  case KP_PERMISSIONS:
    return "KP_PERMISSIONS";
  case KP_ALGID:
    return "KP_ALGID";
  case KP_BLOCKLEN:
    return "KP_BLOCKLEN";
  case KP_KEYLEN:
    return "KP_KEYLEN";
  default:
    return "CUSTOM";
  }
}

// ── Log file path ─────────────────────────────────────────────────────────

static std::string SanitizeName(std::string s) {
  static const char *kBad = "<>:\"/\\|?*";
  s.erase(std::remove_if(s.begin(), s.end(),
                         [](char c) {
                           return (c >= 0 && c < 32) ||
                                  std::strchr("<>:\"/\\|?*", c) != nullptr;
                         }),
          s.end());
  return s.empty() ? "UNKNOWN" : s;
}

static std::string GetLogFilePath() {
  char path[MAX_PATH]{};
  DWORD sz = MAX_PATH;
  std::string proc = "UNKNOWN";
  if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, path, &sz)) {
    std::string full = path;
    size_t p = full.find_last_of('\\');
    proc = (p != std::string::npos) ? full.substr(p + 1) : full;
  }
  proc = SanitizeName(proc);
  const std::string dir = "C:\\Windows\\Temp\\mz";
  CreateDirectoryA(dir.c_str(), nullptr);
  return dir + "\\" + std::to_string(GetCurrentProcessId()) + "_" + proc +
         ".json";
}

// ── Metadata JSON ─────────────────────────────────────────────────────────

static std::string BuildMetadata() {
  JsonBuilder m;
  m.addString("process", g_processName);
  m.addNumber("pid", g_processId);
  m.addString("architecture", ARCHITECTURE);
  if (!g_hookStartedTs.empty())
    m.addString("hook_started", g_hookStartedTs);
  if (!g_logFilePath.empty())
    m.addString("log_path", g_logFilePath);
  bool inst = g_hooked_CryptGenRandom || g_hooked_BCryptGenRandom ||
              g_hooked_CryptKeyApis;
  bool calld = g_called_CryptGenRandom || g_called_BCryptGenRandom ||
               g_called_CryptKeyApis;
  m.addBool("hook_installed", inst);
  m.addBool("hook_called", calld);
  m.addBool("hooked_CryptGenRandom", g_hooked_CryptGenRandom);
  m.addBool("hooked_BCryptGenRandom", g_hooked_BCryptGenRandom);
  m.addBool("hooked_CryptKeyApis", g_hooked_CryptKeyApis);
  m.addBool("called_CryptGenRandom", g_called_CryptGenRandom);
  m.addBool("called_BCryptGenRandom", g_called_BCryptGenRandom);
  m.addBool("called_CryptKeyApis", g_called_CryptKeyApis);
  if (!inst)
    g_metadataNotes.push_back("no_hooks_attached");
  if (!g_metadataNotes.empty())
    m.addStringArray("notes", g_metadataNotes);
  return m.str();
}

// ── Flush ─────────────────────────────────────────────────────────────────

static bool FlushLocked() {
  if (g_logFilePath.empty()) {
    g_metadataNotes.push_back("flush: path empty");
    return false;
  }
  std::ofstream f(g_logFilePath,
                  std::ios::out | std::ios::trunc | std::ios::binary);
  if (!f) {
    g_metadataNotes.push_back("flush: open failed");
    return false;
  }

  auto safe = [](const std::string &s) -> std::string {
    if (!kPrettyPrint || s.empty())
      return s;
    char c = s.front();
    if (c != '{' && c != '[')
      return s;
    return PrettyJson(s);
  };

  f << "{\n  \"metadata\": ";
  std::string meta = safe(BuildMetadata());
  if (meta.find('\n') != std::string::npos)
    f << "\n" << IndentLines(meta, 4);
  else
    f << meta;
  f << ",\n  \"events\": [\n";

  for (size_t i = 0; i < g_eventBuffer.size(); ++i) {
    const std::string &ev = g_eventBuffer[i];
    bool valid = !ev.empty() && ev.front() == '{';
    std::string evFmt = safe(
        valid ? ev : ("{\"invalid_event\":\"" + JsonEscapeDll(ev) + "\"}"));
    std::string ind = IndentLines(evFmt, 4);
    if (!ind.empty() && ind.back() == '\n')
      ind.pop_back();
    f << ind;
    if (i + 1 < g_eventBuffer.size())
      f << ',';
    f << '\n';
  }
  f << "  ]\n}\n";
  return f.good();
}

// ── AppendEvent ───────────────────────────────────────────────────────────

static void AppendEvent(const JsonBuilder &b) {
  if (g_IsCanaryMonitor || g_logFilePath.empty())
    return;
  std::string s = b.str();
  bool hasPH = (s.find("\"payload_hex\"") != std::string::npos);
  bool hasEv = (s.find("\"event\"") != std::string::npos);
  if (!hasPH && !hasEv)
    return;
  EnterCriticalSection(&g_cs);
  g_eventBuffer.push_back(s);
  if (!FlushLocked())
    g_metadataNotes.push_back("append: flush failed");
  LeaveCriticalSection(&g_cs);
}

// ── Log file init ─────────────────────────────────────────────────────────

void InitializeLogFile() {
  std::string path = GetLogFilePath();
  char pp[MAX_PATH]{};
  DWORD sz = MAX_PATH;
  std::string pn = "UNKNOWN";
  if (QueryFullProcessImageNameA(GetCurrentProcess(), 0, pp, &sz)) {
    std::string f = pp;
    size_t p = f.find_last_of('\\');
    pn = (p != std::string::npos) ? f.substr(p + 1) : f;
  }
  EnterCriticalSection(&g_cs);
  g_logFilePath = path;
  g_processId = GetCurrentProcessId();
  g_processName = SanitizeName(pn);
  g_eventBuffer.clear();
  g_metadataNotes.clear();
  g_hookStartedTs.clear();
  std::string ts = CurrentTimestamp();
  g_metadataNotes.push_back("=== FILE CREATION TEST ===");
  g_metadataNotes.push_back("Created [" + ts + "]");
  bool ok = FlushLocked();
  g_logInitialized = ok;
  LeaveCriticalSection(&g_cs);
}

// ── Status / trace logging ────────────────────────────────────────────────

void LogHookStatus(const std::string &level, const std::string &msg) {
  if (g_IsCanaryMonitor)
    return;
  std::string ts = CurrentTimestamp();
  JsonBuilder ev;
  ev.addString("timestamp", ts);
  ev.addString("type", "status");
  ev.addString("event", "HookStatus");
  ev.addBool("diagnostic", true);
  ev.addString("level", level);
  ev.addString("message", msg);
  if (!g_processName.empty()) {
    ev.addString("process_name", g_processName);
    ev.addNumber("process_id", g_processId);
  }
  const std::string s = ev.str();
  if (g_hookStartedTs.empty() && level == "INFO" && msg == "Hooks installed") {
    EnterCriticalSection(&g_cs);
    if (g_hookStartedTs.empty())
      g_hookStartedTs = ts;
    g_eventBuffer.push_back(s);
    if (!FlushLocked())
      g_metadataNotes.push_back("status: flush failed");
    LeaveCriticalSection(&g_cs);
  } else
    AppendEvent(ev);
}

void LogSimpleMessage(const std::string &msg) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "log");
  ev.addString("event", "SimpleMessage");
  ev.addBool("diagnostic", true);
  ev.addString("message", msg);
  if (!g_processName.empty()) {
    ev.addString("process_name", g_processName);
    ev.addNumber("process_id", g_processId);
  }
  AppendEvent(ev);
}

void LogHookTrace(const char *api,
                  const std::function<void(JsonBuilder &)> &fn) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "hook_event");
  ev.addString("event", "HookTrace");
  ev.addBool("diagnostic", true);
  ev.addString("api", api ? api : "");
  if (!g_processName.empty()) {
    ev.addString("process_name", g_processName);
    ev.addNumber("process_id", g_processId);
  }
  if (fn)
    fn(ev);
  AppendEvent(ev);
}

// ── Per-API log functions ─────────────────────────────────────────────────

void LogCryptGenRandomCall(DWORD pid, const std::string &proc, DWORD len,
                           BYTE *buf) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "CryptGenRandom");
  ev.addString("api", "CryptGenRandom");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addNumber("length_bytes", len);
  if (buf && len) {
    std::string h = BytesToHex(buf, len);
    if (!h.empty())
      ev.addString("payload_hex", h);
  }
  AppendEvent(ev);
}

void LogBCryptGenRandomCall(DWORD pid, const std::string &proc, ULONG len,
                            PUCHAR buf) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "BCryptGenRandom");
  ev.addString("api", "BCryptGenRandom");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addNumber("length_bytes", len);
  if (buf && len) {
    std::string h = BytesToHex((const BYTE *)buf, len);
    if (!h.empty())
      ev.addString("payload_hex", h);
  }
  AppendEvent(ev);
}

void LogCryptSetKeyParamCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                             DWORD param, const BYTE *data, DWORD flags) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "CryptSetKeyParam");
  ev.addString("api", "CryptSetKeyParam");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addString("parameter", KeyParamStr(param));
  ev.addString("hkey", FormatHexPtr((std::uintptr_t)hKey));
  ev.addString("flags", FormatHexDword(flags));
  if (data) {
    size_t prev = (param == KP_IV) ? 16u : 8u;
    std::string h = BytesToHex(data, prev);
    if (!h.empty()) {
      ev.addString("data_preview_hex", h);
      ev.addNumber("data_preview_length", prev);
    }
  }
  AppendEvent(ev);
}

void LogCryptGetKeyParamCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                             DWORD param, const BYTE *data, DWORD cbData,
                             DWORD flags, BOOL result, DWORD lastErr,
                             DWORD reqLen) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "CryptGetKeyParam");
  ev.addString("api", "CryptGetKeyParam");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addString("parameter", KeyParamStr(param));
  ev.addString("hkey", FormatHexPtr((std::uintptr_t)hKey));
  ev.addString("flags", FormatHexDword(flags));
  ev.addNumber("requestedLen", reqLen);
  ev.addNumber("returnedLen", cbData);
  ev.addString("result", result ? "SUCCESS" : "FAILED");
  ev.addNumber("error", lastErr);
  if (data && cbData) {
    std::string h = BytesToHex(data, cbData);
    if (!h.empty()) {
      JsonBuilder d;
      d.addString("value", h);
      d.addNumber("length_bytes", cbData);
      ev.addRaw("data", d.str());
    }
  }
  AppendEvent(ev);
}

void LogCryptExportKeyCall(DWORD pid, const std::string &proc, HCRYPTKEY hKey,
                           DWORD blobType, const BYTE *data, DWORD len) {
  if (g_IsCanaryMonitor)
    return;
  const char *bt = "CUSTOM";
  switch (blobType) {
  case SIMPLEBLOB:
    bt = "SIMPLEBLOB";
    break;
  case PUBLICKEYBLOB:
    bt = "PUBLICKEYBLOB";
    break;
  case PRIVATEKEYBLOB:
    bt = "PRIVATEKEYBLOB";
    break;
  case PLAINTEXTKEYBLOB:
    bt = "PLAINTEXTKEYBLOB";
    break;
  case OPAQUEKEYBLOB:
    bt = "OPAQUEKEYBLOB";
    break;
  case PUBLICKEYBLOBEX:
    bt = "PUBLICKEYBLOBEX";
    break;
  case SYMMETRICWRAPKEYBLOB:
    bt = "SYMMETRICWRAPKEYBLOB";
    break;
  }
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "CryptExportKey");
  ev.addString("api", "CryptExportKey");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addString("blob_type", bt);
  ev.addString("hkey", FormatHexPtr((std::uintptr_t)hKey));
  ev.addNumber("length_bytes", len);
  if (data && len) {
    std::string h = BytesToHex(data, len);
    if (!h.empty())
      ev.addString("payload_hex", h);
  }
  AppendEvent(ev);
}

void LogCryptImportKeyCall(DWORD pid, const std::string &proc, const BYTE *data,
                           DWORD len, DWORD flags) {
  if (g_IsCanaryMonitor)
    return;
  JsonBuilder ev;
  ev.addString("timestamp", CurrentTimestamp());
  ev.addString("type", "api_call");
  ev.addString("event", "CryptImportKey");
  ev.addString("api", "CryptImportKey");
  ev.addNumber("process_id", pid);
  ev.addString("process_name", proc);
  ev.addNumber("length_bytes", len);
  ev.addString("flags", FormatHexDword(flags));
  if (data && len) {
    std::string h = BytesToHex(data, len);
    if (!h.empty())
      ev.addString("payload_hex", h);
  }
  AppendEvent(ev);
}
