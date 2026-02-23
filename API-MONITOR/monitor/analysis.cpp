/*
 * analysis.cpp  Executable staging, Gemini static analysis, and
 * CIRCL hashlookup reputation query.
 */

#include "analysis.h"
#include "../shared/utils.h"
#include "logger.h"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <mutex>
#include <psapi.h>
#include <sstream>
#include <unordered_map>
#include <vector>
#include <winhttp.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "psapi.lib")

static bool IsValidSha256(const std::string &s) {
  if (s.size() != 64)
    return false;
  return std::all_of(s.begin(), s.end(),
                     [](unsigned char c) { return std::isxdigit(c) != 0; });
}

// ── Pipe drain ──

static void DrainPipe(HANDLE hRead, std::string &out) {
  char buf[4096];
  for (;;) {
    DWORD avail = 0;
    if (!PeekNamedPipe(hRead, NULL, 0, NULL, &avail, NULL) || avail == 0)
      break;
    DWORD toRead = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
    DWORD rd = 0;
    if (!ReadFile(hRead, buf, toRead, &rd, NULL) || rd == 0)
      break;
    out.append(buf, buf + rd);
  }
}

// ── JSON field extraction ──

std::string ExtractJsonFieldSimple(const std::string &s,
                                   const std::string &key) {
  std::string pat = "\"" + key + "\"";
  size_t p = s.find(pat);
  if (p == std::string::npos)
    return "";
  p = s.find(':', p + pat.size());
  if (p == std::string::npos)
    return "";
  ++p;
  while (p < s.size() && std::isspace((unsigned char)s[p]))
    ++p;
  if (p >= s.size())
    return "";
  if (s[p] == '"') {
    ++p;
    std::string out;
    while (p < s.size()) {
      if (s[p] == '"' && (p == 0 || s[p - 1] != '\\'))
        break;
      if (s[p] == '\\' && p + 1 < s.size())
        ++p;
      out.push_back(s[p++]);
    }
    return out;
  }
  size_t q = p;
  while (q < s.size() && s[q] != ',' && s[q] != '}' &&
         !std::isspace((unsigned char)s[q]))
    ++q;
  return s.substr(p, q - p);
}

// ── Gemini analysis ──

GeminiResult RunGeminiAnalysis(const std::wstring &exe,
                               const std::wstring &target, DWORD timeout_ms) {
  GeminiResult res;
  const ULONGLONG t0 = GetTickCount64();
  SECURITY_ATTRIBUTES sa{sizeof(sa), NULL, TRUE};
  HANDLE rRaw = NULL, wRaw = NULL;
  if (!CreatePipe(&rRaw, &wRaw, &sa, 0))
    return res;
  AutoHandle hRead(rRaw), hWrite(wRaw);
  SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.hStdOutput = hWrite;
  si.hStdError = hWrite;
  si.wShowWindow = SW_HIDE;
  PROCESS_INFORMATION pi{};
  std::wstring cmd = L"\"" + exe + L"\" \"" + target + L"\"";
  if (!CreateProcessW(exe.c_str(), &cmd[0], nullptr, nullptr, TRUE,
                      CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
    res.elapsed_ms = static_cast<DWORD>(GetTickCount64() - t0);
    return res;
  }
  CloseHandle(hWrite.h);
  hWrite.h = NULL;
  AutoHandle hProc(pi.hProcess), hThread(pi.hThread);
  std::string out;
  for (;;) {
    DrainPipe(hRead, out);
    DWORD code = STILL_ACTIVE;
    if (GetExitCodeProcess(hProc, &code) && code != STILL_ACTIVE) {
      DrainPipe(hRead, out);
      res.exit_code = (int)code;
      break;
    }
    if (GetTickCount64() - t0 > timeout_ms) {
      TerminateProcess(hProc, 0xFFFFFFFF);
      WaitForSingleObject(hProc, 2000);
      DrainPipe(hRead, out);
      res.exit_code = 2;
      break;
    }
    Sleep(30);
  }
  res.stdout_text = out;
  res.elapsed_ms = static_cast<DWORD>(GetTickCount64() - t0);
  return res;
}

// ── Executable copy management ──

static std::unordered_map<std::string, std::wstring> g_lastCopyByName;
static std::mutex g_copyMutex;

static bool EnsureDir(const wchar_t *d) {
  if (!d || !*d)
    return false;
  DWORD a = GetFileAttributesW(d);
  if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY))
    return true;
  std::wstring p(d);
  size_t pos = p.find_last_of(L"\\/");
  if (pos != std::wstring::npos)
    EnsureDir(p.substr(0, pos).c_str());
  if (!CreateDirectoryW(d, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
    return false;
  return true;
}

static std::string SanitizeName(const std::string &s) {
  std::string r;
  for (unsigned char c : s)
    if (isalnum(c) || c == '.' || c == '_' || c == '-')
      r += c;
  return r.empty() ? "proc" : r;
}

static std::wstring SafeCopyPath(DWORD pid, const std::string &proc) {
  const wchar_t *base = L"C:\\Windows\\Temp\\MZ";
  if (!EnsureDir(base))
    return L"";
  std::string fn = proc;
  size_t p = fn.find_last_of("\\/");
  if (p != std::string::npos)
    fn = fn.substr(p + 1);
  fn = SanitizeName(fn);
  if (fn.size() < 4 || fn.substr(fn.size() - 4) != ".exe")
    fn += ".exe";
  std::string bn = std::to_string(pid) + "_" + fn;
  std::wstring full;
  for (int i = 0; i < 1000; ++i) {
    std::string name = i == 0 ? bn
                              : std::to_string(pid) + "_" +
                                    SanitizeName(fn.substr(0, fn.size() - 4)) +
                                    "_" + std::to_string(i) + ".exe";
    full = std::wstring(base) + L"\\" + std::wstring(name.begin(), name.end());
    if (GetFileAttributesW(full.c_str()) == INVALID_FILE_ATTRIBUTES)
      break;
  }
  return full;
}

bool CopyProcessExecutableToMZ(DWORD pid, const std::string &procNameA,
                               std::wstring &outCopyPath) {
  outCopyPath.clear();
  std::wstring copyPath = SafeCopyPath(pid, procNameA);
  if (copyPath.empty()) {
    LOG_LINE("  [x] Copy path creation failed for PID " + std::to_string(pid));
    return false;
  }
  HANDLE hProc = OpenProcess(
      PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!hProc) {
    LOG_LINE("  [!] OpenProcess denied (PID=" + std::to_string(pid) +
             ", GLE=" + std::to_string(GetLastError()) + ")");
    return false;
  }
  wchar_t src[MAX_PATH]{};
  DWORD len = MAX_PATH;
  BOOL ok = QueryFullProcessImageNameW(hProc, 0, src, &len);
  CloseHandle(hProc);
  if (!ok || !src[0]) {
    LOG_LINE("  [x] QueryFullProcessImageNameW failed PID=" +
             std::to_string(pid));
    return false;
  }
  DWORD attr = GetFileAttributesW(src);
  if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
    LOG_LINE("  [x] Invalid source: " + AfromW(src));
    return false;
  }
  if (!CopyFileW(src, copyPath.c_str(), FALSE)) {
    LOG_LINE("  [!] CopyFile failed: " + AfromW(src) + " -> " +
             AfromW(copyPath.c_str()) +
             " GLE=" + std::to_string(GetLastError()));
    return false;
  }
  outCopyPath = copyPath;
  return true;
}

void DeleteCopyAndHookFiles(const std::wstring &copyPath) {
  DWORD a = GetFileAttributesW(copyPath.c_str());
  if (a == INVALID_FILE_ATTRIBUTES || (a & FILE_ATTRIBUTE_DIRECTORY))
    return;
  std::wstring base = copyPath;
  size_t dot = base.find_last_of(L'.');
  if (dot != std::wstring::npos)
    base = base.substr(0, dot);
  for (auto &p : {base + L".json", base + L".txt", copyPath + L".json",
                  copyPath + L".txt", copyPath})
    DeleteFileW(p.c_str());
  std::lock_guard<std::mutex> lk(g_copyMutex);
  for (auto it = g_lastCopyByName.begin(); it != g_lastCopyByName.end();)
    it = (it->second == copyPath) ? g_lastCopyByName.erase(it) : ++it;
}

// ── Gemini result JSON append ──

void AppendGeminiResultToJson(const std::wstring &copyPath,
                              const std::string &label,
                              const std::string &score, DWORD elapsed_ms) {
  if (copyPath.empty())
    return;
  std::string entry = std::string("{\"label\":\"") + JsonEscape(label) +
                      "\",\"score\":" + score +
                      ",\"time_ms\":" + std::to_string(elapsed_ms) + "}\n";
  HANDLE h = CreateFileW((copyPath + L".json").c_str(), GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return;
  SetFilePointer(h, 0, NULL, FILE_END);
  DWORD wr = 0;
  WriteFile(h, entry.data(), (DWORD)entry.size(), &wr, NULL);
  CloseHandle(h);
}

// ── CIRCL hashlookup ──

static bool ExtractJsonString_(const std::string &j, const std::string &k,
                               std::string &out) {
  std::string pat = "\"" + k + "\"";
  size_t p = j.find(pat);
  if (p == std::string::npos)
    return false;
  p = j.find(':', p + pat.size());
  if (p == std::string::npos)
    return false;
  while (p < j.size() && (j[p] == ':' || isspace((unsigned char)j[p])))
    ++p;
  if (p >= j.size() || j[p] != '"')
    return false;
  ++p;
  size_t e = p;
  while (e < j.size() && !(j[e] == '"' && j[e - 1] != '\\'))
    ++e;
  if (e >= j.size())
    return false;
  out = j.substr(p, e - p);
  return true;
}

HashLookupResult QueryHashLookupAPI(const std::string &sha256) {
  HashLookupResult r{};
  r.elapsed_ns = 0;
  auto t0 = std::chrono::high_resolution_clock::now();
  auto finish = [&]() -> HashLookupResult {
    r.elapsed_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                       std::chrono::high_resolution_clock::now() - t0)
                       .count();
    return r;
  };
  if (!IsValidSha256(sha256)) {
    r.errorMsg = "Invalid SHA-256";
    return finish();
  }
  WinHttpHandle hS(
      WinHttpOpen(L"CryptoMonitor/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
  if (!hS.valid()) {
    r.errorMsg = "WinHttpOpen GLE=" + std::to_string(GetLastError());
    return finish();
  }
  WinHttpHandle hC(WinHttpConnect(hS, L"hashlookup.circl.lu",
                                  INTERNET_DEFAULT_HTTPS_PORT, 0));
  if (!hC.valid()) {
    r.errorMsg = "WinHttpConnect failed";
    return finish();
  }
  std::wstring path =
      L"/lookup/sha256/" + std::wstring(sha256.begin(), sha256.end());
  WinHttpHandle hR(WinHttpOpenRequest(hC, L"GET", path.c_str(), nullptr,
                                      WINHTTP_NO_REFERER, nullptr,
                                      WINHTTP_FLAG_SECURE));
  if (!hR.valid()) {
    r.errorMsg = "WinHttpOpenRequest failed";
    return finish();
  }
  WinHttpSetTimeouts(hR, 3000, 3000, 3000, 5000);
  const wchar_t *hdrs = L"Accept: application/json\r\n";
  if (!WinHttpSendRequest(hR, hdrs, (DWORD)-1, WINHTTP_NO_REQUEST_DATA, 0, 0,
                          0)) {
    r.errorMsg = "SendRequest failed";
    return finish();
  }
  if (!WinHttpReceiveResponse(hR, nullptr)) {
    r.errorMsg = "ReceiveResponse failed";
    return finish();
  }
  DWORD status = 0, ss = sizeof(status);
  WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                      WINHTTP_HEADER_NAME_BY_INDEX, &status, &ss,
                      WINHTTP_NO_HEADER_INDEX);
  if (status != 200) {
    r.errorMsg = "HTTP " + std::to_string(status);
    return finish();
  }
  std::string resp;
  for (;;) {
    DWORD avail = 0;
    if (!WinHttpQueryDataAvailable(hR, &avail) || avail == 0)
      break;
    std::string buf(avail, '\0');
    DWORD rd = 0;
    if (!WinHttpReadData(hR, &buf[0], avail, &rd) || rd == 0)
      break;
    resp.append(buf.c_str(), rd);
  }
  if (resp.find("\"FileName\"") != std::string::npos) {
    r.found = true;
    ExtractJsonString_(resp, "FileName", r.filename);
    ExtractJsonString_(resp, "FileSize", r.filesize);
    ExtractJsonString_(resp, "ProductName", r.productname);
    ExtractJsonString_(resp, "MD5", r.md5);
    ExtractJsonString_(resp, "SHA1", r.sha1);
  }
  return finish();
}
