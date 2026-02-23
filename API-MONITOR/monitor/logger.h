#pragma once

/*
 * logger.h — Async logger for the monitor process (gLog defined in logger.cpp).
 *
 * AsyncLogger maintains a background writer thread that drains a shared deque,
 * writing each line to both stdout and an append-mode log file. The LOG macro
 * stamps each message with a local-time prefix in ISO 8601 format.
 */

#include <windows.h>
#include <iostream>
#include <fstream>
#include <string>
#include <deque>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <chrono>

#define LOG_TO_CONSOLE 1
constexpr wchar_t kLogPath[] = L".\\monitor.log";

static inline std::string Now() {
    SYSTEMTIME st; GetLocalTime(&st);
    char b[64];
    sprintf_s(b, "%04d-%02d-%02d %02d:%02d:%02d.%03d",
        st.wYear,st.wMonth,st.wDay,st.wHour,st.wMinute,st.wSecond,st.wMilliseconds);
    return b;
}

class AsyncLogger {
public:
    AsyncLogger() : stop_(false) {
        file_.open(kLogPath, std::ios::out | std::ios::app | std::ios::binary);
        worker_ = std::thread([this]{ run(); });
    }
    ~AsyncLogger() {
        { std::lock_guard<std::mutex> lk(mu_); stop_ = true; }
        cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        std::lock_guard<std::mutex> lk(mu_);
        flushUnlocked();
        if (file_.is_open()) file_.close();
    }
    void log(const std::string& line) {
        { std::lock_guard<std::mutex> lk(mu_); if (stop_) return; q_.push_back(line); }
        cv_.notify_one();
    }
private:
    void run() {
        for (;;) {
            std::deque<std::string> local;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait_for(lk, std::chrono::milliseconds(150),
                    [this]{ return stop_ || !q_.empty(); });
                if (!q_.empty()) local.swap(q_);
                if (stop_ && local.empty()) break;
            }
            for (auto& s : local) {
#if LOG_TO_CONSOLE
                std::cout << s << '\n';
#endif
                if (file_.is_open()) file_ << s << '\n';
            }
            if (file_.is_open()) file_.flush();
        }
    }
    void flushUnlocked() {
        for (auto& s : q_) {
#if LOG_TO_CONSOLE
            std::cout << s << '\n';
#endif
            if (file_.is_open()) file_ << s << '\n';
        }
        q_.clear();
        if (file_.is_open()) file_.flush();
    }
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::string> q_;
    std::thread worker_;
    bool stop_;
    std::ofstream file_;
};

extern AsyncLogger gLog;

#define LOG_LINE(msg) \
    do { std::string _m = "[" + Now() + "] " + (msg); gLog.log(_m); } while(0)
