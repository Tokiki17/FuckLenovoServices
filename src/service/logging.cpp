#include "logging.hpp"
#include "raii.hpp"

#include <windows.h>

#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <string>

namespace tbm::log {

namespace {

constexpr ULONGLONG kMaxLogBytes = 2ull * 1024ull * 1024ull; // 2 MiB rotation threshold

std::mutex g_mutex;
std::wstring g_logPath;
bool g_mirrorStdout = false;
bool g_fileEnabled = false;
UniqueFileHandle g_file;

void EnsureParentDir(const std::wstring& filePath) {
    const auto slash = filePath.find_last_of(L"\\/");
    if (slash == std::wstring::npos || slash == 0) {
        return;
    }
    const std::wstring dir = filePath.substr(0, slash);
    ::CreateDirectoryW(dir.c_str(), nullptr);
}

void RotateIfNeededLocked() {
    if (!g_file) {
        return;
    }
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(g_file.get(), &size) || static_cast<ULONGLONG>(size.QuadPart) < kMaxLogBytes) {
        return;
    }
    g_file.reset();
    const std::wstring backup = g_logPath + L".1";
    ::MoveFileExW(g_logPath.c_str(), backup.c_str(), MOVEFILE_REPLACE_EXISTING);
    g_file.reset(::CreateFileW(
        g_logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
}

void OpenFileLocked() {
    if (!g_fileEnabled || g_logPath.empty()) {
        return;
    }
    EnsureParentDir(g_logPath);
    g_file.reset(::CreateFileW(
        g_logPath.c_str(),
        FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
}

const wchar_t* LevelName(Level lvl) noexcept {
    switch (lvl) {
    case Level::Info:  return L"INFO";
    case Level::Warn:  return L"WARN";
    case Level::Error: return L"ERR ";
    }
    return L"INFO";
}

std::string WideToUtf8(const std::wstring& ws) {
    if (ws.empty()) {
        return {};
    }
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<std::size_t>(needed), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

} // namespace

void Initialize(const std::wstring& logFilePath, bool mirrorStdout, bool fileEnabled) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_file.reset();
    g_logPath = logFilePath;
    g_mirrorStdout = mirrorStdout;
    g_fileEnabled = fileEnabled;
    OpenFileLocked();
}

void Shutdown() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_file.reset();
}

void Write(Level level, const wchar_t* tag, const wchar_t* fmt, ...) {
    wchar_t body[1024]{};
    va_list args;
    va_start(args, fmt);
    ::_vsnwprintf_s(body, _countof(body), _TRUNCATE, fmt, args);
    va_end(args);

    SYSTEMTIME st{};
    ::GetLocalTime(&st);

    wchar_t line[1280]{};
    const int len = ::swprintf_s(
        line,
        _countof(line),
        L"%04u-%02u-%02u %02u:%02u:%02u.%03u [%s] [%s] %s\r\n",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond, st.wMilliseconds,
        LevelName(level),
        tag ? tag : L"svc",
        body);
    if (len <= 0) {
        return;
    }

    const std::string utf8 = WideToUtf8(std::wstring(line, static_cast<std::size_t>(len)));

    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_mirrorStdout) {
        std::fwrite(utf8.data(), 1, utf8.size(), stdout);
        std::fflush(stdout);
    }
    if (g_fileEnabled) {
        if (!g_file) {
            OpenFileLocked();
        }
        RotateIfNeededLocked();
        if (g_file) {
            DWORD written = 0;
            ::WriteFile(g_file.get(), utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
        }
    }
}

} // namespace tbm::log
