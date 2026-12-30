#pragma once

#include <string>

namespace tbm::log {

enum class Level {
    Info,
    Warn,
    Error,
};

void Initialize(const std::wstring& logFilePath, bool mirrorStdout, bool fileEnabled);
void Shutdown();
void Write(Level level, const wchar_t* tag, const wchar_t* fmt, ...);

} // namespace tbm::log
