#include "display_ipf_ops.hpp"

#include <windows.h>

#include <cstring>
#include <vector>

namespace des {
namespace {

constexpr std::size_t kMaxWindowsToMinimize = 128;

struct MinimizeEnumContext {
    std::vector<HWND> targets;
};

bool IsProtectedShellClass(const wchar_t* className) noexcept {
    if (!className || className[0] == L'\0') {
        return true;
    }
    return (_wcsicmp(className, L"Shell_TrayWnd") == 0) ||
           (_wcsicmp(className, L"Shell_SecondaryTrayWnd") == 0) ||
           (_wcsicmp(className, L"Progman") == 0) ||
           (_wcsicmp(className, L"WorkerW") == 0);
}

BOOL CALLBACK CollectMinimizableWindows(HWND hwnd, LPARAM lParam) noexcept {
    auto* ctx = reinterpret_cast<MinimizeEnumContext*>(lParam);
    if (!ctx || ctx->targets.size() >= kMaxWindowsToMinimize) {
        return FALSE;
    }
    if (!IsWindowVisible(hwnd) || IsIconic(hwnd)) {
        return TRUE;
    }
    if (GetWindow(hwnd, GW_OWNER) != nullptr) {
        return TRUE;
    }
    const LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if ((exStyle & WS_EX_TOOLWINDOW) != 0 || (exStyle & WS_EX_NOACTIVATE) != 0) {
        return TRUE;
    }
    const LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((style & WS_MINIMIZEBOX) == 0) {
        return TRUE;
    }

    wchar_t className[128]{};
    if (GetClassNameW(hwnd, className, static_cast<int>(sizeof(className) / sizeof(wchar_t))) <= 0) {
        return TRUE;
    }
    if (IsProtectedShellClass(className)) {
        return TRUE;
    }

    ctx->targets.push_back(hwnd);
    return TRUE;
}

} // namespace

bool HandleMiniWinCommand(std::uint8_t enable) noexcept {
    if (enable != 0u) {
        return true;
    }

    // Safe replacement for stock unthrottled GetForegroundWindow() loop:
    // enumerate visible top-level minimizable windows once with a hard cap and post SC_MINIMIZE.
    MinimizeEnumContext ctx{};
    ctx.targets.reserve(32);
    EnumWindows(&CollectMinimizableWindows, reinterpret_cast<LPARAM>(&ctx));

    for (HWND hwnd : ctx.targets) {
        PostMessageW(hwnd, WM_SYSCOMMAND, SC_MINIMIZE, 0);
    }
    return true;
}

bool HandleSwOemvCommand(std::uint16_t p0, std::uint16_t p1, std::uint16_t p2) noexcept {
    if (p1 <= 1000u) {
        // Matches stock dead g_64828 path without any dependency on LenovoIPF.dll.
        return true;
    }

    if (p0 == 0u) {
        (void)ChangeDisplaySettingsW(nullptr, 0);
        return true;
    }

    DEVMODEW dm{};
    dm.dmSize = sizeof(DEVMODEW);
    dm.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
    dm.dmPelsWidth = p1;
    dm.dmPelsHeight = p2;
    dm.dmDisplayFrequency = p0;
    (void)ChangeDisplaySettingsW(&dm, CDS_FULLSCREEN);
    return true;
}

} // namespace des
