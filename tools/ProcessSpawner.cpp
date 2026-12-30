#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include <algorithm>

int wmain(int argc, wchar_t* argv[]) {
    if (argc != 5) {
        std::fprintf(stderr, "Usage: ProcessSpawner.exe <exe_path> <args_string> <total_count> <concurrency>\n");
        return 1;
    }

    const std::wstring exePath = argv[1];
    const std::wstring args = argv[2];
    const long totalCount = std::wcstol(argv[3], nullptr, 10);
    const long reqConcurrency = std::wcstol(argv[4], nullptr, 10);

    if (totalCount <= 0 || reqConcurrency <= 0) {
        std::fprintf(stderr, "total_count and concurrency must be positive\n");
        return 1;
    }

    const size_t maxConc = static_cast<size_t>(std::min<long>(reqConcurrency, MAXIMUM_WAIT_OBJECTS));
    std::wstring baseCmd = L"\"" + exePath + L"\"";
    if (!args.empty()) {
        baseCmd += L" " + args;
    }

    LARGE_INTEGER freq{}, tStart{}, tEnd{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&tStart);

    std::vector<HANDLE> active;
    active.reserve(maxConc);

    long launched = 0;
    long createFailed = 0;
    long exitZero = 0;
    long exitNonZero = 0;

    auto waitOne = [&]() {
        if (active.empty()) return;
        DWORD w = WaitForMultipleObjects(static_cast<DWORD>(active.size()), active.data(), FALSE, INFINITE);
        if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + active.size()) {
            size_t idx = static_cast<size_t>(w - WAIT_OBJECT_0);
            DWORD ec = 0;
            if (GetExitCodeProcess(active[idx], &ec) && ec == 0) {
                ++exitZero;
            } else {
                ++exitNonZero;
            }
            CloseHandle(active[idx]);
            active[idx] = active.back();
            active.pop_back();
        } else {
            for (HANDLE h : active) CloseHandle(h);
            active.clear();
        }
    };

    for (long i = 0; i < totalCount; ++i) {
        while (active.size() >= maxConc) {
            waitOne();
        }

        std::vector<wchar_t> cmdBuf(baseCmd.begin(), baseCmd.end());
        cmdBuf.push_back(L'\0');

        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        BOOL ok = CreateProcessW(
            exePath.c_str(),
            cmdBuf.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW,
            nullptr,
            nullptr,
            &si,
            &pi);

        if (!ok) {
            ++createFailed;
            continue;
        }
        CloseHandle(pi.hThread);
        ++launched;
        active.push_back(pi.hProcess);
    }

    while (!active.empty()) {
        waitOne();
    }

    QueryPerformanceCounter(&tEnd);
    double elapsedMs = static_cast<double>(tEnd.QuadPart - tStart.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);

    std::printf(
        "{\"total_requested\": %ld, \"launched\": %ld, \"create_failed\": %ld, \"exit_zero\": %ld, \"exit_nonzero\": %ld, \"elapsed_ms\": %.1f}\n",
        totalCount, launched, createFailed, exitZero, exitNonZero, elapsedMs);
    return (createFailed == 0 && exitNonZero == 0) ? 0 : 2;
}
