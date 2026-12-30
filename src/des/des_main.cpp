#include "des_raii.hpp"
#include "foreground_rawinput.hpp"
#include "igcl_opst.hpp"
#include "pipe_rpc_client.hpp"

#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace {

bool EqualsIgnoreCaseAscii(const char* a, const char* b) noexcept {
    if (!a || !b) {
        return false;
    }
    while (*a && *b) {
        char ca = *a;
        char cb = *b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = static_cast<char>(ca + ('a' - 'A'));
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = static_cast<char>(cb + ('a' - 'A'));
        }
        if (ca != cb) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

bool ContainsForbiddenImports(std::string& outDetails) {
    const auto* base = reinterpret_cast<const std::uint8_t*>(GetModuleHandleW(nullptr));
    if (!base) {
        outDetails = "GetModuleHandleW(nullptr) failed";
        return true;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        outDetails = "Invalid DOS signature";
        return true;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        outDetails = "Invalid NT signature";
        return true;
    }
    const IMAGE_DATA_DIRECTORY& dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        outDetails = "No import directory";
        return false;
    }

    const char* forbiddenDlls[] = {"lenovocamera.dll", "amdadlx64.dll", "lenovoipf.dll"};
    const char* forbiddenFuncs[] = {"setwindowshookexw", "setwindowshookexa", "terminatethread"};

    bool foundForbidden = false;
    std::ostringstream oss;

    const auto* imp = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + dir.VirtualAddress);
    for (; imp->Name != 0; ++imp) {
        const char* dllName = reinterpret_cast<const char*>(base + imp->Name);
        for (const char* badDll : forbiddenDlls) {
            if (EqualsIgnoreCaseAscii(dllName, badDll)) {
                foundForbidden = true;
                oss << "forbidden_dll=" << dllName << " ";
            }
        }
        const DWORD thunkRva =
            (imp->OriginalFirstThunk != 0) ? imp->OriginalFirstThunk : imp->FirstThunk;
        if (thunkRva == 0) {
            continue;
        }
        const auto* thunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base + thunkRva);
        for (; thunk->u1.AddressOfData != 0; ++thunk) {
            if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                continue;
            }
            const auto* byName =
                reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(base + thunk->u1.AddressOfData);
            const char* fnName = byName->Name;
            for (const char* badFn : forbiddenFuncs) {
                if (EqualsIgnoreCaseAscii(fnName, badFn)) {
                    foundForbidden = true;
                    oss << "forbidden_import=" << dllName << "!" << fnName << " ";
                }
            }
        }
    }

    outDetails = oss.str();
    return foundForbidden;
}

void WriteReportOutput(const std::wstring& outPath, const std::string& text) {
    if (!outPath.empty()) {
        des::UniqueFileHandle file(CreateFileW(outPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                                               nullptr));
        if (file) {
            DWORD written = 0;
            (void)WriteFile(file.get(), text.data(), static_cast<DWORD>(text.size()), &written,
                            nullptr);
        }
    }

    const HANDLE stdoutHandle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (stdoutHandle != nullptr && stdoutHandle != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        (void)WriteFile(stdoutHandle, text.data(), static_cast<DWORD>(text.size()), &written,
                        nullptr);
    }
}

int RunSelfTest(const std::wstring& outPath) {
    std::ostringstream oss;
    bool allPass = true;

    auto check = [&](const char* name, bool ok) {
        oss << (ok ? "[PASS] " : "[FAIL] ") << name << "\r\n";
        if (!ok) {
            allPass = false;
        }
    };

    oss << "ThinkBookDES Self-Test Report\r\n";
    oss << "-----------------------------\r\n";

    check("sizeof(DispatcherPipeHeader) == 8", sizeof(des::DispatcherPipeHeader) == 8);
    check("sizeof(OpstCommandFrame) == 14", sizeof(des::OpstCommandFrame) == 14);
    check("sizeof(MiniWinCommandFrame) == 9", sizeof(des::MiniWinCommandFrame) == 9);
    check("sizeof(FgGateCommandFrame) == 9", sizeof(des::FgGateCommandFrame) == 9);
    check("sizeof(SwOemvCommandFrame) == 14", sizeof(des::SwOemvCommandFrame) == 14);
    check("sizeof(VbCommandFrame) == 10", sizeof(des::VbCommandFrame) == 10);
    check("sizeof(ProcExitCommandFrame) == 40", sizeof(des::ProcExitCommandFrame) == 40);

    check("sizeof(ForegroundPayload) == 0x88", sizeof(des::ForegroundPayload) == 0x88);
    check("offsetof(ForegroundPayload, pid) == 0x00",
          offsetof(des::ForegroundPayload, pid) == 0x00);
    check("offsetof(ForegroundPayload, image_name) == 0x04",
          offsetof(des::ForegroundPayload, image_name) == 0x04);
    check("offsetof(ForegroundPayload, dw_app_info_2ai) == 0x80",
          offsetof(des::ForegroundPayload, dw_app_info_2ai) == 0x80);
    check("offsetof(ForegroundPayload, reserved) == 0x84",
          offsetof(des::ForegroundPayload, reserved) == 0x84);

    check("sizeof(ctl_application_id_t) == 0x10", sizeof(igcl::ctl_application_id_t) == 0x10);
    check("sizeof(ctl_init_args_t) == 0x24", sizeof(igcl::ctl_init_args_t) == 0x24);
    check("sizeof(ctl_display_properties_t) == 0xC8",
          sizeof(igcl::ctl_display_properties_t) == 0xC8);
    check("offsetof(ctl_display_properties_t, DisplayConfigFlags) == 0x30",
          offsetof(igcl::ctl_display_properties_t, DisplayConfigFlags) == 0x30);
    check("sizeof(ctl_power_optimization_caps_t) == 0x0C",
          sizeof(igcl::ctl_power_optimization_caps_t) == 0x0C);
    check("sizeof(ctl_power_optimization_dpst_t) == 0x10",
          sizeof(igcl::ctl_power_optimization_dpst_t) == 0x10);
    check("sizeof(ctl_power_optimization_settings_t) == 0x2C",
          sizeof(igcl::ctl_power_optimization_settings_t) == 0x2C);

    // Frame length validation checks (tolerates stock payload_len quirk on 0x1005/0x1007).
    check("ValidateFrameLength(0x0001, 8)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdStop, 8));
    check("ValidateFrameLength(0x1001, 14)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdOpst, 14));
    check("ValidateFrameLength(0x1001, 13) == false",
          !des::PipeRpcClient::ValidateFrameLength(des::kCmdOpst, 13));
    check("ValidateFrameLength(0x1002, 9)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdMiniWin, 9));
    check("ValidateFrameLength(0x1004, 9)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdFgGate, 9));
    check("ValidateFrameLength(0x1005, 14)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdSwOemv, 14));
    check("ValidateFrameLength(0x1006, 10)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdVb, 10));
    check("ValidateFrameLength(0x1007, 40)",
          des::PipeRpcClient::ValidateFrameLength(des::kCmdProcExit, 40));
    check("ValidateFrameLength(0x1007, 39) == false",
          !des::PipeRpcClient::ValidateFrameLength(des::kCmdProcExit, 39));

    // Helper checks.
    check("ExtractLowerExeStem",
          des::ExtractLowerExeStem(L"C:\\Apps\\Cyberpunk2077.EXE") == L"cyberpunk2077");
    check("IsIgnoredForegroundApp(searchhost)",
          des::IsIgnoredForegroundApp(L"searchhost"));
    check("!IsIgnoredForegroundApp(cinebench)",
          !des::IsIgnoredForegroundApp(L"cinebench"));

    // Verify self PE import table excludes prohibited DLLs/APIs.
    std::string forbiddenDetails;
    const bool hasForbidden = ContainsForbiddenImports(forbiddenDetails);
    check("Zero forbidden imports (LenovoCamera/ADLX/LenovoIPF/SetWindowsHookEx/TerminateThread)",
          !hasForbidden);
    if (hasForbidden) {
        oss << "       details: " << forbiddenDetails << "\r\n";
    }

    // Read-only registry configuration probe.
    const des::DesConfig cfg = des::LoadDesConfigReadOnly();
    char cfgBuf[256]{};
    std::snprintf(cfgBuf, sizeof(cfgBuf),
                  "[INFO] Config: DispatcherFunc=0x%08X BenchWA=0x%08X NamedPipe=%d Rpc=%d "
                  "SAGV=%d Bit22=%d AlwaysOnInput=%d ITS=%u AppRules=%zu\r\n",
                  cfg.dispatcher_func, cfg.bench_wa, cfg.named_pipe_enabled ? 1 : 0,
                  cfg.send_to_service_rpc ? 1 : 0, cfg.enable_sagv ? 1 : 0,
                  cfg.dispatcher_bit22 ? 1 : 0, cfg.input_hook_always_on ? 1 : 0,
                  cfg.its_current_setting, cfg.app_rules.size());
    oss << cfgBuf;

    // Verify RemoveExitPid compiles and behaves cleanly on empty map.
    des::UniqueNullHandle testStop(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    des::ForegroundRawInputController fgTest(cfg, testStop.get(), {});
    const std::uint32_t samplePids[8] = {100, 200, 300, 400, 500, 600, 700, 800};
    check("RemoveExitPid empty map returns 0", fgTest.RemoveExitPid(samplePids, 8) == 0);

    // Read-only ControlLib.dll probe (never mutates display power optimization settings).
    igcl::IgclOpstController igclCtrl;
    const igcl::IgclProbeReport probe = igclCtrl.ProbeReadOnly();
    char igclBuf[512]{};
    std::snprintf(igclBuf, sizeof(igclBuf),
                  "[INFO] IGCL Probe: loaded=%d loadErr=%lu exports=%d initAttempt=%d "
                  "initRet=0x%08X closeRet=0x%08X supportedVer=0x%08X adapters=%u displays=%u "
                  "attached=%u dpstDisplays=%u capsRet=0x%08X capsFeat=0x%08X getRet=0x%08X "
                  "enable=%u level=%u min=%u max=%u dpstSupp=0x%08X dpstEn=0x%08X note=\"%s\"\r\n",
                  probe.dll_loaded ? 1 : 0, static_cast<unsigned long>(probe.win32_load_error),
                  probe.exports_resolved ? 1 : 0, probe.init_attempted ? 1 : 0,
                  probe.init_result, probe.close_result, probe.supported_version,
                  probe.adapter_count, probe.total_displays, probe.attached_displays,
                  probe.dpst_supported_displays, probe.first_caps_result,
                  probe.first_caps_features, probe.first_get_result,
                  static_cast<unsigned>(probe.first_dpst_enable),
                  static_cast<unsigned>(probe.first_dpst_level),
                  static_cast<unsigned>(probe.first_dpst_min),
                  static_cast<unsigned>(probe.first_dpst_max), probe.first_dpst_supported,
                  probe.first_dpst_enabled, probe.note.c_str());
    oss << igclBuf;

    if (probe.init_attempted && probe.init_result == igcl::CTL_RESULT_SUCCESS) {
        check("IGCL ctlClose returned CTL_RESULT_SUCCESS",
              probe.close_result == igcl::CTL_RESULT_SUCCESS);
    } else {
        oss << "[INFO] IGCL ctlInit unsupported or unavailable non-elevated; treated as clean "
               "no-op probe\r\n";
    }

    oss << "Overall: " << (allPass ? "PASS" : "FAIL") << "\r\n";
    WriteReportOutput(outPath, oss.str());
    return allPass ? 0 : 1;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    bool selfTest = false;
    std::wstring outPath;

    for (int i = 1; i < argc; ++i) {
        if (_wcsicmp(argv[i], L"--self-test") == 0) {
            selfTest = true;
        } else if (_wcsicmp(argv[i], L"--out") == 0 && (i + 1) < argc) {
            outPath = argv[++i];
        }
    }

    if (selfTest) {
        return RunSelfTest(outPath);
    }

    // Single-instance mutex (RAII).
    des::UniqueNullHandle instanceMutex(CreateMutexW(nullptr, FALSE, des::kMutexName));
    if (!instanceMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
        return -1;
    }

    // Strict parent-process check against <des_dir>\ThinkBookDispatcher.exe (zero leaked handles).
    if (!des::VerifyParentIsThinkBookDispatcher()) {
        return -1;
    }

    const des::DesConfig config = des::LoadDesConfigReadOnly();

    des::UniqueNullHandle stopEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent) {
        return -1;
    }

    igcl::IgclOpstController igclController;
    igclController.SetInitialItsMode(static_cast<std::uint8_t>(config.its_current_setting & 0xFFu));

    std::atomic<des::PipeRpcClient*> rpcClientPtr{nullptr};
    auto notifyCallback = [&rpcClientPtr](DWORD dwControl, std::uint32_t size,
                                          const std::uint8_t* data) {
        des::PipeRpcClient* client = rpcClientPtr.load(std::memory_order_acquire);
        if (client) {
            (void)client->SendControlNotification(dwControl, size, data);
        }
    };

    des::ForegroundRawInputController fgController(config, stopEvent.get(), notifyCallback);
    if (!fgController.StartOnMessageThread(GetModuleHandleW(nullptr))) {
        return -1;
    }

    des::PipeRpcClient pipeRpcClient(config.named_pipe_enabled, config.send_to_service_rpc,
                                     stopEvent.get(), fgController, igclController);
    rpcClientPtr.store(&pipeRpcClient, std::memory_order_release);
    pipeRpcClient.Start(fgController.message_hwnd(), fgController.message_thread_id());

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    // Reverse-order clean teardown: pipe/RPC first, then hooks/raw input/workers/window, then mutex.
    SetEvent(stopEvent.get());
    rpcClientPtr.store(nullptr, std::memory_order_release);
    pipeRpcClient.Stop();
    fgController.StopOnMessageThread();

    return 0;
}
