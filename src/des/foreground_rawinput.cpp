#include "foreground_rawinput.hpp"

#include <cstring>
#include <cwctype>
#include <vector>

namespace des {
namespace {

constexpr wchar_t kRawInputClassName[] = L"ThinkBookDES.RawInput";

const std::set<std::wstring>& IgnoreAppSet() {
    static const std::set<std::wstring> kIgnored = {
        L"lockapp",
        L"facebeautify",
        L"userssctrl",
        L"searchhost",
        L"fnhotkeyutility",
        L"lsf",
        L"lenovonow.task",
        L"shellexperiencehost",
        L"procdump",
    };
    return kIgnored;
}

bool ReadRegDword(HKEY key, const wchar_t* name, std::uint32_t& out) noexcept {
    if (!key) {
        return false;
    }
    DWORD value = 0;
    DWORD type = 0;
    DWORD size = sizeof(value);
    const LSTATUS st =
        RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size);
    if (st != ERROR_SUCCESS || type != REG_DWORD || size != sizeof(DWORD)) {
        return false;
    }
    out = value;
    return true;
}

bool ReadRegDwordFallback(HKEY primary, HKEY secondary, const wchar_t* name,
                          std::uint32_t& out) noexcept {
    if (ReadRegDword(primary, name, out)) {
        return true;
    }
    return ReadRegDword(secondary, name, out);
}

void LoadAppRulesFromKey(HKEY key, std::map<std::wstring, std::uint64_t>& outRules) {
    DWORD valueCount = 0;
    DWORD maxNameLen = 0;
    DWORD maxDataLen = 0;
    if (RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &valueCount,
                         &maxNameLen, &maxDataLen, nullptr, nullptr) != ERROR_SUCCESS) {
        return;
    }

    const DWORD nameBufCap = (maxNameLen < 512u ? 512u : maxNameLen) + 2u;
    const DWORD dataBufCap = (maxDataLen < 16u ? 16u : maxDataLen);
    std::vector<wchar_t> nameBuf(nameBufCap, L'\0');
    std::vector<BYTE> dataBuf(dataBufCap, 0);

    for (DWORD idx = 0; idx < valueCount; ++idx) {
        DWORD nameLen = nameBufCap;
        DWORD dataLen = dataBufCap;
        DWORD type = 0;
        const LSTATUS st =
            RegEnumValueW(key, idx, nameBuf.data(), &nameLen, nullptr, &type, dataBuf.data(),
                          &dataLen);
        if (st != ERROR_SUCCESS) {
            continue;
        }
        if (nameLen == 0 || nameBuf[0] != L'!') {
            continue;
        }
        std::wstring keyName(nameBuf.data() + 1, nameLen - 1);
        keyName = ToLowerAsciiWide(std::move(keyName));
        if (keyName.size() > 4 && keyName.compare(keyName.size() - 4, 4, L".exe") == 0) {
            keyName.resize(keyName.size() - 4);
        }
        if (keyName.empty()) {
            continue;
        }

        std::uint64_t ruleVal = 0;
        if (type == REG_DWORD && dataLen == sizeof(std::uint32_t)) {
            std::uint32_t v32 = 0;
            std::memcpy(&v32, dataBuf.data(), sizeof(v32));
            ruleVal = v32;
        } else if (type == REG_QWORD && dataLen == sizeof(std::uint64_t)) {
            std::memcpy(&ruleVal, dataBuf.data(), sizeof(ruleVal));
        } else {
            continue;
        }
        outRules[keyName] = ruleVal;
    }
}

struct UwpEnumContext {
    std::uint32_t host_pid = 0;
    std::uint32_t child_pid = 0;
};

BOOL CALLBACK FindUwpChildPidProc(HWND hwnd, LPARAM lParam) noexcept {
    auto* ctx = reinterpret_cast<UwpEnumContext*>(lParam);
    if (!ctx) {
        return FALSE;
    }
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != 0 && pid != ctx->host_pid) {
        ctx->child_pid = pid;
        return FALSE;
    }
    return TRUE;
}

} // namespace

std::atomic<ForegroundRawInputController*> ForegroundRawInputController::s_active_instance_{
    nullptr};

DesConfig LoadDesConfigReadOnly() {
    DesConfig cfg{};
    UniqueRegKey params;
    UniqueRegKey perf;
    UniqueRegKey slider;
    (void)RegOpenKeyExW(HKEY_LOCAL_MACHINE, kParamsRegPath, 0, KEY_READ, params.put());
    (void)RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPerfRegPath, 0, KEY_READ, perf.put());
    (void)RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPowerSliderRegPath, 0, KEY_READ, slider.put());
    if (!params && !perf && !slider) {
        return cfg;
    }

    std::uint32_t tmp = 0;
    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_DynamicPLxLOG", tmp)) {
        cfg.dynamic_plx_log = (tmp == 1u);
    }

    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_Dytctest", tmp)) {
        cfg.dispatcher_func = tmp;
    } else if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_DispatcherFunc", tmp)) {
        cfg.dispatcher_func = tmp;
    }
    cfg.input_hook_always_on = ((cfg.dispatcher_func & 0x00801000u) != 0u);
    cfg.dispatcher_bit22 = ((cfg.dispatcher_func & 0x00400000u) != 0u);

    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_BenchWA", tmp)) {
        cfg.bench_wa = tmp;
    }
    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_NamedPipe", tmp)) {
        cfg.named_pipe_enabled = (tmp == 1u);
    }
    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_Send2ServOption", tmp)) {
        cfg.send_to_service_rpc = (tmp == 1u);
    }
    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_EnableSAGV", tmp)) {
        cfg.enable_sagv = (tmp == 1u);
    }
    if (ReadRegDwordFallback(params.get(), slider.get(), L"Policy_LONGTurbo", tmp)) {
        cfg.long_turbo = tmp;
    }
    if (ReadRegDwordFallback(slider.get(), params.get(), L"ITS_CurrentSetting", tmp)) {
        cfg.its_current_setting = tmp;
    }

    if ((cfg.bench_wa & 0x2u) != 0u) {
        if (params) {
            LoadAppRulesFromKey(params.get(), cfg.app_rules);
        }
        if (perf) {
            LoadAppRulesFromKey(perf.get(), cfg.app_rules);
        }
    }
    return cfg;
}

std::wstring ExtractLowerExeStem(const std::wstring& fullPath) {
    if (fullPath.empty()) {
        return {};
    }
    const std::size_t slash = fullPath.find_last_of(L"\\/");
    std::wstring base = (slash == std::wstring::npos) ? fullPath : fullPath.substr(slash + 1);
    base = ToLowerAsciiWide(std::move(base));
    if (base.size() > 4 && base.compare(base.size() - 4, 4, L".exe") == 0) {
        base.resize(base.size() - 4);
    }
    return base;
}

bool IsIgnoredForegroundApp(const std::wstring& lowerNoExt) {
    return IgnoreAppSet().find(lowerNoExt) != IgnoreAppSet().end();
}

ForegroundRawInputController::ForegroundRawInputController(const DesConfig& config,
                                                           HANDLE stopEvent,
                                                           ControlNotifyCallback notifyCallback)
    : config_(config),
      stop_event_(stopEvent),
      notify_cb_(std::move(notifyCallback)),
      fg_event_(CreateEventW(nullptr, TRUE, FALSE, nullptr)),
      self_pid_(GetCurrentProcessId()) {
    const std::uint32_t mode = config_.its_current_setting;
    const bool initialEnable = (mode == 0u) || (config_.enable_sagv && mode == 3u) ||
                               (config_.dispatcher_bit22 && mode == 1u);
    fg_hook_enabled_.store(initialEnable, std::memory_order_release);
}

ForegroundRawInputController::~ForegroundRawInputController() noexcept {
    StopOnMessageThread();
}

bool ForegroundRawInputController::StartOnMessageThread(HINSTANCE instance) {
    if (started_) {
        return true;
    }
    if (!fg_event_ || !stop_event_) {
        return false;
    }

    msg_thread_id_ = GetCurrentThreadId();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = &ForegroundRawInputController::WndProc;
    wc.hInstance = instance;
    wc.lpszClassName = kRawInputClassName;
    if (RegisterClassExW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return false;
    }

    HWND hwnd = CreateWindowExW(0, kRawInputClassName, L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr,
                                instance, this);
    if (!hwnd) {
        return false;
    }
    msg_hwnd_.reset(hwnd);

    s_active_instance_.store(this, std::memory_order_release);
    HWINEVENTHOOK hook =
        SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, nullptr,
                        &ForegroundRawInputController::WinEventProc, 0, 0,
                        WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    if (!hook) {
        s_active_instance_.store(nullptr, std::memory_order_release);
        msg_hwnd_.reset();
        return false;
    }
    win_event_hook_.reset(hook);

    fg_worker_thread_ = std::jthread([this]() { ForegroundWorkerProc(); });

    started_ = true;
    return true;
}

void ForegroundRawInputController::StopOnMessageThread() noexcept {
    if (stop_event_) {
        SetEvent(stop_event_);
    }

    if (win_event_hook_) {
        win_event_hook_.reset();
    }
    ForegroundRawInputController* expected = this;
    s_active_instance_.compare_exchange_strong(expected, nullptr, std::memory_order_acq_rel);

    if (fg_worker_thread_.joinable()) {
        fg_worker_thread_.join();
    }

    if (msg_hwnd_) {
        msg_hwnd_.reset();
    }
    started_ = false;
}

bool ForegroundRawInputController::ApplyFgGateLevel(std::uint8_t level) noexcept {
    const bool enable = (level == 0u) || (config_.enable_sagv && level == 3u) ||
                        (config_.dispatcher_bit22 && level == 1u);
    fg_hook_enabled_.store(enable, std::memory_order_release);
    if (enable && win_event_hook_ && fg_event_) {
        force_eval_.store(true, std::memory_order_release);
        SetEvent(fg_event_.get());
    }
    return true;
}

std::size_t ForegroundRawInputController::RemoveExitPid(const std::uint32_t* pids,
                                                        std::size_t count) {
    if (!pids || count == 0) {
        return 0;
    }
    std::size_t erased = 0;
    std::lock_guard<std::mutex> lock(proc_map_mutex_);
    for (std::size_t i = 0; i < count; ++i) {
        if (pids[i] == 0) {
            continue;
        }
        erased += proc_map_.erase(pids[i]);
    }
    return erased;
}

std::size_t ForegroundRawInputController::TrackedProcessCount() const {
    std::lock_guard<std::mutex> lock(proc_map_mutex_);
    return proc_map_.size();
}

LRESULT CALLBACK ForegroundRawInputController::WndProc(HWND hwnd, UINT msg, WPARAM wParam,
                                                       LPARAM lParam) noexcept {
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
    }

    switch (msg) {
        case WM_CLOSE:
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

void CALLBACK ForegroundRawInputController::WinEventProc(HWINEVENTHOOK /*hook*/, DWORD event,
                                                         HWND hwnd, LONG idObject, LONG idChild,
                                                         DWORD /*eventThread*/,
                                                         DWORD /*eventTime*/) noexcept {
    if (event != EVENT_SYSTEM_FOREGROUND) {
        return;
    }
    ForegroundRawInputController* self = s_active_instance_.load(std::memory_order_acquire);
    if (self) {
        self->HandleWinEvent(hwnd, idObject, idChild);
    }
}

void ForegroundRawInputController::HandleWinEvent(HWND hwnd, LONG idObject, LONG idChild) noexcept {
    {
        std::lock_guard<std::mutex> lock(pending_mutex_);
        pending_hwnd_ = hwnd;
        pending_id_object_ = idObject;
        pending_id_child_ = idChild;
    }
    if (fg_hook_enabled_.load(std::memory_order_acquire) && fg_event_) {
        SetEvent(fg_event_.get());
    }
}

DWORD ForegroundRawInputController::WaitForStopOrNewFgEvent(DWORD timeoutMs) const noexcept {
    HANDLE waits[2] = {stop_event_, fg_event_.get()};
    return WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
}

void ForegroundRawInputController::ForegroundWorkerProc() {
    HANDLE waits[2] = {fg_event_.get(), stop_event_};
    for (;;) {
        const DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (wr == WAIT_OBJECT_0 + 1 || wr == WAIT_FAILED) {
            break;
        }
        if (wr == WAIT_OBJECT_0) {
            ResetEvent(fg_event_.get());
            HWND hwnd = nullptr;
            LONG idObject = 0;
            LONG idChild = 0;
            {
                std::lock_guard<std::mutex> lock(pending_mutex_);
                hwnd = pending_hwnd_;
                idObject = pending_id_object_;
                idChild = pending_id_child_;
            }
            if (WaitForSingleObject(stop_event_, 0) == WAIT_OBJECT_0) {
                break;
            }
            RunForegroundEvaluation(hwnd, idObject, idChild);
        }
    }
}

bool ForegroundRawInputController::LookupOrQueryProcess(std::uint32_t pid, ProcCacheEntry& out) {
    out = {};
    if (pid == 0) {
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(proc_map_mutex_);
        const auto it = proc_map_.find(pid);
        if (it != proc_map_.end()) {
            out = it->second;
            return true;
        }
    }

    UniqueNullHandle proc(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!proc) {
        return false;
    }

    ProcCacheEntry entry{};
    entry.pid = pid;
    DWORD handleCount = 0;
    if (GetProcessHandleCount(proc.get(), &handleCount)) {
        entry.handle_count = handleCount;
    }
    const std::wstring imagePath = QueryProcessImagePath(proc.get());
    entry.name_lower_no_ext = ExtractLowerExeStem(imagePath);
    (void)QueryProcessParentPid(proc.get(), entry.parent_pid);

    {
        std::lock_guard<std::mutex> lock(proc_map_mutex_);
        proc_map_[pid] = entry;
    }
    out = std::move(entry);
    return true;
}

std::wstring ForegroundRawInputController::ResolveUwpChildAppName(HWND fgHwnd,
                                                                  std::uint32_t hostPid) {
    UwpEnumContext ctx{};
    ctx.host_pid = hostPid;
    EnumChildWindows(fgHwnd, &FindUwpChildPidProc, reinterpret_cast<LPARAM>(&ctx));
    if (ctx.child_pid == 0) {
        return L"applicationframehost";
    }
    ProcCacheEntry childEntry{};
    if (!LookupOrQueryProcess(ctx.child_pid, childEntry) || childEntry.name_lower_no_ext.empty()) {
        return L"applicationframehost";
    }
    return childEntry.name_lower_no_ext;
}

void ForegroundRawInputController::TryWriteEppTurbo(std::uint32_t val) const noexcept {
    UniqueRegKey key;
    LSTATUS st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kParamsRegPath, 0, KEY_SET_VALUE, key.put());
    if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) {
        st = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPowerSliderRegPath, 0, KEY_SET_VALUE, key.put());
    }
    if (st != ERROR_SUCCESS) {
        return;
    }
    RegSetValueExW(key.get(), L"Policy_EPPTurbo", 0, REG_DWORD,
                   reinterpret_cast<const BYTE*>(&val), sizeof(val));
}

void ForegroundRawInputController::UpdatePriorityBoostIfEnabled(std::uint32_t newPid, bool boost) {
    if ((config_.bench_wa & 0x1000u) == 0u || !boost || newPid == 0) {
        return;
    }
    UniqueNullHandle proc(
        OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, newPid));
    if (!proc) {
        return;
    }
    const DWORD oldClass = GetPriorityClass(proc.get());
    if (oldClass != 0 && saved_priorities_.find(newPid) == saved_priorities_.end()) {
        saved_priorities_[newPid] = oldClass;
    }
    SetPriorityClass(proc.get(), ABOVE_NORMAL_PRIORITY_CLASS);
}

void ForegroundRawInputController::RollbackPriorityIfNeeded(std::uint32_t prevPid) {
    if ((config_.bench_wa & 0x1000u) == 0u || prevPid == 0) {
        return;
    }
    const auto it = saved_priorities_.find(prevPid);
    if (it == saved_priorities_.end()) {
        return;
    }
    const DWORD origClass = it->second;
    saved_priorities_.erase(it);
    UniqueNullHandle proc(OpenProcess(PROCESS_SET_INFORMATION, FALSE, prevPid));
    if (proc) {
        SetPriorityClass(proc.get(), origClass);
    }
}

void ForegroundRawInputController::SendForegroundPayload(DWORD dwControl, std::uint32_t pid,
                                                         const std::wstring& appName,
                                                         std::uint32_t appInfo2Ai) {
    if (!notify_cb_) {
        return;
    }
    ForegroundPayload payload{};
    payload.pid = pid;
    // Cap at 59 wchars so appName is NUL-terminated and bytes +0x7C..+0x7F remain zero.
    const std::size_t maxChars = 59;
    const std::size_t copyLen = (appName.size() < maxChars) ? appName.size() : maxChars;
    if (copyLen > 0) {
        std::memcpy(payload.image_name, appName.data(), copyLen * sizeof(wchar_t));
    }
    payload.dw_app_info_2ai = appInfo2Ai;
    payload.reserved = 0u;
    notify_cb_(dwControl, static_cast<std::uint32_t>(sizeof(payload)),
               reinterpret_cast<const std::uint8_t*>(&payload));
}

void ForegroundRawInputController::RunForegroundEvaluation(HWND eventHwnd, LONG idObject,
                                                           LONG idChild) {
    HWND fgHwnd = GetForegroundWindow();
    DWORD fgPidRaw = 0;
    DWORD eventPidRaw = 0;
    if (fgHwnd) {
        GetWindowThreadProcessId(fgHwnd, &fgPidRaw);
    }
    if (eventHwnd) {
        GetWindowThreadProcessId(eventHwnd, &eventPidRaw);
    }

    const std::uint32_t fgPid = fgPidRaw;
    std::uint32_t eventPid = eventPidRaw;
    const bool forceFlag = force_eval_.load(std::memory_order_acquire);

    if (!forceFlag) {
        const bool pidChanged = (fgPid != prev_fg_pid_) || (eventPid != prev_event_pid_);
        if (!pidChanged || eventPid == self_pid_ || idObject == -9 || idObject == -8 ||
            idChild != 0) {
            return;
        }
    }

    prev_fg_pid_ = fgPid;
    prev_event_pid_ = eventPid;

    if (forceFlag) {
        eventPid = fgPid;
    } else if (fgPid != eventPid) {
        ProcCacheEntry eventInfo{};
        ProcCacheEntry fgInfo{};
        (void)LookupOrQueryProcess(eventPid, eventInfo);
        (void)LookupOrQueryProcess(fgPid, fgInfo);

        const std::wstring& evName = eventInfo.name_lower_no_ext;
        const std::wstring& fgName = fgInfo.name_lower_no_ext;

        if (evName.compare(0, 9, L"cinebench") == 0) {
            // Proceed immediately with eventPid.
        } else if (evName.compare(0, 6, L"qqlive") == 0 || fgName.compare(0, 6, L"qqlive") == 0) {
            const LONG_PTR style = fgHwnd ? GetWindowLongPtrW(fgHwnd, GWL_STYLE) : 0;
            if ((style & (WS_CAPTION | WS_MAXIMIZEBOX)) == 0) {
                return;
            }
            if (fgPid != 0u && fgPid != self_pid_) {
                eventPid = fgPid;
            }
        } else if (fgPid != 0u && fgPid != self_pid_) {
            // Zero-delay switch to live foreground window without blocking 1000 ms.
            eventPid = fgPid;
        } else if (evName.empty() && prev_event_pid_ == eventPid) {
            return;
        } else {
            const DWORD wr = WaitForStopOrNewFgEvent(60u);
            if (wr == WAIT_OBJECT_0 || wr == WAIT_OBJECT_0 + 1) {
                return;
            }
            fgHwnd = GetForegroundWindow();
            DWORD refreshedPid = 0;
            if (fgHwnd) {
                GetWindowThreadProcessId(fgHwnd, &refreshedPid);
            }
            eventPid = refreshedPid;
        }
    }

    const bool hadForce = force_eval_.exchange(false, std::memory_order_acq_rel);
    if (!hadForce && last_processed_pid_ == eventPid) {
        return;
    }

    ProcCacheEntry procInfo{};
    if (!LookupOrQueryProcess(eventPid, procInfo)) {
        last_processed_pid_ = eventPid;
        return;
    }

    std::wstring appName = procInfo.name_lower_no_ext;
    if (procInfo.handle_count == 0 || appName.find(L"dwm") != std::wstring::npos) {
        last_processed_pid_ = eventPid;
        return;
    }

    if (appName == L"applicationframehost") {
        // Warm UWP switch resolves immediately; cold launch retries with interruptible waits.
        if (fgHwnd) {
            appName = ResolveUwpChildAppName(fgHwnd, eventPid);
        }
        if (appName == L"applicationframehost") {
            const DWORD kDelays[2] = {80u, 220u};
            for (DWORD delayMs : kDelays) {
                const DWORD wr = WaitForStopOrNewFgEvent(delayMs);
                if (wr == WAIT_OBJECT_0 || wr == WAIT_OBJECT_0 + 1) {
                    return;
                }
                fgHwnd = GetForegroundWindow();
                DWORD curPid = 0;
                if (fgHwnd) {
                    GetWindowThreadProcessId(fgHwnd, &curPid);
                }
                if (curPid != eventPid) {
                    return;
                }
                if (fgHwnd) {
                    appName = ResolveUwpChildAppName(fgHwnd, eventPid);
                }
                if (appName != L"applicationframehost") {
                    break;
                }
            }
            if (appName == L"applicationframehost") {
                return;
            }
        }
    }

    if (!fg_hook_enabled_.load(std::memory_order_acquire)) {
        last_processed_pid_ = eventPid;
        return;
    }

    const bool ignored = IsIgnoredForegroundApp(appName);
    const std::uint32_t previousPid = last_processed_pid_;

    if ((config_.bench_wa & 0x2u) != 0u) {
        if (current_nibble_ != 0u) {
            last_nonzero_nibble_ = current_nibble_;
        }
        std::uint64_t ruleVal = 0;
        const auto it = config_.app_rules.find(appName);
        if (it != config_.app_rules.end()) {
            ruleVal = it->second;
        }
        const std::uint8_t nibble = static_cast<std::uint8_t>((ruleVal >> 24) & 0xFu);
        current_nibble_ = nibble;

        if (nibble != 0u && !ignored) {
            // Fixes stock bug at 0x140011725 where bool return value was stored as parent name.
            if (nibble == 1u && config_.long_turbo != 0u && procInfo.parent_pid != 0) {
                ProcCacheEntry parentInfo{};
                if (LookupOrQueryProcess(procInfo.parent_pid, parentInfo)) {
                    const std::wstring& parentName = parentInfo.name_lower_no_ext;
                    if (parentName == L"javaw" || parentName == L"pcmark10" ||
                        parentName == L"svchost") {
                        ruleVal ^= 0x320000u;
                    }
                }
            }

            const std::uint32_t appInfo2Ai = static_cast<std::uint32_t>(ruleVal & 0xFFFFFFFFu);
            TryWriteEppTurbo(appInfo2Ai);
            RollbackPriorityIfNeeded(previousPid);
            SendForegroundPayload(kCtrlFgMatched, eventPid, appName, appInfo2Ai);
            UpdatePriorityBoostIfEnabled(eventPid, true);
        } else {
            if (nibble == 1u && previousPid == procInfo.parent_pid) {
                return;
            }
            current_nibble_ = 0u;
            if (!ignored) {
                RollbackPriorityIfNeeded(previousPid);
                SendForegroundPayload(kCtrlFgUnmatched, eventPid, appName, 0u);
            }
        }
    } else if ((config_.bench_wa & 0x1u) != 0u) {
        if (!ignored) {
            SendForegroundPayload(kCtrlFgUnmatched, eventPid, appName, 0u);
        }
    }

    last_processed_pid_ = eventPid;
}

} // namespace des
