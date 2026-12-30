#pragma once

#include "des_raii.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace des {

struct DesConfig {
    bool dynamic_plx_log = false;
    std::uint32_t dispatcher_func = 0;
    bool input_hook_always_on = false;
    bool dispatcher_bit22 = false;
    std::uint32_t bench_wa = 0;
    bool named_pipe_enabled = true;
    bool send_to_service_rpc = true;
    bool enable_sagv = false;
    std::uint32_t long_turbo = 1;
    std::uint32_t its_current_setting = 0;
    std::map<std::wstring, std::uint64_t> app_rules;
};

struct ProcCacheEntry {
    std::uint32_t pid = 0;
    std::wstring name_lower_no_ext;
    std::uint32_t handle_count = 0;
    std::uint32_t parent_pid = 0;
};

// Callback invoked for 0x94 (flag 2), 0xB2 (flag 1), 0xB3 (flag 3).
using ControlNotifyCallback =
    std::function<void(DWORD dwControl, std::uint32_t size, const std::uint8_t* data)>;

DesConfig LoadDesConfigReadOnly();

std::wstring ExtractLowerExeStem(const std::wstring& fullPath);

bool IsIgnoredForegroundApp(const std::wstring& lowerNoExt);

class ForegroundRawInputController {
public:
    ForegroundRawInputController(const DesConfig& config, HANDLE stopEvent,
                                 ControlNotifyCallback notifyCallback);
    ~ForegroundRawInputController() noexcept;

    ForegroundRawInputController(const ForegroundRawInputController&) = delete;
    ForegroundRawInputController& operator=(const ForegroundRawInputController&) = delete;

    // Must be called on the message-pump thread (owns HWND_MESSAGE and SetWinEventHook).
    bool StartOnMessageThread(HINSTANCE instance);

    // Must be called on the message-pump thread before destroying state.
    void StopOnMessageThread() noexcept;

    HWND message_hwnd() const noexcept { return msg_hwnd_.get(); }
    DWORD message_thread_id() const noexcept { return msg_thread_id_; }

    // Opcode 0x1004: evaluates (level == 0) || (enable_sagv && level == 3) || (bit22 && level == 1).
    bool ApplyFgGateLevel(std::uint8_t level) noexcept;

    // Opcode 0x1007: removes up to |count| exited PIDs from tracked process map under std::mutex.
    std::size_t RemoveExitPid(const std::uint32_t* pids, std::size_t count);

    std::size_t TrackedProcessCount() const;

private:
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) noexcept;
    static void CALLBACK WinEventProc(HWINEVENTHOOK hook, DWORD event, HWND hwnd, LONG idObject,
                                      LONG idChild, DWORD eventThread, DWORD eventTime) noexcept;

    void OnWmInput(LPARAM lParam) noexcept;
    void HandleWinEvent(HWND hwnd, LONG idObject, LONG idChild) noexcept;

    bool RegisterRawInput(HWND target) const noexcept;
    void UnregisterRawInput() const noexcept;

    void WatchdogThreadProc();
    void ForegroundWorkerProc();
    void InputActivityWorkerProc();

    void RunForegroundEvaluation(HWND eventHwnd, LONG idObject, LONG idChild);
    bool LookupOrQueryProcess(std::uint32_t pid, ProcCacheEntry& out);
    std::wstring ResolveUwpChildAppName(HWND fgHwnd, std::uint32_t hostPid);
    void TryWriteEppTurbo(std::uint32_t val) const noexcept;
    void UpdatePriorityBoostIfEnabled(std::uint32_t newPid, bool boost);
    void RollbackPriorityIfNeeded(std::uint32_t prevPid);
    void SendForegroundPayload(DWORD dwControl, std::uint32_t pid, const std::wstring& appName,
                               std::uint32_t appInfo2Ai);

    static bool WaitStoppableMs(HANDLE stopEvent, DWORD ms) noexcept;

    const DesConfig config_;
    HANDLE stop_event_ = nullptr;
    ControlNotifyCallback notify_cb_;

    UniqueNullHandle fg_event_;
    UniqueNullHandle activity_event_;
    ScopedHwnd msg_hwnd_;
    UniqueWinEventHook win_event_hook_;
    DWORD msg_thread_id_ = 0;
    bool raw_input_registered_ = false;
    bool started_ = false;

    std::atomic<bool> fg_hook_enabled_{false};
    std::atomic<bool> explorer_fg_{false};
    std::atomic<bool> force_eval_{false};
    std::atomic<bool> uwp_retry_flag_{false};

    mutable std::mutex pending_mutex_;
    HWND pending_hwnd_ = nullptr;
    LONG pending_id_object_ = 0;
    LONG pending_id_child_ = 0;

    mutable std::mutex proc_map_mutex_;
    std::map<std::uint32_t, ProcCacheEntry> proc_map_;

    std::map<std::uint32_t, DWORD> saved_priorities_;

    std::vector<BYTE> raw_input_buf_;

    std::uint32_t self_pid_ = 0;
    std::uint32_t prev_fg_pid_ = 0;
    std::uint32_t prev_event_pid_ = 0;
    std::uint32_t last_processed_pid_ = 0;
    std::uint8_t last_nonzero_nibble_ = 0;
    std::uint8_t current_nibble_ = 0;

    std::jthread watchdog_thread_;
    std::jthread fg_worker_thread_;
    std::jthread activity_worker_thread_;

    static std::atomic<ForegroundRawInputController*> s_active_instance_;
};

} // namespace des
