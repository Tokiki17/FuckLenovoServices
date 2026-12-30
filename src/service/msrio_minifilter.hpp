#pragma once

#include "config_policy.hpp"
#include "ipc_wire.hpp"
#include "raii.hpp"

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace tbm {

struct BackgroundMetrics {
    float aqmTotalCpuPct = 0.0f;
    float apmBenchCpuPct = 0.0f;
    float dccCpuPct      = 0.0f;
    bool  apmBenchActive = false;
    bool  dccActive      = false;
    int   dccLevel       = 0;
};

class MinifilterEngine {
public:
    using ProcExitBatchCallback = std::function<void(const std::array<std::uint32_t, 8>& pids)>;
    using DisplayStateCallback  = std::function<void(std::uint32_t state)>;

    MinifilterEngine() = default;
    ~MinifilterEngine();

    MinifilterEngine(const MinifilterEngine&) = delete;
    MinifilterEngine& operator=(const MinifilterEngine&) = delete;

    bool Start(const policy::PolicyConfig& cfg,
               const policy::CpuTopology& topo,
               ProcExitBatchCallback onExitBatch,
               DisplayStateCallback onDisplayState);
    void Stop();

    void TrackAqmProcess(DWORD pid);
    void TrackApmBenchProcess(DWORD pid, float cpuPct);
    void TrackDccProcess(DWORD pid, float cpuPct);
    void OnForegroundProcessChange(DWORD pid, const std::wstring& exeStemLower);

    BackgroundMetrics CheckBackground_AQM();
    bool CheckBackground_APMBench(float cpuPct);
    int CheckBackground_DCC(float cpuPct, bool zwBackgroundActive);

    std::uint64_t DroppedEventCount() const noexcept { return droppedEvents_.load(std::memory_order_relaxed); }

private:
    struct TrackedCpuSample {
        std::uint64_t creationTime = 0;
        std::uint64_t lastKernelUser100ns = 0;
        std::uint64_t lastSampleTime100ns = 0;
        float         lastCpuPct = 0.0f;
    };

    void PortListenerThread(std::stop_token st);
    void ConsumerThread(std::stop_token st);
    void CreateProcMonitorThread(std::stop_token st);

    void HandleProcessCreate(const wire::ProcQueueEntry& entry);
    void EnqueueProcessExit(std::uint32_t pid);
    void ApplyEcoQoSAndAffinity(DWORD pid, std::uint64_t affinityMask);
    void ApplyProcessAffinity(DWORD pid, std::uint64_t affinityMask);
    bool IsProtectedAntivirusProcess(const std::wstring& stemLower) const;

    policy::PolicyConfig cfg_{};
    policy::CpuTopology  topo_{};
    ProcExitBatchCallback onExitBatch_;
    DisplayStateCallback  onDisplayState_;

    UniqueNullHandle stopEvent_;
    std::jthread listenerThread_;
    std::jthread consumerThread_;
    std::jthread procMonitorThread_;

    // Copy-by-value bounded deque (no off-by-one, no raw pointer race).
    static constexpr std::size_t kMaxQueueCapacity = 200u;
    std::mutex queueMutex_;
    std::condition_variable queueCv_;
    std::deque<wire::ProcQueueEntry> createQueue_;
    std::unordered_set<std::uint32_t> exitPidSet_;
    bool stopping_ = false;
    std::atomic<std::uint64_t> droppedEvents_{0};

    // Double-buffered 30s CreateProcMonitor maps.
    std::mutex procMapMutex_;
    std::unordered_map<std::uint32_t, std::wstring> procMaps_[2];
    std::size_t activeMapIdx_ = 0;

    // Background CPU tracking maps (AQM / APMBench / DCC).
    std::mutex bgMutex_;
    std::unordered_map<DWORD, TrackedCpuSample> aqmProcesses_;
    BackgroundMetrics metrics_{};
};

} // namespace tbm
