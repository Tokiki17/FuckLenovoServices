#pragma once

#include "raii.hpp"

#include <windows.h>
#include <wbemidl.h>

#include <cstdint>
#include <functional>
#include <string>
#include <thread>

namespace tbm {

class WmiBridge {
public:
    using DispatcherEventFn = std::function<void(std::int32_t powerLevel)>;
    using UtilityEventFn    = std::function<void(std::int32_t pressTypeVal)>;
    using ReportStatusFn    = std::function<void(std::int32_t type, std::int32_t value)>;

    WmiBridge() = default;
    ~WmiBridge();

    WmiBridge(const WmiBridge&) = delete;
    WmiBridge& operator=(const WmiBridge&) = delete;

    bool Start(DispatcherEventFn onDispatcherEvent,
               UtilityEventFn onUtilityEvent,
               ReportStatusFn onReportStatus);
    void Stop();

    // Synchronous ROOT\WMI method helpers (call on any thread; each manages its own COM scope).
    bool OtherMethodGetFeatureValue(std::uint32_t id, std::uint32_t& outValue);
    bool OtherMethodSetFeatureValue(std::uint32_t id, std::uint32_t value);
    bool GamezoneGetProductInfo(std::uint32_t& outData);
    bool GamezoneSetSmartFanMode(std::uint32_t mode);
    bool SetBiosSettingAndSave(const std::wstring& settingParameter);

private:
    void MonitorThread(std::stop_token st);

    DispatcherEventFn onDispatcherEvent_;
    UtilityEventFn    onUtilityEvent_;
    ReportStatusFn    onReportStatus_;

    UniqueNullHandle stopEvent_;
    std::jthread thread_;
};

} // namespace tbm
