#include "wmi_bridge.hpp"
#include "logging.hpp"

#include <atomic>
#include <cstring>

namespace tbm {

namespace {

bool ConnectRootWmi(ComPtr<IWbemServices>& outSvc) {
    outSvc.reset();
    ComPtr<IWbemLocator> locator;
    HRESULT hr = ::CoCreateInstance(
        CLSID_WbemLocator,
        nullptr,
        CLSCTX_INPROC_SERVER,
        IID_IWbemLocator,
        reinterpret_cast<void**>(locator.put()));
    if (FAILED(hr) || !locator) {
        return false;
    }
    UniqueBstr ns(L"ROOT\\WMI");
    if (!ns) {
        return false;
    }
    hr = locator->ConnectServer(ns.get(), nullptr, nullptr, nullptr, 0, nullptr, nullptr, outSvc.put());
    if (FAILED(hr) || !outSvc) {
        return false;
    }
    hr = ::CoSetProxyBlanket(
        outSvc.get(),
        RPC_C_AUTHN_WINNT,
        RPC_C_AUTHZ_NONE,
        nullptr,
        RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE,
        nullptr,
        EOAC_NONE);
    if (FAILED(hr)) {
        outSvc.reset();
        return false;
    }
    return true;
}

bool ExecMethodSimple(const wchar_t* className,
                      const wchar_t* instancePath,
                      const wchar_t* methodName,
                      const std::function<bool(IWbemClassObject*)>& fillIn,
                      const std::function<void(IWbemClassObject*)>& readOut) {
    ScopedComInit com(COINIT_MULTITHREADED);
    if (!com.ok()) {
        return false;
    }
    ComPtr<IWbemServices> svc;
    if (!ConnectRootWmi(svc)) {
        return false;
    }

    UniqueBstr clsBstr(className);
    ComPtr<IWbemClassObject> clsObj;
    HRESULT hr = svc->GetObject(clsBstr.get(), 0, nullptr, clsObj.put(), nullptr);
    if (FAILED(hr) || !clsObj) {
        return false;
    }

    ComPtr<IWbemClassObject> inSig;
    if (fillIn) {
        hr = clsObj->GetMethod(methodName, 0, inSig.put(), nullptr);
        if (FAILED(hr)) {
            return false;
        }
    }

    ComPtr<IWbemClassObject> inInst;
    if (inSig) {
        hr = inSig->SpawnInstance(0, inInst.put());
        if (FAILED(hr) || !inInst || !fillIn(inInst.get())) {
            return false;
        }
    }

    UniqueBstr objPath(instancePath ? instancePath : className);
    UniqueBstr methodBstr(methodName);
    ComPtr<IWbemClassObject> outObj;
    hr = svc->ExecMethod(objPath.get(), methodBstr.get(), 0, nullptr, inInst.get(), outObj.put(), nullptr);
    if (FAILED(hr)) {
        return false;
    }
    if (readOut && outObj) {
        readOut(outObj.get());
    }
    return true;
}

bool QueryFirstInstancePath(const wchar_t* className, std::wstring& outPath) {
    outPath.clear();
    ScopedComInit com(COINIT_MULTITHREADED);
    if (!com.ok()) {
        return false;
    }
    ComPtr<IWbemServices> svc;
    if (!ConnectRootWmi(svc)) {
        return false;
    }
    UniqueBstr clsBstr(className);
    ComPtr<IEnumWbemClassObject> enumerator;
    HRESULT hr = svc->CreateInstanceEnum(clsBstr.get(), WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, enumerator.put());
    if (FAILED(hr) || !enumerator) {
        return false;
    }
    ComPtr<IWbemClassObject> inst;
    ULONG returned = 0;
    hr = enumerator->Next(2000, 1, inst.put(), &returned);
    if (FAILED(hr) || returned == 0 || !inst) {
        return false;
    }
    UniqueVariant relPath;
    if (SUCCEEDED(inst->Get(L"__RELPATH", 0, relPath.get(), nullptr, nullptr)) &&
        relPath->vt == VT_BSTR && relPath->bstrVal) {
        outPath = relPath->bstrVal;
        return true;
    }
    return false;
}

class EventSink final : public IWbemObjectSink {
public:
    using Callback = std::function<void(IWbemClassObject*)>;

    explicit EventSink(Callback cb) : cb_(std::move(cb)) {}

    ULONG STDMETHODCALLTYPE AddRef() override {
        return refCount_.fetch_add(1u, std::memory_order_relaxed) + 1u;
    }

    ULONG STDMETHODCALLTYPE Release() override {
        const ULONG n = refCount_.fetch_sub(1u, std::memory_order_acq_rel) - 1u;
        if (n == 0u) {
            delete this;
        }
        return n;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) {
            return E_POINTER;
        }
        if (riid == IID_IUnknown || riid == IID_IWbemObjectSink) {
            *ppv = static_cast<IWbemObjectSink*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    HRESULT STDMETHODCALLTYPE Indicate(LONG objCount, IWbemClassObject** objArray) override {
        if (cb_ && objArray) {
            for (LONG i = 0; i < objCount; ++i) {
                if (objArray[i]) {
                    cb_(objArray[i]);
                }
            }
        }
        return WBEM_S_NO_ERROR;
    }

    HRESULT STDMETHODCALLTYPE SetStatus(LONG /*flags*/, HRESULT /*hResult*/, BSTR /*param*/, IWbemClassObject* /*objParam*/) override {
        return WBEM_S_NO_ERROR;
    }

private:
    std::atomic<ULONG> refCount_{1};
    Callback cb_;
};

bool VariantToI32(const VARIANT& v, std::int32_t& out) noexcept {
    if (v.vt == VT_I4) {
        out = v.lVal;
        return true;
    }
    if (v.vt == VT_UI4) {
        out = static_cast<std::int32_t>(v.ulVal);
        return true;
    }
    if (v.vt == VT_UI1) {
        out = static_cast<std::int32_t>(v.bVal);
        return true;
    }
    return false;
}

} // namespace

WmiBridge::~WmiBridge() {
    Stop();
}

bool WmiBridge::Start(DispatcherEventFn onDispatcherEvent,
                      UtilityEventFn onUtilityEvent,
                      ReportStatusFn onReportStatus) {
    Stop();
    onDispatcherEvent_ = std::move(onDispatcherEvent);
    onUtilityEvent_ = std::move(onUtilityEvent);
    onReportStatus_ = std::move(onReportStatus);

    stopEvent_.reset(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent_) {
        return false;
    }
    thread_ = std::jthread([this](std::stop_token st) { MonitorThread(st); });
    return true;
}

void WmiBridge::Stop() {
    if (stopEvent_) {
        ::SetEvent(stopEvent_.get());
    }
    thread_.request_stop();
    if (thread_.joinable()) {
        thread_.join();
    }
    stopEvent_.reset();
}

void WmiBridge::MonitorThread(std::stop_token st) {
    ScopedComInit com(COINIT_MULTITHREADED);
    if (!com.ok()) {
        log::Write(log::Level::Warn, L"wmi", L"CoInitializeEx failed hr=0x%08lX", static_cast<unsigned long>(com.hr()));
        return;
    }

    ComPtr<IWbemServices> svc;
    if (!ConnectRootWmi(svc)) {
        log::Write(log::Level::Warn, L"wmi", L"ConnectServer ROOT\\WMI failed");
        return;
    }

    UniqueBstr wql(L"WQL");
    ComPtr<EventSink> sinkDisp(new EventSink([this](IWbemClassObject* obj) {
        UniqueVariant v;
        if (SUCCEEDED(obj->Get(L"powerlevel", 0, v.get(), nullptr, nullptr))) {
            std::int32_t lvl = 0;
            if (VariantToI32(*v.get(), lvl) && onDispatcherEvent_) {
                onDispatcherEvent_(lvl);
            }
        }
    }));

    ComPtr<EventSink> sinkUtil(new EventSink([this](IWbemClassObject* obj) {
        UniqueVariant v;
        if (SUCCEEDED(obj->Get(L"PressTypeDataVal", 0, v.get(), nullptr, nullptr)) && v->vt == VT_I4) {
            if (onUtilityEvent_) {
                onUtilityEvent_(v->lVal);
            }
        }
    }));

    ComPtr<EventSink> sinkStatus(new EventSink([this](IWbemClassObject* obj) {
        UniqueVariant vt;
        UniqueVariant vv;
        if (SUCCEEDED(obj->Get(L"Type", 0, vt.get(), nullptr, nullptr)) && vt->vt == VT_I4 && vt->lVal > 0 &&
            SUCCEEDED(obj->Get(L"Value", 0, vv.get(), nullptr, nullptr)) && vv->vt == VT_I4) {
            if (onReportStatus_) {
                onReportStatus_(vt->lVal, vv->lVal);
            }
        }
    }));

    UniqueBstr qDisp(L"select * from Lenovo_Dispatcher_Event");
    UniqueBstr qUtil(L"select * from LENOVO_UTILITY_EVENT");
    UniqueBstr qStatus(L"select * from LENOVO_REPORT_STATUS_TO_DISPATCHER_EVENT");

    const HRESULT hrDisp   = svc->ExecNotificationQueryAsync(wql.get(), qDisp.get(), 0, nullptr, sinkDisp.get());
    const HRESULT hrUtil   = svc->ExecNotificationQueryAsync(wql.get(), qUtil.get(), 0, nullptr, sinkUtil.get());
    const HRESULT hrStatus = svc->ExecNotificationQueryAsync(wql.get(), qStatus.get(), 0, nullptr, sinkStatus.get());
    const bool okDisp   = SUCCEEDED(hrDisp);
    const bool okUtil   = SUCCEEDED(hrUtil);
    const bool okStatus = SUCCEEDED(hrStatus);
    const bool anyOk    = okDisp || okUtil || okStatus;

    auto isOptionalClassAbsent = [](HRESULT hr) noexcept {
        return hr == WBEM_E_INVALID_CLASS || hr == WBEM_E_NOT_FOUND;
    };
    auto logSubFailure = [&](const wchar_t* clsName, HRESULT hr) {
        if (anyOk && isOptionalClassAbsent(hr)) {
            log::Write(log::Level::Info, L"wmi", L"Optional WMI class %s not present on this model (hr=0x%08lX)",
                       clsName, static_cast<unsigned long>(hr));
        } else {
            log::Write(log::Level::Warn, L"wmi", L"Subscribe %s failed hr=0x%08lX",
                       clsName, static_cast<unsigned long>(hr));
        }
    };

    if (!okDisp) {
        logSubFailure(L"Lenovo_Dispatcher_Event", hrDisp);
    }
    if (!okUtil) {
        logSubFailure(L"LENOVO_UTILITY_EVENT", hrUtil);
    }
    if (!okStatus) {
        logSubFailure(L"LENOVO_REPORT_STATUS_TO_DISPATCHER_EVENT", hrStatus);
    }
    log::Write(log::Level::Info, L"wmi", L"Subscriptions disp=%d util=%d status=%d",
               okDisp ? 1 : 0, okUtil ? 1 : 0, okStatus ? 1 : 0);

    if (!anyOk) {
        return;
    }

    while (!st.stop_requested()) {
        if (::WaitForSingleObject(stopEvent_.get(), INFINITE) == WAIT_OBJECT_0 || st.stop_requested()) {
            break;
        }
    }

    if (okDisp) {
        svc->CancelAsyncCall(sinkDisp.get());
    }
    if (okUtil) {
        svc->CancelAsyncCall(sinkUtil.get());
    }
    if (okStatus) {
        svc->CancelAsyncCall(sinkStatus.get());
    }
}

bool WmiBridge::OtherMethodGetFeatureValue(std::uint32_t id, std::uint32_t& outValue) {
    outValue = 0;
    std::wstring instPath;
    if (!QueryFirstInstancePath(L"LENOVO_OTHER_METHOD", instPath)) {
        return false;
    }
    std::uint32_t result = 0;
    const bool ok = ExecMethodSimple(
        L"LENOVO_OTHER_METHOD",
        instPath.c_str(),
        L"GetFeatureValue",
        [id](IWbemClassObject* inObj) {
            UniqueVariant v;
            v->vt = VT_I4;
            v->lVal = static_cast<LONG>(id);
            return SUCCEEDED(inObj->Put(L"IDs", 0, v.get(), 0));
        },
        [&result](IWbemClassObject* outObj) {
            UniqueVariant v;
            std::int32_t val = 0;
            if (SUCCEEDED(outObj->Get(L"value", 0, v.get(), nullptr, nullptr)) && VariantToI32(*v.get(), val)) {
                result = static_cast<std::uint32_t>(val);
            }
        });
    if (ok) {
        outValue = result;
    }
    return ok;
}

bool WmiBridge::OtherMethodSetFeatureValue(std::uint32_t id, std::uint32_t value) {
    std::wstring instPath;
    if (!QueryFirstInstancePath(L"LENOVO_OTHER_METHOD", instPath)) {
        return false;
    }
    return ExecMethodSimple(
        L"LENOVO_OTHER_METHOD",
        instPath.c_str(),
        L"SetFeatureValue",
        [id, value](IWbemClassObject* inObj) {
            UniqueVariant vid;
            vid->vt = VT_I4;
            vid->lVal = static_cast<LONG>(id);
            UniqueVariant vval;
            vval->vt = VT_I4;
            vval->lVal = static_cast<LONG>(value);
            return SUCCEEDED(inObj->Put(L"IDs", 0, vid.get(), 0)) &&
                   SUCCEEDED(inObj->Put(L"value", 0, vval.get(), 0));
        },
        nullptr);
}

bool WmiBridge::GamezoneGetProductInfo(std::uint32_t& outData) {
    outData = 0;
    std::wstring instPath;
    if (!QueryFirstInstancePath(L"LENOVO_GAMEZONE_DATA", instPath)) {
        return false;
    }
    std::uint32_t result = 0;
    const bool ok = ExecMethodSimple(
        L"LENOVO_GAMEZONE_DATA",
        instPath.c_str(),
        L"GetProductInfo",
        nullptr,
        [&result](IWbemClassObject* outObj) {
            UniqueVariant v;
            std::int32_t val = 0;
            if (SUCCEEDED(outObj->Get(L"Data", 0, v.get(), nullptr, nullptr)) && VariantToI32(*v.get(), val)) {
                result = static_cast<std::uint32_t>(val);
            }
        });
    if (ok) {
        outData = result;
    }
    return ok;
}

bool WmiBridge::GamezoneSetSmartFanMode(std::uint32_t mode) {
    std::wstring instPath;
    if (!QueryFirstInstancePath(L"LENOVO_GAMEZONE_DATA", instPath)) {
        return false;
    }
    return ExecMethodSimple(
        L"LENOVO_GAMEZONE_DATA",
        instPath.c_str(),
        L"SetSmartFanMode",
        [mode](IWbemClassObject* inObj) {
            UniqueVariant v;
            v->vt = VT_I4;
            v->lVal = static_cast<LONG>(mode);
            return SUCCEEDED(inObj->Put(L"Data", 0, v.get(), 0));
        },
        nullptr);
}

bool WmiBridge::SetBiosSettingAndSave(const std::wstring& settingParameter) {
    std::wstring setPath;
    std::wstring savePath;
    if (!QueryFirstInstancePath(L"Lenovo_SetBiosSetting", setPath) ||
        !QueryFirstInstancePath(L"Lenovo_SaveBiosSettings", savePath)) {
        return false;
    }
    const bool setOk = ExecMethodSimple(
        L"Lenovo_SetBiosSetting",
        setPath.c_str(),
        L"SetBiosSetting",
        [&settingParameter](IWbemClassObject* inObj) {
            UniqueBstr b(settingParameter.c_str());
            if (!b) {
                return false;
            }
            UniqueVariant v;
            v->vt = VT_BSTR;
            v->bstrVal = ::SysAllocString(b.get());
            if (!v->bstrVal) {
                return false;
            }
            return SUCCEEDED(inObj->Put(L"parameter", 0, v.get(), 0));
        },
        nullptr);
    if (!setOk) {
        return false;
    }
    return ExecMethodSimple(L"Lenovo_SaveBiosSettings", savePath.c_str(), L"SaveBiosSettings", nullptr, nullptr);
}

} // namespace tbm
