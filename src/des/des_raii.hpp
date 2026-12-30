#pragma once

#include <windows.h>
#include <objbase.h>
#include <rpc.h>
#include <winternl.h>

#include <cstddef>
#include <cstdint>
#include <string>

namespace des {

inline constexpr wchar_t kMutexName[] = L"LenovoPPM.Mutex_123edc";
inline constexpr wchar_t kParentExeName[] = L"ThinkBookDispatcher.exe";
inline constexpr wchar_t kServiceName[] = L"LenovoProcessManagement";
inline constexpr wchar_t kSvcRootRegPath[] =
    L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement";
inline constexpr wchar_t kParamsRegPath[] =
    L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Parameters";
inline constexpr wchar_t kPerfRegPath[] =
    L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Performance";
inline constexpr wchar_t kPowerSliderRegPath[] =
    L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement\\Performance\\PowerSlider";
inline constexpr wchar_t kPipeName[] = L"\\\\.\\Pipe\\Lenovo.Dispatcher.EndPoint_041978ea";
inline constexpr wchar_t kRpcProtSeq[] = L"ncacn_np";
inline constexpr wchar_t kRpcEndpoint[] = L"\\pipe\\Lenovo.ProcessManager.EndPoint_576a0c";

inline constexpr std::uint16_t kCmdStop = 0x0001u;
inline constexpr std::uint16_t kCmdOpst = 0x1001u;
inline constexpr std::uint16_t kCmdMiniWin = 0x1002u;
inline constexpr std::uint16_t kCmdFgGate = 0x1004u;
inline constexpr std::uint16_t kCmdSwOemv = 0x1005u;
inline constexpr std::uint16_t kCmdVb = 0x1006u;
inline constexpr std::uint16_t kCmdProcExit = 0x1007u;

inline constexpr std::uint8_t kStatusOk = 0u;
inline constexpr std::uint8_t kStatusError = 6u;

inline constexpr DWORD kCtrlFgMatched = 0x94u;
inline constexpr DWORD kCtrlFgUnmatched = 0xB2u;
inline constexpr DWORD kCtrlInputActivity = 0xB3u;
inline constexpr DWORD kCtrlAqmBackground = 0xB4u;

inline constexpr unsigned long kRpcFlagFgUnmatched = 1ul;
inline constexpr unsigned long kRpcFlagFgMatched = 2ul;
inline constexpr unsigned long kRpcFlagInputActivity = 3ul;
inline constexpr unsigned long kRpcFlagAqmBackground = 4ul;

#pragma pack(push, 1)
struct DispatcherPipeHeader {
    std::uint8_t seq;
    std::uint8_t reserved0;
    std::uint16_t cmd;
    std::uint8_t reserved1;
    std::uint8_t status;
    std::uint16_t payload_len;
};

struct OpstCommandFrame {
    DispatcherPipeHeader header;
    std::uint8_t its_mode;
    std::uint8_t enable;
    std::uint8_t arg2;
    std::uint8_t arg3;
    std::uint16_t extra;
};

struct MiniWinCommandFrame {
    DispatcherPipeHeader header;
    std::uint8_t enable;
};

struct FgGateCommandFrame {
    DispatcherPipeHeader header;
    std::uint8_t level;
};

struct SwOemvCommandFrame {
    DispatcherPipeHeader header;
    std::uint16_t p0;
    std::uint16_t p1;
    std::uint16_t p2;
};

struct VbCommandFrame {
    DispatcherPipeHeader header;
    std::uint8_t its_mode;
    std::uint8_t arg1;
};

struct ProcExitCommandFrame {
    DispatcherPipeHeader header;
    std::uint32_t pids[8];
};

// 0x88 (136 B) payload sent on RPC SendWin32Message flags 1, 2, 4.
// Compatible with both spec-ipc-des.md (image_name[0x3E], dwAPPInfo2AI, reserved)
// and spec-lnvdes.md (app_name[60], pad_7c, policy_value) when string length <= 59.
struct ForegroundPayload {
    std::uint32_t pid;
    wchar_t image_name[0x3E];
    std::uint32_t dw_app_info_2ai;
    std::uint32_t reserved;
};
#pragma pack(pop)

static_assert(sizeof(DispatcherPipeHeader) == 8);
static_assert(offsetof(DispatcherPipeHeader, seq) == 0);
static_assert(offsetof(DispatcherPipeHeader, reserved0) == 1);
static_assert(offsetof(DispatcherPipeHeader, cmd) == 2);
static_assert(offsetof(DispatcherPipeHeader, reserved1) == 4);
static_assert(offsetof(DispatcherPipeHeader, status) == 5);
static_assert(offsetof(DispatcherPipeHeader, payload_len) == 6);

static_assert(sizeof(OpstCommandFrame) == 14);
static_assert(sizeof(MiniWinCommandFrame) == 9);
static_assert(sizeof(FgGateCommandFrame) == 9);
static_assert(sizeof(SwOemvCommandFrame) == 14);
static_assert(sizeof(VbCommandFrame) == 10);
static_assert(sizeof(ProcExitCommandFrame) == 40);

static_assert(sizeof(ForegroundPayload) == 0x88);
static_assert(offsetof(ForegroundPayload, pid) == 0x00);
static_assert(offsetof(ForegroundPayload, image_name) == 0x04);
static_assert(offsetof(ForegroundPayload, dw_app_info_2ai) == 0x80);
static_assert(offsetof(ForegroundPayload, reserved) == 0x84);

class UniqueNullHandle {
public:
    UniqueNullHandle() noexcept = default;
    explicit UniqueNullHandle(HANDLE handle) noexcept
        : handle_(handle == INVALID_HANDLE_VALUE ? nullptr : handle) {}
    ~UniqueNullHandle() noexcept { reset(); }

    UniqueNullHandle(const UniqueNullHandle&) = delete;
    UniqueNullHandle& operator=(const UniqueNullHandle&) = delete;

    UniqueNullHandle(UniqueNullHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }
    UniqueNullHandle& operator=(UniqueNullHandle&& other) noexcept {
        if (this != &other) {
            reset(other.handle_);
            other.handle_ = nullptr;
        }
        return *this;
    }

    HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }

    void reset(HANDLE next = nullptr) noexcept {
        if (handle_ != nullptr) {
            CloseHandle(handle_);
        }
        handle_ = (next == INVALID_HANDLE_VALUE) ? nullptr : next;
    }

private:
    HANDLE handle_ = nullptr;
};

class UniqueFileHandle {
public:
    UniqueFileHandle() noexcept = default;
    explicit UniqueFileHandle(HANDLE handle) noexcept : handle_(handle) {}
    ~UniqueFileHandle() noexcept { reset(); }

    UniqueFileHandle(const UniqueFileHandle&) = delete;
    UniqueFileHandle& operator=(const UniqueFileHandle&) = delete;

    UniqueFileHandle(UniqueFileHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = INVALID_HANDLE_VALUE;
    }
    UniqueFileHandle& operator=(UniqueFileHandle&& other) noexcept {
        if (this != &other) {
            reset(other.handle_);
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept {
        return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr;
    }

    void reset(HANDLE next = INVALID_HANDLE_VALUE) noexcept {
        if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) {
            CloseHandle(handle_);
        }
        handle_ = next;
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

class UniqueRegKey {
public:
    UniqueRegKey() noexcept = default;
    explicit UniqueRegKey(HKEY key) noexcept : key_(key) {}
    ~UniqueRegKey() noexcept { reset(); }

    UniqueRegKey(const UniqueRegKey&) = delete;
    UniqueRegKey& operator=(const UniqueRegKey&) = delete;

    UniqueRegKey(UniqueRegKey&& other) noexcept : key_(other.key_) { other.key_ = nullptr; }
    UniqueRegKey& operator=(UniqueRegKey&& other) noexcept {
        if (this != &other) {
            reset(other.key_);
            other.key_ = nullptr;
        }
        return *this;
    }

    HKEY get() const noexcept { return key_; }
    HKEY* put() noexcept {
        reset();
        return &key_;
    }
    explicit operator bool() const noexcept { return key_ != nullptr; }

    void reset(HKEY next = nullptr) noexcept {
        if (key_ != nullptr) {
            RegCloseKey(key_);
        }
        key_ = next;
    }

private:
    HKEY key_ = nullptr;
};

class UniqueScHandle {
public:
    UniqueScHandle() noexcept = default;
    explicit UniqueScHandle(SC_HANDLE handle) noexcept : handle_(handle) {}
    ~UniqueScHandle() noexcept { reset(); }

    UniqueScHandle(const UniqueScHandle&) = delete;
    UniqueScHandle& operator=(const UniqueScHandle&) = delete;

    UniqueScHandle(UniqueScHandle&& other) noexcept : handle_(other.handle_) {
        other.handle_ = nullptr;
    }
    UniqueScHandle& operator=(UniqueScHandle&& other) noexcept {
        if (this != &other) {
            reset(other.handle_);
            other.handle_ = nullptr;
        }
        return *this;
    }

    SC_HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }

    void reset(SC_HANDLE next = nullptr) noexcept {
        if (handle_ != nullptr) {
            CloseServiceHandle(handle_);
        }
        handle_ = next;
    }

private:
    SC_HANDLE handle_ = nullptr;
};

class UniqueModule {
public:
    UniqueModule() noexcept = default;
    explicit UniqueModule(HMODULE module) noexcept : module_(module) {}
    ~UniqueModule() noexcept { reset(); }

    UniqueModule(const UniqueModule&) = delete;
    UniqueModule& operator=(const UniqueModule&) = delete;

    UniqueModule(UniqueModule&& other) noexcept : module_(other.module_) {
        other.module_ = nullptr;
    }
    UniqueModule& operator=(UniqueModule&& other) noexcept {
        if (this != &other) {
            reset(other.module_);
            other.module_ = nullptr;
        }
        return *this;
    }

    HMODULE get() const noexcept { return module_; }
    HMODULE release() noexcept {
        HMODULE out = module_;
        module_ = nullptr;
        return out;
    }
    explicit operator bool() const noexcept { return module_ != nullptr; }

    void reset(HMODULE next = nullptr) noexcept {
        if (module_ != nullptr) {
            FreeLibrary(module_);
        }
        module_ = next;
    }

private:
    HMODULE module_ = nullptr;
};

class UniqueWaitHandle {
public:
    UniqueWaitHandle() noexcept = default;
    explicit UniqueWaitHandle(HANDLE waitHandle) noexcept : wait_handle_(waitHandle) {}
    ~UniqueWaitHandle() noexcept { reset(); }

    UniqueWaitHandle(const UniqueWaitHandle&) = delete;
    UniqueWaitHandle& operator=(const UniqueWaitHandle&) = delete;

    UniqueWaitHandle(UniqueWaitHandle&& other) noexcept : wait_handle_(other.wait_handle_) {
        other.wait_handle_ = nullptr;
    }
    UniqueWaitHandle& operator=(UniqueWaitHandle&& other) noexcept {
        if (this != &other) {
            reset(other.wait_handle_);
            other.wait_handle_ = nullptr;
        }
        return *this;
    }

    HANDLE get() const noexcept { return wait_handle_; }
    explicit operator bool() const noexcept { return wait_handle_ != nullptr; }

    void reset(HANDLE next = nullptr) noexcept {
        if (wait_handle_ != nullptr) {
            UnregisterWaitEx(wait_handle_, INVALID_HANDLE_VALUE);
        }
        wait_handle_ = next;
    }

private:
    HANDLE wait_handle_ = nullptr;
};

class UniqueWinEventHook {
public:
    UniqueWinEventHook() noexcept = default;
    explicit UniqueWinEventHook(HWINEVENTHOOK hook) noexcept : hook_(hook) {}
    ~UniqueWinEventHook() noexcept { reset(); }

    UniqueWinEventHook(const UniqueWinEventHook&) = delete;
    UniqueWinEventHook& operator=(const UniqueWinEventHook&) = delete;

    UniqueWinEventHook(UniqueWinEventHook&& other) noexcept : hook_(other.hook_) {
        other.hook_ = nullptr;
    }
    UniqueWinEventHook& operator=(UniqueWinEventHook&& other) noexcept {
        if (this != &other) {
            reset(other.hook_);
            other.hook_ = nullptr;
        }
        return *this;
    }

    HWINEVENTHOOK get() const noexcept { return hook_; }
    explicit operator bool() const noexcept { return hook_ != nullptr; }

    void reset(HWINEVENTHOOK next = nullptr) noexcept {
        if (hook_ != nullptr) {
            UnhookWinEvent(hook_);
        }
        hook_ = next;
    }

private:
    HWINEVENTHOOK hook_ = nullptr;
};

class UniqueRpcString {
public:
    UniqueRpcString() noexcept = default;
    ~UniqueRpcString() noexcept { reset(); }

    UniqueRpcString(const UniqueRpcString&) = delete;
    UniqueRpcString& operator=(const UniqueRpcString&) = delete;

    UniqueRpcString(UniqueRpcString&& other) noexcept : str_(other.str_) {
        other.str_ = nullptr;
    }
    UniqueRpcString& operator=(UniqueRpcString&& other) noexcept {
        if (this != &other) {
            reset(other.str_);
            other.str_ = nullptr;
        }
        return *this;
    }

    RPC_WSTR get() const noexcept { return str_; }
    RPC_WSTR* put() noexcept {
        reset();
        return &str_;
    }
    explicit operator bool() const noexcept { return str_ != nullptr; }

    void reset(RPC_WSTR next = nullptr) noexcept {
        if (str_ != nullptr) {
            RpcStringFreeW(&str_);
        }
        str_ = next;
    }

private:
    RPC_WSTR str_ = nullptr;
};

class UniqueRpcBinding {
public:
    UniqueRpcBinding() noexcept = default;
    ~UniqueRpcBinding() noexcept { reset(); }

    UniqueRpcBinding(const UniqueRpcBinding&) = delete;
    UniqueRpcBinding& operator=(const UniqueRpcBinding&) = delete;

    UniqueRpcBinding(UniqueRpcBinding&& other) noexcept : binding_(other.binding_) {
        other.binding_ = nullptr;
    }
    UniqueRpcBinding& operator=(UniqueRpcBinding&& other) noexcept {
        if (this != &other) {
            reset(other.binding_);
            other.binding_ = nullptr;
        }
        return *this;
    }

    RPC_BINDING_HANDLE get() const noexcept { return binding_; }
    RPC_BINDING_HANDLE* put() noexcept {
        reset();
        return &binding_;
    }
    explicit operator bool() const noexcept { return binding_ != nullptr; }

    void reset(RPC_BINDING_HANDLE next = nullptr) noexcept {
        if (binding_ != nullptr) {
            RpcBindingFree(&binding_);
        }
        binding_ = next;
    }

private:
    RPC_BINDING_HANDLE binding_ = nullptr;
};

class ScopedHwnd {
public:
    ScopedHwnd() noexcept = default;
    explicit ScopedHwnd(HWND hwnd) noexcept : hwnd_(hwnd) {}
    ~ScopedHwnd() noexcept { reset(); }

    ScopedHwnd(const ScopedHwnd&) = delete;
    ScopedHwnd& operator=(const ScopedHwnd&) = delete;

    ScopedHwnd(ScopedHwnd&& other) noexcept : hwnd_(other.hwnd_) { other.hwnd_ = nullptr; }
    ScopedHwnd& operator=(ScopedHwnd&& other) noexcept {
        if (this != &other) {
            reset(other.hwnd_);
            other.hwnd_ = nullptr;
        }
        return *this;
    }

    HWND get() const noexcept { return hwnd_; }
    HWND release() noexcept {
        HWND out = hwnd_;
        hwnd_ = nullptr;
        return out;
    }
    explicit operator bool() const noexcept { return hwnd_ != nullptr; }

    void reset(HWND next = nullptr) noexcept {
        if (hwnd_ != nullptr && IsWindow(hwnd_)) {
            DestroyWindow(hwnd_);
        }
        hwnd_ = next;
    }

private:
    HWND hwnd_ = nullptr;
};

class ScopedComInit {
public:
    explicit ScopedComInit(DWORD coinit = COINIT_APARTMENTTHREADED) noexcept
        : hr_(CoInitializeEx(nullptr, coinit)) {}
    ~ScopedComInit() noexcept {
        if (hr_ == S_OK || hr_ == S_FALSE) {
            CoUninitialize();
        }
    }

    ScopedComInit(const ScopedComInit&) = delete;
    ScopedComInit& operator=(const ScopedComInit&) = delete;

    HRESULT result() const noexcept { return hr_; }
    bool succeeded() const noexcept { return SUCCEEDED(hr_); }

private:
    HRESULT hr_;
};

inline std::wstring ToLowerAsciiWide(std::wstring value) {
    for (wchar_t& ch : value) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
    }
    return value;
}

inline std::wstring QueryProcessImagePath(HANDLE process) {
    DWORD cap = 1024;
    for (;;) {
        std::wstring buf(cap, L'\0');
        DWORD len = cap;
        if (QueryFullProcessImageNameW(process, 0, buf.data(), &len)) {
            buf.resize(len);
            return buf;
        }
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || cap >= 32768) {
            return {};
        }
        cap *= 2;
    }
}

inline bool QueryProcessParentPid(HANDLE process, std::uint32_t& outParentPid) noexcept {
    outParentPid = 0;
    using FnNtQueryInfoProc =
        NTSTATUS(NTAPI*)(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG);
    const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return false;
    }
    auto* ntQuery = reinterpret_cast<FnNtQueryInfoProc>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!ntQuery) {
        return false;
    }
    struct ProcessBasicInfoExact {
        NTSTATUS ExitStatus;
        std::uint32_t ReservedPad;
        PVOID PebBaseAddress;
        ULONG_PTR AffinityMask;
        LONG BasePriority;
        std::uint32_t PriorityPad;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR InheritedFromUniqueProcessId;
    };
    static_assert(sizeof(ProcessBasicInfoExact) == 0x30);
    static_assert(offsetof(ProcessBasicInfoExact, InheritedFromUniqueProcessId) == 0x28);

    ProcessBasicInfoExact pbi{};
    ULONG retLen = 0;
    const NTSTATUS status =
        ntQuery(process, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
    if (status < 0 || retLen != sizeof(pbi)) {
        return false;
    }
    outParentPid = static_cast<std::uint32_t>(pbi.InheritedFromUniqueProcessId);
    return true;
}

inline bool VerifyParentIsThinkBookDispatcher(std::wstring* outParentPath = nullptr,
                                              std::wstring* outExpectedPath = nullptr,
                                              UniqueNullHandle* outParentSyncHandle = nullptr) {
    if (outParentSyncHandle) {
        outParentSyncHandle->reset();
    }
    std::uint32_t parentPid = 0;
    if (!QueryProcessParentPid(GetCurrentProcess(), parentPid) || parentPid == 0) {
        return false;
    }

    bool hasSync = true;
    UniqueNullHandle parent(
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, parentPid));
    if (!parent) {
        hasSync = false;
        parent.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parentPid));
        if (!parent) {
            return false;
        }
    }

    const std::wstring parentPath = QueryProcessImagePath(parent.get());
    const std::wstring selfPath = QueryProcessImagePath(GetCurrentProcess());
    if (parentPath.empty() || selfPath.empty()) {
        return false;
    }

    const std::size_t slash = selfPath.find_last_of(L'\\');
    if (slash == std::wstring::npos) {
        return false;
    }
    const std::wstring expectedPath = selfPath.substr(0, slash + 1) + kParentExeName;

    if (outParentPath) {
        *outParentPath = parentPath;
    }
    if (outExpectedPath) {
        *outExpectedPath = expectedPath;
    }

    const bool matched = (_wcsicmp(parentPath.c_str(), expectedPath.c_str()) == 0);
    if (matched && outParentSyncHandle && hasSync) {
        *outParentSyncHandle = std::move(parent);
    }
    return matched;
}

} // namespace des
