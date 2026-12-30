#pragma once

#include <windows.h>
#include <rpc.h>
#include <winternl.h>
#include <powrprof.h>
#include <userenv.h>
#include <objbase.h>
#include <oaidl.h>
#include <bcrypt.h>

#include <cstdint>
#include <string>
#include <utility>

namespace tbm {

template <typename HandleT, typename CloseFn, HandleT InvalidVal>
class UniqueResource {
public:
    UniqueResource() noexcept = default;
    explicit UniqueResource(HandleT value) noexcept : value_(value) {}
    ~UniqueResource() noexcept { reset(); }

    UniqueResource(const UniqueResource&) = delete;
    UniqueResource& operator=(const UniqueResource&) = delete;

    UniqueResource(UniqueResource&& other) noexcept
        : value_(std::exchange(other.value_, InvalidVal)) {}

    UniqueResource& operator=(UniqueResource&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.value_, InvalidVal));
        }
        return *this;
    }

    HandleT get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ != InvalidVal; }

    HandleT release() noexcept { return std::exchange(value_, InvalidVal); }

    void reset(HandleT value = InvalidVal) noexcept {
        if (value_ != InvalidVal) {
            CloseFn{}(value_);
        }
        value_ = value;
    }

    HandleT* put() noexcept {
        reset();
        return &value_;
    }

private:
    HandleT value_ = InvalidVal;
};

struct CloseHandleDeleter {
    void operator()(HANDLE h) const noexcept { ::CloseHandle(h); }
};

struct RegCloseKeyDeleter {
    void operator()(HKEY k) const noexcept { ::RegCloseKey(k); }
};

struct FreeLibraryDeleter {
    void operator()(HMODULE m) const noexcept { ::FreeLibrary(m); }
};

struct LocalFreeDeleter {
    void operator()(HLOCAL p) const noexcept { ::LocalFree(p); }
};

struct DestroyEnvBlockDeleter {
    void operator()(LPVOID p) const noexcept { ::DestroyEnvironmentBlock(p); }
};

struct UnregisterWaitDeleter {
    void operator()(HANDLE h) const noexcept { ::UnregisterWaitEx(h, INVALID_HANDLE_VALUE); }
};

struct UnregisterPowerNotifyDeleter {
    void operator()(HPOWERNOTIFY h) const noexcept { ::UnregisterPowerSettingNotification(h); }
};

struct UnregisterSuspendNotifyDeleter {
    void operator()(HPOWERNOTIFY h) const noexcept { ::PowerUnregisterSuspendResumeNotification(h); }
};

struct CloseScHandleDeleter {
    void operator()(SC_HANDLE h) const noexcept { ::CloseServiceHandle(h); }
};

struct RpcBindingVectorDeleter {
    void operator()(RPC_BINDING_VECTOR* vec) const noexcept {
        RPC_BINDING_VECTOR* tmp = vec;
        ::RpcBindingVectorFree(&tmp);
    }
};

struct BcryptAlgDeleter {
    void operator()(BCRYPT_ALG_HANDLE h) const noexcept { ::BCryptCloseAlgorithmProvider(h, 0); }
};

struct BcryptHashDeleter {
    void operator()(BCRYPT_HASH_HANDLE h) const noexcept { ::BCryptDestroyHash(h); }
};

using UniqueNullHandle     = UniqueResource<HANDLE, CloseHandleDeleter, nullptr>;
using UniqueFileHandle     = UniqueResource<HANDLE, CloseHandleDeleter, INVALID_HANDLE_VALUE>;
using UniqueRegKey         = UniqueResource<HKEY, RegCloseKeyDeleter, nullptr>;
using UniqueModule         = UniqueResource<HMODULE, FreeLibraryDeleter, nullptr>;
using UniqueLocalMem       = UniqueResource<HLOCAL, LocalFreeDeleter, nullptr>;
using UniqueEnvBlock       = UniqueResource<LPVOID, DestroyEnvBlockDeleter, nullptr>;
using UniqueWaitHandle     = UniqueResource<HANDLE, UnregisterWaitDeleter, nullptr>;
using UniquePowerNotify    = UniqueResource<HPOWERNOTIFY, UnregisterPowerNotifyDeleter, nullptr>;
using UniqueSuspendNotify  = UniqueResource<HPOWERNOTIFY, UnregisterSuspendNotifyDeleter, nullptr>;
using UniqueScHandle       = UniqueResource<SC_HANDLE, CloseScHandleDeleter, nullptr>;
using UniqueRpcBindingVec  = UniqueResource<RPC_BINDING_VECTOR*, RpcBindingVectorDeleter, nullptr>;
using UniqueBcryptAlg      = UniqueResource<BCRYPT_ALG_HANDLE, BcryptAlgDeleter, nullptr>;
using UniqueBcryptHash     = UniqueResource<BCRYPT_HASH_HANDLE, BcryptHashDeleter, nullptr>;

template <typename T>
class ComPtr {
public:
    ComPtr() noexcept = default;
    explicit ComPtr(T* ptr) noexcept : ptr_(ptr) {}
    ~ComPtr() noexcept { reset(); }

    ComPtr(const ComPtr& other) noexcept : ptr_(other.ptr_) {
        if (ptr_) {
            ptr_->AddRef();
        }
    }

    ComPtr& operator=(const ComPtr& other) noexcept {
        if (this != &other) {
            if (other.ptr_) {
                other.ptr_->AddRef();
            }
            if (ptr_) {
                ptr_->Release();
            }
            ptr_ = other.ptr_;
        }
        return *this;
    }

    ComPtr(ComPtr&& other) noexcept : ptr_(std::exchange(other.ptr_, nullptr)) {}

    ComPtr& operator=(ComPtr&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.ptr_, nullptr));
        }
        return *this;
    }

    T* get() const noexcept { return ptr_; }
    T* operator->() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset(T* ptr = nullptr) noexcept {
        if (ptr_) {
            ptr_->Release();
        }
        ptr_ = ptr;
    }

    T** put() noexcept {
        reset();
        return &ptr_;
    }

    T* detach() noexcept { return std::exchange(ptr_, nullptr); }

private:
    T* ptr_ = nullptr;
};

class UniqueBstr {
public:
    UniqueBstr() noexcept = default;
    explicit UniqueBstr(const wchar_t* s) noexcept : bstr_(s ? ::SysAllocString(s) : nullptr) {}
    ~UniqueBstr() noexcept { reset(); }

    UniqueBstr(const UniqueBstr&) = delete;
    UniqueBstr& operator=(const UniqueBstr&) = delete;

    UniqueBstr(UniqueBstr&& other) noexcept : bstr_(std::exchange(other.bstr_, nullptr)) {}
    UniqueBstr& operator=(UniqueBstr&& other) noexcept {
        if (this != &other) {
            reset(std::exchange(other.bstr_, nullptr));
        }
        return *this;
    }

    BSTR get() const noexcept { return bstr_; }
    explicit operator bool() const noexcept { return bstr_ != nullptr; }
    void reset(BSTR b = nullptr) noexcept {
        if (bstr_) {
            ::SysFreeString(bstr_);
        }
        bstr_ = b;
    }

private:
    BSTR bstr_ = nullptr;
};

class UniqueVariant {
public:
    UniqueVariant() noexcept { ::VariantInit(&var_); }
    ~UniqueVariant() noexcept { ::VariantClear(&var_); }

    UniqueVariant(const UniqueVariant&) = delete;
    UniqueVariant& operator=(const UniqueVariant&) = delete;

    VARIANT* get() noexcept { return &var_; }
    const VARIANT* get() const noexcept { return &var_; }
    VARIANT* operator->() noexcept { return &var_; }
    const VARIANT* operator->() const noexcept { return &var_; }

    void clear() noexcept { ::VariantClear(&var_); }

private:
    VARIANT var_{};
};

class ScopedComInit {
public:
    explicit ScopedComInit(DWORD coInit = COINIT_MULTITHREADED) noexcept
        : hr_(::CoInitializeEx(nullptr, coInit)) {}
    ~ScopedComInit() noexcept {
        if (SUCCEEDED(hr_)) {
            ::CoUninitialize();
        }
    }

    ScopedComInit(const ScopedComInit&) = delete;
    ScopedComInit& operator=(const ScopedComInit&) = delete;

    bool ok() const noexcept { return SUCCEEDED(hr_) || hr_ == RPC_E_CHANGED_MODE; }
    HRESULT hr() const noexcept { return hr_; }

private:
    HRESULT hr_ = E_FAIL;
};

inline UniqueNullHandle OpenProcessQueryLimited(DWORD pid) noexcept {
    if (pid == 0) {
        return {};
    }
    return UniqueNullHandle(::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
}

inline bool QueryProcessCreationTime(HANDLE hProc, std::uint64_t& outFileTime) noexcept {
    outFileTime = 0;
    if (!hProc) {
        return false;
    }
    FILETIME createFt{}, exitFt{}, kernelFt{}, userFt{};
    if (!::GetProcessTimes(hProc, &createFt, &exitFt, &kernelFt, &userFt)) {
        return false;
    }
    ULARGE_INTEGER u{};
    u.LowPart = createFt.dwLowDateTime;
    u.HighPart = createFt.dwHighDateTime;
    outFileTime = u.QuadPart;
    return true;
}

inline std::wstring QueryProcessImagePath(HANDLE hProc) {
    if (!hProc) {
        return {};
    }
    DWORD cap = 1024;
    for (;;) {
        std::wstring buf(cap, L'\0');
        DWORD len = cap;
        if (::QueryFullProcessImageNameW(hProc, 0, buf.data(), &len)) {
            buf.resize(len);
            return buf;
        }
        if (::GetLastError() != ERROR_INSUFFICIENT_BUFFER || cap >= 32768) {
            return {};
        }
        cap *= 2;
    }
}

inline std::wstring GetOwnExecutablePath() {
    DWORD cap = 1024;
    for (;;) {
        std::wstring buf(cap, L'\0');
        const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), cap);
        if (len == 0) {
            return {};
        }
        if (len < cap) {
            buf.resize(len);
            return buf;
        }
        if (cap >= 32768) {
            return {};
        }
        cap *= 2;
    }
}

inline std::wstring GetOwnDirectory() {
    const std::wstring exe = GetOwnExecutablePath();
    const auto slash = exe.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return {};
    }
    return exe.substr(0, slash);
}

inline DWORD GetWindowsBuildNumber() noexcept {
    using FnRtlGetVersion = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        return 0;
    }
    auto fn = reinterpret_cast<FnRtlGetVersion>(::GetProcAddress(ntdll, "RtlGetVersion"));
    if (!fn) {
        return 0;
    }
    RTL_OSVERSIONINFOW osvi{};
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (fn(&osvi) != 0) {
        return 0;
    }
    return osvi.dwBuildNumber;
}

inline void AsciiLowerInPlace(std::wstring& s) noexcept {
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
    }
}

inline std::wstring AsciiLowerCopy(std::wstring s) {
    AsciiLowerInPlace(s);
    return s;
}

inline std::wstring StripExtendedPrefix(std::wstring path) {
    if (path.size() >= 4 && path[0] == L'\\' && path[1] == L'\\' && path[2] == L'?' && path[3] == L'\\') {
        if (path.size() >= 8 &&
            (path[4] == L'U' || path[4] == L'u') &&
            (path[5] == L'N' || path[5] == L'n') &&
            (path[6] == L'C' || path[6] == L'c') &&
            path[7] == L'\\') {
            return L"\\\\" + path.substr(8);
        }
        return path.substr(4);
    }
    return path;
}

inline std::wstring CanonicalizePathLower(const std::wstring& path) {
    if (path.empty()) {
        return {};
    }
    const DWORD needed = ::GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    std::wstring full;
    if (needed > 0) {
        full.resize(needed);
        const DWORD written = ::GetFullPathNameW(path.c_str(), needed, full.data(), nullptr);
        if (written > 0 && written < needed) {
            full.resize(written);
        } else {
            full = path;
        }
    } else {
        full = path;
    }
    full = StripExtendedPrefix(std::move(full));
    AsciiLowerInPlace(full);
    return full;
}

} // namespace tbm
