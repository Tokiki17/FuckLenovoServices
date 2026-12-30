#pragma once

#include "raii.hpp"

#include <windows.h>

#include <cstdint>
#include <list>
#include <mutex>
#include <string>
#include <unordered_map>

namespace tbm {

inline constexpr const wchar_t* kCertDllName = L"Lenovo.CertificateValidation.Native.dll";
inline constexpr const char* kExpectedCertDllPeSha256Hex =
    "B183ABAD5C80E098A4F76DA9D4DE9DD494FA26574F7A03CE0B282A6FC80162AF";
inline constexpr const char* kExpectedCertDllFileSha256Hex =
    "FD3C3D932A05069CB12492F962DF4B5DC0262877B8B45AE54CFBD4DEBFD8936F";

struct VerifiedFileIdentity {
    std::uint64_t fileSize = 0;
    std::uint64_t lastWriteTime = 0;
    std::string   sha256Hex;
};

struct CompanionRecord {
    DWORD         pid = 0;
    std::uint64_t creationTime = 0;
    std::wstring  canonicalPathLower;
    std::uint64_t fileSize = 0;
    std::uint64_t lastWriteTime = 0;
    std::string   sha256Hex;
};

class CertValidator {
public:
    CertValidator() = default;
    ~CertValidator() = default;

    CertValidator(const CertValidator&) = delete;
    CertValidator& operator=(const CertValidator&) = delete;

    static std::wstring FindDriverStorePackageDir();
    static std::wstring ResolveSupportDllPath(const std::wstring& dllName);
    static bool VerifyAuthenticodeTrustedLenovoOrWhql(const std::wstring& filePath);

    static bool ComputeFileSha256(HANDLE hFile, std::string& outHex, std::uint64_t* outSize = nullptr, std::uint64_t* outWriteTime = nullptr);
    static bool ComputeFileSha256Path(const std::wstring& filePath, std::string& outHex, std::uint64_t* outSize = nullptr, std::uint64_t* outWriteTime = nullptr);
    static bool ComputePeAuthenticodeStrippedSha256(HANDLE hFile, std::string& outHex);
    static bool ComputePeAuthenticodeStrippedSha256Path(const std::wstring& filePath, std::string& outHex);

    // Loads Lenovo.CertificateValidation.Native.dll once after verifying Authenticode-stripped SHA-256.
    bool InitializeResident(const std::wstring& dllPathOverride = {});
    void Shutdown();
    bool IsResidentLoaded() const noexcept { return certDll_.get() != nullptr && validateAssembly_ != nullptr; }

    // Mutex-serialized call to resident ValidateAssembly. Returns 0 when trusted.
    unsigned int ValidateAssemblyFile(const std::wstring& filePath);

    // Validates a connected pipe client against expected path using resident ValidateAssembly + identity cache.
    bool ValidateSignedPipeClient(HANDLE hPipe, const std::wstring& expectedPath);

    // Companion ThinkBookDES.exe hash lock & verification helpers.
    static bool LockAndHashCompanionFile(const std::wstring& path, UniqueFileHandle& outLock, VerifiedFileIdentity& outIdentity);
    void RegisterCompanionLaunch(DWORD pid, std::uint64_t creationTime, const std::wstring& path, const VerifiedFileIdentity& id);
    void ClearCompanionLaunch();
    bool ValidateCompanionPipeClient(HANDLE hPipe, const std::wstring& expectedPath);

private:
    struct CacheKey {
        DWORD         pid = 0;
        std::uint64_t creationTime = 0;
        std::wstring  pathLower;
        std::uint64_t fileSize = 0;
        std::uint64_t lastWriteTime = 0;

        bool operator==(const CacheKey& o) const noexcept {
            return pid == o.pid &&
                   creationTime == o.creationTime &&
                   fileSize == o.fileSize &&
                   lastWriteTime == o.lastWriteTime &&
                   pathLower == o.pathLower;
        }
    };

    struct CacheKeyHash {
        std::size_t operator()(const CacheKey& k) const noexcept {
            std::size_t h = std::hash<DWORD>{}(k.pid);
            h ^= std::hash<std::uint64_t>{}(k.creationTime) + 0x9e3779b9u + (h << 6) + (h >> 2);
            h ^= std::hash<std::wstring>{}(k.pathLower) + 0x9e3779b9u + (h << 6) + (h >> 2);
            h ^= std::hash<std::uint64_t>{}(k.fileSize) + 0x9e3779b9u + (h << 6) + (h >> 2);
            h ^= std::hash<std::uint64_t>{}(k.lastWriteTime) + 0x9e3779b9u + (h << 6) + (h >> 2);
            return h;
        }
    };

    using FnValidateAssembly = unsigned int(__cdecl*)(const wchar_t*);

    bool LookupCacheLocked(const CacheKey& key, bool& outTrusted);
    void StoreCacheLocked(const CacheKey& key, bool trusted);
    bool IsResidentLoadedLocked() const noexcept { return certDll_.get() != nullptr && validateAssembly_ != nullptr; }
    bool InitializeResidentLocked(const std::wstring& dllPathOverride = {});

    std::mutex mutex_;
    UniqueModule certDll_;
    FnValidateAssembly validateAssembly_ = nullptr;
    std::wstring loadedDllPath_;

    static constexpr std::size_t kMaxCacheEntries = 64;
    std::list<std::pair<CacheKey, bool>> lru_;
    std::unordered_map<CacheKey, std::list<std::pair<CacheKey, bool>>::iterator, CacheKeyHash> cache_;

    std::mutex companionMutex_;
    bool hasCompanion_ = false;
    CompanionRecord companion_{};
};

} // namespace tbm
