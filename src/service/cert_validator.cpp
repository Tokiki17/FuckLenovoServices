#include "cert_validator.hpp"
#include "logging.hpp"

#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <vector>

namespace tbm {

namespace {

std::string BytesToUpperHex(const std::uint8_t* data, std::size_t len) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.resize(len * 2);
    for (std::size_t i = 0; i < len; ++i) {
        out[i * 2]     = kHex[(data[i] >> 4) & 0xFu];
        out[i * 2 + 1] = kHex[data[i] & 0xFu];
    }
    return out;
}

bool FileExists(const std::wstring& path) noexcept {
    const DWORD attrs = ::GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring ToLowerAsciiLocal(std::wstring s) {
    for (wchar_t& ch : s) {
        if (ch >= L'A' && ch <= L'Z') {
            ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
        }
    }
    return s;
}

std::wstring ExtractServiceExePath(const std::wstring& rawImagePath) {
    if (rawImagePath.empty()) {
        return {};
    }
    DWORD cap = static_cast<DWORD>(rawImagePath.size()) + 260u;
    std::wstring expanded(cap, L'\0');
    const DWORD len = ::ExpandEnvironmentStringsW(rawImagePath.c_str(), expanded.data(), cap);
    if (len == 0) {
        expanded = rawImagePath;
    } else if (len > cap) {
        expanded.resize(len);
        const DWORD len2 = ::ExpandEnvironmentStringsW(rawImagePath.c_str(), expanded.data(), len);
        if (len2 > 0 && len2 <= len) {
            expanded.resize(len2 - 1);
        } else {
            expanded = rawImagePath;
        }
    } else {
        expanded.resize(len - 1);
    }

    std::size_t start = 0;
    while (start < expanded.size() && std::iswspace(expanded[start])) {
        ++start;
    }
    if (start >= expanded.size()) {
        return {};
    }
    if (expanded[start] == L'"') {
        const auto endQuote = expanded.find(L'"', start + 1);
        return endQuote != std::wstring::npos
            ? expanded.substr(start + 1, endQuote - start - 1)
            : expanded.substr(start + 1);
    }
    const std::wstring lower = ToLowerAsciiLocal(expanded.substr(start));
    const auto exePos = lower.find(L".exe");
    if (exePos != std::wstring::npos) {
        return expanded.substr(start, exePos + 4);
    }
    return expanded.substr(start);
}

std::uint64_t FileTimeToU64Local(const FILETIME& ft) noexcept {
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart;
}

bool IsTrustedSignerName(const std::wstring& name) {
    const std::wstring lower = ToLowerAsciiLocal(name);
    return lower.find(L"lenovo") != std::wstring::npos ||
           lower.find(L"microsoft windows hardware compatibility publisher") != std::wstring::npos;
}

bool ReadFileExactAt(HANDLE hFile, std::uint64_t offset, void* buffer, std::uint64_t size) noexcept {
    if (size == 0) {
        return true;
    }
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!::SetFilePointerEx(hFile, li, nullptr, FILE_BEGIN)) {
        return false;
    }
    auto* dst = static_cast<std::uint8_t*>(buffer);
    std::uint64_t remaining = size;
    while (remaining > 0) {
        const DWORD chunk = static_cast<DWORD>(std::min<std::uint64_t>(remaining, 1u << 20));
        DWORD readBytes = 0;
        if (!::ReadFile(hFile, dst, chunk, &readBytes, nullptr) || readBytes == 0) {
            return false;
        }
        dst += readBytes;
        remaining -= readBytes;
    }
    return true;
}

bool HashRange(HANDLE hFile, BCRYPT_HASH_HANDLE hHash, std::uint64_t start, std::uint64_t end) {
    if (end <= start) {
        return true;
    }
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(start);
    if (!::SetFilePointerEx(hFile, li, nullptr, FILE_BEGIN)) {
        return false;
    }
    std::vector<std::uint8_t> buf(64 * 1024);
    std::uint64_t remaining = end - start;
    while (remaining > 0) {
        const DWORD toRead = static_cast<DWORD>(std::min<std::uint64_t>(remaining, buf.size()));
        DWORD readBytes = 0;
        if (!::ReadFile(hFile, buf.data(), toRead, &readBytes, nullptr) || readBytes == 0) {
            return false;
        }
        if (::BCryptHashData(hHash, buf.data(), readBytes, 0) < 0) {
            return false;
        }
        remaining -= readBytes;
    }
    return true;
}

bool CreateSha256Hash(UniqueBcryptAlg& outAlg, UniqueBcryptHash& outHash) {
    if (::BCryptOpenAlgorithmProvider(outAlg.put(), BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        return false;
    }
    if (::BCryptCreateHash(outAlg.get(), outHash.put(), nullptr, 0, nullptr, 0, 0) < 0) {
        return false;
    }
    return true;
}

bool FinishSha256(BCRYPT_HASH_HANDLE hHash, std::string& outHex) {
    std::array<std::uint8_t, 32> digest{};
    if (::BCryptFinishHash(hHash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0) {
        return false;
    }
    outHex = BytesToUpperHex(digest.data(), digest.size());
    return true;
}

bool QueryHandleFileInfo(HANDLE hFile, std::uint64_t& outSize, std::uint64_t& outWriteTime) noexcept {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!::GetFileInformationByHandle(hFile, &info)) {
        return false;
    }
    ULARGE_INTEGER sz{};
    sz.LowPart = info.nFileSizeLow;
    sz.HighPart = info.nFileSizeHigh;
    outSize = sz.QuadPart;

    ULARGE_INTEGER wt{};
    wt.LowPart = info.ftLastWriteTime.dwLowDateTime;
    wt.HighPart = info.ftLastWriteTime.dwHighDateTime;
    outWriteTime = wt.QuadPart;
    return true;
}

} // namespace

std::wstring CertValidator::FindDriverStorePackageDir() {
    // 1. Prefer the package directory referenced by LenovoProcessManagement\ImagePath when it points to DriverStore.
    {
        UniqueRegKey svcKey;
        if (::RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                L"SYSTEM\\CurrentControlSet\\Services\\LenovoProcessManagement",
                0,
                KEY_READ,
                svcKey.put()) == ERROR_SUCCESS) {
            DWORD type = 0;
            DWORD bytes = 0;
            if (::RegQueryValueExW(svcKey.get(), L"ImagePath", nullptr, &type, nullptr, &bytes) == ERROR_SUCCESS &&
                (type == REG_SZ || type == REG_EXPAND_SZ) && bytes >= sizeof(wchar_t)) {
                std::wstring raw(bytes / sizeof(wchar_t) + 1u, L'\0');
                if (::RegQueryValueExW(
                        svcKey.get(),
                        L"ImagePath",
                        nullptr,
                        &type,
                        reinterpret_cast<LPBYTE>(raw.data()),
                        &bytes) == ERROR_SUCCESS) {
                    const auto nul = raw.find(L'\0');
                    if (nul != std::wstring::npos) {
                        raw.resize(nul);
                    }
                    const std::wstring exePath = ExtractServiceExePath(raw);
                    const auto slash = exePath.find_last_of(L"\\/");
                    if (slash != std::wstring::npos && slash > 0) {
                        const std::wstring dir = exePath.substr(0, slash);
                        const auto dirSlash = dir.find_last_of(L"\\/");
                        const std::wstring leafLower = ToLowerAsciiLocal(
                            dirSlash != std::wstring::npos ? dir.substr(dirSlash + 1) : dir);
                        if (leafLower.rfind(L"lnvprocessmanagement.inf_", 0) == 0 &&
                            FileExists(dir + L"\\" + kCertDllName)) {
                            return dir;
                        }
                    }
                }
            }
        }
    }

    // 2. Otherwise pick the newest lnvprocessmanagement.inf_amd64_* package containing the cert validation DLL.
    wchar_t winDirBuf[MAX_PATH]{};
    const UINT winDirLen = ::GetSystemWindowsDirectoryW(winDirBuf, static_cast<UINT>(std::size(winDirBuf)));
    const std::wstring winDir = (winDirLen > 0 && winDirLen < std::size(winDirBuf))
        ? std::wstring(winDirBuf, winDirLen)
        : std::wstring(L"C:\\Windows");
    const std::wstring repoDir = winDir + L"\\System32\\DriverStore\\FileRepository";
    const std::wstring pattern = repoDir + L"\\lnvprocessmanagement.inf_amd64_*";

    WIN32_FIND_DATAW fd{};
    HANDLE rawFind = ::FindFirstFileW(pattern.c_str(), &fd);
    if (rawFind == INVALID_HANDLE_VALUE) {
        return {};
    }
    struct FindCloser {
        HANDLE h;
        ~FindCloser() { ::FindClose(h); }
    } closer{rawFind};

    std::wstring bestDir;
    std::uint64_t bestTime = 0;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            continue;
        }
        const std::wstring candidateDir = repoDir + L"\\" + fd.cFileName;
        const std::wstring certPath = candidateDir + L"\\" + kCertDllName;
        if (!FileExists(certPath)) {
            continue;
        }
        WIN32_FILE_ATTRIBUTE_DATA attr{};
        const std::uint64_t ts = ::GetFileAttributesExW(certPath.c_str(), GetFileExInfoStandard, &attr)
            ? FileTimeToU64Local(attr.ftLastWriteTime)
            : FileTimeToU64Local(fd.ftLastWriteTime);
        if (bestDir.empty() || ts > bestTime) {
            bestDir = candidateDir;
            bestTime = ts;
        }
    } while (::FindNextFileW(rawFind, &fd));
    return bestDir;
}

bool CertValidator::VerifyAuthenticodeTrustedLenovoOrWhql(const std::wstring& filePath) {
    if (filePath.empty()) {
        return false;
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = filePath.c_str();

    GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_DATA wtd{};
    wtd.cbStruct = sizeof(wtd);
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.pFile = &fileInfo;
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

    struct WinTrustGuard {
        GUID* policy;
        WINTRUST_DATA* data;
        ~WinTrustGuard() {
            data->dwStateAction = WTD_STATEACTION_CLOSE;
            ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), policy, data);
        }
    } guard{&policyGuid, &wtd};

    const LONG trustStatus = ::WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &policyGuid, &wtd);
    if (trustStatus != ERROR_SUCCESS || !wtd.hWVTStateData) {
        log::Write(log::Level::Warn, L"cert", L"WinVerifyTrust failed for %s status=0x%08lX",
                   filePath.c_str(), static_cast<unsigned long>(trustStatus));
        return false;
    }

    CRYPT_PROVIDER_DATA* provData = ::WTHelperProvDataFromStateData(wtd.hWVTStateData);
    CRYPT_PROVIDER_SGNR* provSigner = provData ? ::WTHelperGetProvSignerFromChain(provData, 0, FALSE, 0) : nullptr;
    CRYPT_PROVIDER_CERT* provCert = provSigner ? ::WTHelperGetProvCertFromChain(provSigner, 0) : nullptr;
    if (!provCert || !provCert->pCert) {
        return false;
    }

    wchar_t nameBuf[512]{};
    const DWORD got = ::CertGetNameStringW(
        provCert->pCert,
        CERT_NAME_SIMPLE_DISPLAY_TYPE,
        0,
        nullptr,
        nameBuf,
        static_cast<DWORD>(std::size(nameBuf)));
    if (got > 1u && IsTrustedSignerName(nameBuf)) {
        return true;
    }

    if (provCert->pCert->pCertInfo) {
        wchar_t subjBuf[512]{};
        const DWORD subjLen = ::CertNameToStrW(
            X509_ASN_ENCODING,
            &provCert->pCert->pCertInfo->Subject,
            CERT_SIMPLE_NAME_STR,
            subjBuf,
            static_cast<DWORD>(std::size(subjBuf)));
        if (subjLen > 1u && IsTrustedSignerName(subjBuf)) {
            return true;
        }
    }
    log::Write(log::Level::Warn, L"cert", L"Unexpected Authenticode signer '%s' for %s", nameBuf, filePath.c_str());
    return false;
}

std::wstring CertValidator::ResolveSupportDllPath(const std::wstring& dllName) {
    const std::wstring svcDir = GetOwnDirectory();
    if (!svcDir.empty()) {
        const std::wstring localPath = svcDir + L"\\" + dllName;
        if (FileExists(localPath)) {
            return localPath;
        }
    }
    const std::wstring pkgDir = FindDriverStorePackageDir();
    if (!pkgDir.empty()) {
        const std::wstring storePath = pkgDir + L"\\" + dllName;
        if (FileExists(storePath)) {
            return storePath;
        }
    }
    return {};
}

bool CertValidator::ComputeFileSha256(HANDLE hFile, std::string& outHex, std::uint64_t* outSize, std::uint64_t* outWriteTime) {
    outHex.clear();
    std::uint64_t fileSize = 0;
    std::uint64_t writeTime = 0;
    if (!QueryHandleFileInfo(hFile, fileSize, writeTime)) {
        return false;
    }
    UniqueBcryptAlg alg;
    UniqueBcryptHash hash;
    if (!CreateSha256Hash(alg, hash)) {
        return false;
    }
    if (!HashRange(hFile, hash.get(), 0, fileSize)) {
        return false;
    }
    if (!FinishSha256(hash.get(), outHex)) {
        return false;
    }
    if (outSize) {
        *outSize = fileSize;
    }
    if (outWriteTime) {
        *outWriteTime = writeTime;
    }
    return true;
}

bool CertValidator::ComputeFileSha256Path(const std::wstring& filePath, std::string& outHex, std::uint64_t* outSize, std::uint64_t* outWriteTime) {
    UniqueFileHandle hFile(::CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!hFile) {
        return false;
    }
    return ComputeFileSha256(hFile.get(), outHex, outSize, outWriteTime);
}

bool CertValidator::ComputePeAuthenticodeStrippedSha256(HANDLE hFile, std::string& outHex) {
    outHex.clear();
    std::uint64_t fileSize = 0;
    std::uint64_t writeTime = 0;
    if (!QueryHandleFileInfo(hFile, fileSize, writeTime) || fileSize < sizeof(IMAGE_DOS_HEADER)) {
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    if (!ReadFileExactAt(hFile, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) {
        return false;
    }
    const std::uint64_t ntOff = static_cast<std::uint64_t>(dos.e_lfanew);
    if (ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > fileSize) {
        return false;
    }

    DWORD sig = 0;
    IMAGE_FILE_HEADER fh{};
    WORD optMagic = 0;
    if (!ReadFileExactAt(hFile, ntOff, &sig, sizeof(sig)) || sig != IMAGE_NT_SIGNATURE) {
        return false;
    }
    if (!ReadFileExactAt(hFile, ntOff + sizeof(DWORD), &fh, sizeof(fh))) {
        return false;
    }
    const std::uint64_t optOff = ntOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (!ReadFileExactAt(hFile, optOff, &optMagic, sizeof(optMagic))) {
        return false;
    }

    // Standard PE Authenticode digest excludes CheckSum (4B), Security DataDirectory (8B),
    // and the trailing attribute certificate table described by Security DataDirectory.
    const std::uint64_t checksumOff = optOff + 0x40u; // same in PE32 and PE32+
    std::uint64_t secDirOff = 0;
    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (optOff + sizeof(IMAGE_OPTIONAL_HEADER64) > fileSize) {
            return false;
        }
        secDirOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
                    IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (optOff + sizeof(IMAGE_OPTIONAL_HEADER32) > fileSize) {
            return false;
        }
        secDirOff = optOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory) +
                    IMAGE_DIRECTORY_ENTRY_SECURITY * sizeof(IMAGE_DATA_DIRECTORY);
    } else {
        return false;
    }

    IMAGE_DATA_DIRECTORY secDir{};
    if (!ReadFileExactAt(hFile, secDirOff, &secDir, sizeof(secDir))) {
        return false;
    }

    struct Range {
        std::uint64_t start;
        std::uint64_t end;
    };
    std::vector<Range> excludes;
    excludes.push_back({checksumOff, checksumOff + 4u});
    excludes.push_back({secDirOff, secDirOff + sizeof(IMAGE_DATA_DIRECTORY)});
    if (secDir.VirtualAddress != 0 && secDir.Size != 0) {
        const std::uint64_t certStart = secDir.VirtualAddress;
        const std::uint64_t certEnd = std::min<std::uint64_t>(fileSize, certStart + secDir.Size);
        if (certStart < fileSize && certEnd > certStart) {
            excludes.push_back({certStart, certEnd});
        }
    }
    std::sort(excludes.begin(), excludes.end(), [](const Range& a, const Range& b) {
        return a.start < b.start;
    });

    UniqueBcryptAlg alg;
    UniqueBcryptHash hash;
    if (!CreateSha256Hash(alg, hash)) {
        return false;
    }

    std::uint64_t cursor = 0;
    for (const Range& ex : excludes) {
        if (ex.start > cursor) {
            if (!HashRange(hFile, hash.get(), cursor, ex.start)) {
                return false;
            }
        }
        cursor = std::max(cursor, ex.end);
    }
    if (cursor < fileSize) {
        if (!HashRange(hFile, hash.get(), cursor, fileSize)) {
            return false;
        }
    }

    return FinishSha256(hash.get(), outHex);
}

bool CertValidator::ComputePeAuthenticodeStrippedSha256Path(const std::wstring& filePath, std::string& outHex) {
    UniqueFileHandle hFile(::CreateFileW(
        filePath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!hFile) {
        return false;
    }
    return ComputePeAuthenticodeStrippedSha256(hFile.get(), outHex);
}

bool CertValidator::InitializeResident(const std::wstring& dllPathOverride) {
    std::lock_guard<std::mutex> lock(mutex_);
    return InitializeResidentLocked(dllPathOverride);
}

bool CertValidator::InitializeResidentLocked(const std::wstring& dllPathOverride) {
    if (IsResidentLoadedLocked()) {
        return true;
    }

    const std::wstring dllPath = dllPathOverride.empty()
        ? ResolveSupportDllPath(kCertDllName)
        : dllPathOverride;
    if (dllPath.empty()) {
        log::Write(log::Level::Warn, L"cert", L"Could not locate %s", kCertDllName);
        return false;
    }

    // Hold a share-read lock across verification and LoadLibraryExW.
    UniqueFileHandle hLock(::CreateFileW(
        dllPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!hLock) {
        log::Write(log::Level::Error, L"cert", L"Open failed for %s (gle=%lu)", dllPath.c_str(), ::GetLastError());
        return false;
    }

    std::string peHash;
    std::string fileHash;
    const bool peOk = ComputePeAuthenticodeStrippedSha256(hLock.get(), peHash);
    const bool fileOk = ComputeFileSha256(hLock.get(), fileHash);
    if (!peOk || !fileOk) {
        log::Write(log::Level::Error, L"cert", L"Hash failed for %s", dllPath.c_str());
        return false;
    }

    const bool matchKnown = (peHash == kExpectedCertDllPeSha256Hex) || (fileHash == kExpectedCertDllFileSha256Hex);
    if (!matchKnown) {
        if (!VerifyAuthenticodeTrustedLenovoOrWhql(dllPath)) {
            log::Write(log::Level::Error, L"cert", L"Cert DLL digest mismatch and Authenticode rejected pe=%S file=%S", peHash.c_str(), fileHash.c_str());
            return false;
        }
        log::Write(log::Level::Info, L"cert", L"Accepted Authenticode-verified %s (pe=%S)", dllPath.c_str(), peHash.c_str());
    }

    UniqueModule mod(::LoadLibraryExW(dllPath.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH));
    if (!mod) {
        log::Write(log::Level::Error, L"cert", L"LoadLibraryExW failed for %s (gle=%lu)", dllPath.c_str(), ::GetLastError());
        return false;
    }

    auto fn = reinterpret_cast<FnValidateAssembly>(::GetProcAddress(mod.get(), "ValidateAssembly"));
    if (!fn) {
        log::Write(log::Level::Error, L"cert", L"Missing ValidateAssembly export in %s", dllPath.c_str());
        return false;
    }

    certDll_ = std::move(mod);
    validateAssembly_ = fn;
    loadedDllPath_ = dllPath;
    log::Write(log::Level::Info, L"cert", L"Loaded resident %s", dllPath.c_str());
    return true;
}

void CertValidator::Shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    cache_.clear();
    lru_.clear();
    validateAssembly_ = nullptr;
    certDll_.reset();
    loadedDllPath_.clear();
}

unsigned int CertValidator::ValidateAssemblyFile(const std::wstring& filePath) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!IsResidentLoadedLocked() && !InitializeResidentLocked()) {
        return 0xFFFFFFFFu;
    }
    return validateAssembly_(filePath.c_str());
}

bool CertValidator::LookupCacheLocked(const CacheKey& key, bool& outTrusted) {
    auto it = cache_.find(key);
    if (it == cache_.end()) {
        return false;
    }
    lru_.splice(lru_.begin(), lru_, it->second);
    outTrusted = it->second->second;
    return true;
}

void CertValidator::StoreCacheLocked(const CacheKey& key, bool trusted) {
    auto it = cache_.find(key);
    if (it != cache_.end()) {
        it->second->second = trusted;
        lru_.splice(lru_.begin(), lru_, it->second);
        return;
    }
    if (lru_.size() >= kMaxCacheEntries) {
        const CacheKey& evictKey = lru_.back().first;
        cache_.erase(evictKey);
        lru_.pop_back();
    }
    lru_.emplace_front(key, trusted);
    cache_.emplace(lru_.front().first, lru_.begin());
}

bool CertValidator::ValidateSignedPipeClient(HANDLE hPipe, const std::wstring& expectedPath) {
    ULONG clientPid = 0;
    if (!::GetNamedPipeClientProcessId(hPipe, &clientPid) || clientPid == 0) {
        return false;
    }
    UniqueNullHandle hProc = OpenProcessQueryLimited(clientPid);
    if (!hProc) {
        return false;
    }
    std::uint64_t creationTime = 0;
    if (!QueryProcessCreationTime(hProc.get(), creationTime)) {
        return false;
    }
    const std::wstring clientPath = QueryProcessImagePath(hProc.get());
    if (clientPath.empty()) {
        return false;
    }
    const std::wstring clientLower = CanonicalizePathLower(clientPath);
    const std::wstring expectedLower = CanonicalizePathLower(expectedPath);
    if (clientLower.empty() || expectedLower.empty() || clientLower != expectedLower) {
        log::Write(log::Level::Warn, L"cert", L"Pipe client path mismatch got=%s expected=%s",
                   clientLower.c_str(), expectedLower.c_str());
        return false;
    }

    UniqueFileHandle hLock(::CreateFileW(
        clientPath.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!hLock) {
        return false;
    }

    std::uint64_t fileSize = 0;
    std::uint64_t writeTime = 0;
    if (!QueryHandleFileInfo(hLock.get(), fileSize, writeTime)) {
        return false;
    }

    CacheKey key{clientPid, creationTime, clientLower, fileSize, writeTime};
    std::lock_guard<std::mutex> lock(mutex_);
    if (!IsResidentLoadedLocked() && !InitializeResidentLocked()) {
        return false;
    }
    bool cached = false;
    if (LookupCacheLocked(key, cached)) {
        return cached;
    }
    const unsigned int rc = validateAssembly_(clientPath.c_str());
    const bool trusted = (rc == 0);
    StoreCacheLocked(key, trusted);
    if (!trusted) {
        log::Write(log::Level::Warn, L"cert", L"ValidateAssembly rejected %s rc=%u", clientPath.c_str(), rc);
    }
    return trusted;
}

bool CertValidator::LockAndHashCompanionFile(const std::wstring& path, UniqueFileHandle& outLock, VerifiedFileIdentity& outIdentity) {
    outLock.reset();
    outIdentity = {};
    UniqueFileHandle lock(::CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!lock) {
        return false;
    }
    if (!ComputeFileSha256(lock.get(), outIdentity.sha256Hex, &outIdentity.fileSize, &outIdentity.lastWriteTime)) {
        return false;
    }
    outLock = std::move(lock);
    return true;
}

void CertValidator::RegisterCompanionLaunch(DWORD pid, std::uint64_t creationTime, const std::wstring& path, const VerifiedFileIdentity& id) {
    std::lock_guard<std::mutex> lock(companionMutex_);
    hasCompanion_ = true;
    companion_.pid = pid;
    companion_.creationTime = creationTime;
    companion_.canonicalPathLower = CanonicalizePathLower(path);
    companion_.fileSize = id.fileSize;
    companion_.lastWriteTime = id.lastWriteTime;
    companion_.sha256Hex = id.sha256Hex;
}

void CertValidator::ClearCompanionLaunch() {
    std::lock_guard<std::mutex> lock(companionMutex_);
    hasCompanion_ = false;
    companion_ = {};
}

bool CertValidator::ValidateCompanionPipeClient(HANDLE hPipe, const std::wstring& expectedPath) {
    ULONG clientPid = 0;
    if (!::GetNamedPipeClientProcessId(hPipe, &clientPid) || clientPid == 0) {
        return false;
    }
    UniqueNullHandle hProc = OpenProcessQueryLimited(clientPid);
    if (!hProc) {
        return false;
    }
    std::uint64_t creationTime = 0;
    if (!QueryProcessCreationTime(hProc.get(), creationTime)) {
        return false;
    }
    const std::wstring clientPath = QueryProcessImagePath(hProc.get());
    if (clientPath.empty()) {
        return false;
    }
    const std::wstring clientLower = CanonicalizePathLower(clientPath);
    const std::wstring expectedLower = CanonicalizePathLower(expectedPath);
    if (clientLower.empty() || expectedLower.empty() || clientLower != expectedLower) {
        log::Write(log::Level::Warn, L"cert", L"Companion path mismatch got=%s expected=%s",
                   clientLower.c_str(), expectedLower.c_str());
        return false;
    }

    CompanionRecord rec{};
    {
        std::lock_guard<std::mutex> lock(companionMutex_);
        if (!hasCompanion_) {
            log::Write(log::Level::Warn, L"cert", L"Companion connect rejected: no launched record");
            return false;
        }
        rec = companion_;
    }

    if (clientPid != rec.pid || creationTime != rec.creationTime || clientLower != rec.canonicalPathLower) {
        log::Write(log::Level::Warn, L"cert", L"Companion identity mismatch pid=%lu/%lu ct=%llu/%llu",
                   clientPid, rec.pid, creationTime, rec.creationTime);
        return false;
    }

    UniqueFileHandle hLock;
    VerifiedFileIdentity current{};
    if (!LockAndHashCompanionFile(clientPath, hLock, current)) {
        return false;
    }
    if (current.fileSize != rec.fileSize ||
        current.lastWriteTime != rec.lastWriteTime ||
        current.sha256Hex != rec.sha256Hex) {
        log::Write(log::Level::Warn, L"cert", L"Companion file digest changed since launch");
        return false;
    }
    return true;
}

} // namespace tbm
