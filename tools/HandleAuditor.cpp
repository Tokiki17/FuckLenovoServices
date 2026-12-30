#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>
#include <fstream>
#include <sstream>

namespace {

using NTSTATUS = LONG;
constexpr NTSTATUS STATUS_SUCCESS_CODE = 0x00000000L;
constexpr NTSTATUS STATUS_INFO_LENGTH_MISMATCH_CODE = static_cast<NTSTATUS>(0xC0000004L);

struct UNICODE_STRING_NT {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};

struct OBJECT_TYPE_INFORMATION_NT {
    UNICODE_STRING_NT TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
};

using FnNtQuerySystemInformation = NTSTATUS(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using FnNtDuplicateObject = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
using FnNtQueryObject = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using FnNtQueryInformationThread = NTSTATUS(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct NtApi {
    FnNtQuerySystemInformation QuerySystemInformation = nullptr;
    FnNtDuplicateObject DuplicateObject = nullptr;
    FnNtQueryObject QueryObject = nullptr;
    FnNtQueryInformationThread QueryInformationThread = nullptr;

    bool init() {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return false;
        QuerySystemInformation = reinterpret_cast<FnNtQuerySystemInformation>(
            GetProcAddress(ntdll, "NtQuerySystemInformation"));
        DuplicateObject = reinterpret_cast<FnNtDuplicateObject>(
            GetProcAddress(ntdll, "NtDuplicateObject"));
        QueryObject = reinterpret_cast<FnNtQueryObject>(
            GetProcAddress(ntdll, "NtQueryObject"));
        QueryInformationThread = reinterpret_cast<FnNtQueryInformationThread>(
            GetProcAddress(ntdll, "NtQueryInformationThread"));
        return QuerySystemInformation && DuplicateObject && QueryObject && QueryInformationThread;
    }
};

class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : h_(normalize(h)) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& o) noexcept : h_(o.release()) {}
    UniqueHandle& operator=(UniqueHandle&& o) noexcept {
        if (this != &o) {
            reset(o.release());
        }
        return *this;
    }
    HANDLE get() const { return h_; }
    explicit operator bool() const { return h_ != nullptr; }
    HANDLE release() {
        HANDLE tmp = h_;
        h_ = nullptr;
        return tmp;
    }
    void reset(HANDLE h = nullptr) {
        if (h_) {
            CloseHandle(h_);
        }
        h_ = normalize(h);
    }
private:
    static HANDLE normalize(HANDLE h) {
        return (h == INVALID_HANDLE_VALUE) ? nullptr : h;
    }
    HANDLE h_ = nullptr;
};

class UniqueRegKey {
public:
    UniqueRegKey() = default;
    ~UniqueRegKey() { reset(); }
    UniqueRegKey(const UniqueRegKey&) = delete;
    UniqueRegKey& operator=(const UniqueRegKey&) = delete;
    HKEY* put() { reset(); return &k_; }
    HKEY get() const { return k_; }
    explicit operator bool() const { return k_ != nullptr; }
    void reset() {
        if (k_) {
            RegCloseKey(k_);
            k_ = nullptr;
        }
    }
private:
    HKEY k_ = nullptr;
};

std::string wideToUtf8(const std::wstring& w) {
    if (w.empty()) return {};
    int needed = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string hexU64(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

std::string baseNameFromPath(const std::string& path) {
    if (path.empty()) return {};
    size_t pos = path.find_last_of("\\/");
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

bool enableSeDebugPrivilege() {
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) {
        return false;
    }
    UniqueHandle token(rawToken);
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(token.get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        return false;
    }
    return GetLastError() == ERROR_SUCCESS;
}

std::string queryProcessImageUtf8(HANDLE hProc) {
    wchar_t buf[1024];
    DWORD sz = static_cast<DWORD>(std::size(buf));
    if (QueryFullProcessImageNameW(hProc, 0, buf, &sz) && sz > 0) {
        return wideToUtf8(std::wstring(buf, sz));
    }
    sz = static_cast<DWORD>(std::size(buf));
    if (QueryFullProcessImageNameW(hProc, PROCESS_NAME_NATIVE, buf, &sz) && sz > 0) {
        return wideToUtf8(std::wstring(buf, sz));
    }
    return {};
}

std::string lookupPidImageUtf8(DWORD pid, std::unordered_map<DWORD, std::string>& cache) {
    auto it = cache.find(pid);
    if (it != cache.end()) return it->second;
    std::string name;
    if (pid == 0) {
        name = "System Idle Process";
    } else if (pid == 4) {
        name = "System";
    } else {
        UniqueHandle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
        if (h) {
            name = baseNameFromPath(queryProcessImageUtf8(h.get()));
        }
    }
    if (name.empty()) {
        name = "<pid:" + std::to_string(pid) + ">";
    }
    cache[pid] = name;
    return name;
}

bool querySystemHandles(const NtApi& nt, std::vector<uint8_t>& buffer, SYSTEM_HANDLE_INFORMATION_EX*& outInfo) {
    ULONG size = 16u * 1024u * 1024u;
    constexpr ULONG kMaxSize = 256u * 1024u * 1024u;
    while (size <= kMaxSize) {
        buffer.resize(size);
        ULONG retLen = 0;
        NTSTATUS st = nt.QuerySystemInformation(64 /* SystemExtendedHandleInformation */, buffer.data(), size, &retLen);
        if (st == STATUS_SUCCESS_CODE) {
            outInfo = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
            return true;
        }
        if (st == STATUS_INFO_LENGTH_MISMATCH_CODE) {
            ULONG next = size * 2;
            if (retLen > size && retLen < kMaxSize) {
                next = std::max(next, retLen + 4u * 1024u * 1024u);
            }
            size = next;
            continue;
        }
        std::fprintf(stderr, "NtQuerySystemInformation(64) failed: 0x%08lX\n", static_cast<unsigned long>(st));
        return false;
    }
    std::fprintf(stderr, "Handle table exceeded 256 MB buffer limit\n");
    return false;
}

struct DummyHandles {
    UniqueHandle hProcess;
    UniqueHandle hThread;
    UniqueHandle hEvent;
    UniqueHandle hMutant;
    UniqueHandle hSemaphore;
    UniqueHandle hSection;
    UniqueRegKey hKey;
    UniqueHandle hFile;

    void openAll() {
        hProcess.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId()));
        hThread.reset(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentThreadId()));
        hEvent.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        hMutant.reset(CreateMutexW(nullptr, FALSE, nullptr));
        hSemaphore.reset(CreateSemaphoreW(nullptr, 0, 1, nullptr));
        hSection.reset(CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READONLY, 0, 4096, nullptr));
        RegOpenKeyExW(HKEY_CURRENT_USER, L"Environment", 0, KEY_READ, hKey.put());
        hFile.reset(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr));
    }

    std::unordered_map<ULONG_PTR, std::string> handleValueToName() const {
        std::unordered_map<ULONG_PTR, std::string> m;
        if (hProcess) m[reinterpret_cast<ULONG_PTR>(hProcess.get())] = "Process";
        if (hThread) m[reinterpret_cast<ULONG_PTR>(hThread.get())] = "Thread";
        if (hEvent) m[reinterpret_cast<ULONG_PTR>(hEvent.get())] = "Event";
        if (hMutant) m[reinterpret_cast<ULONG_PTR>(hMutant.get())] = "Mutant";
        if (hSemaphore) m[reinterpret_cast<ULONG_PTR>(hSemaphore.get())] = "Semaphore";
        if (hSection) m[reinterpret_cast<ULONG_PTR>(hSection.get())] = "Section";
        if (hKey) m[reinterpret_cast<ULONG_PTR>(hKey.get())] = "Key";
        if (hFile) m[reinterpret_cast<ULONG_PTR>(hFile.get())] = "File";
        return m;
    }
};

struct TypeMapResult {
    std::unordered_map<USHORT, std::string> indexToName;
    USHORT processTypeIndex = 0xFFFF;
    USHORT fileTypeIndex = 0xFFFF;
    bool hasProcessType = false;
    bool hasFileType = false;
};

struct OBJECT_TYPES_INFORMATION_NT {
    ULONG NumberOfTypes;
};

void populateObjectTypesFromKernel(const NtApi& nt, std::unordered_map<USHORT, std::string>& indexToName) {
    ULONG size = 64u * 1024u;
    std::vector<uint8_t> buf;
    for (int attempt = 0; attempt < 6; ++attempt) {
        buf.resize(size);
        ULONG retLen = 0;
        NTSTATUS st = nt.QueryObject(nullptr, 3 /* ObjectTypesInformation */, buf.data(), size, &retLen);
        if (st == STATUS_SUCCESS_CODE) {
            const auto* hdr = reinterpret_cast<const OBJECT_TYPES_INFORMATION_NT*>(buf.data());
            uintptr_t ptr = reinterpret_cast<uintptr_t>(buf.data()) + ((sizeof(OBJECT_TYPES_INFORMATION_NT) + sizeof(ULONG_PTR) - 1) & ~(sizeof(ULONG_PTR) - 1));
            uintptr_t endPtr = reinterpret_cast<uintptr_t>(buf.data()) + (retLen ? retLen : size);
            for (ULONG i = 0; i < hdr->NumberOfTypes && ptr + sizeof(OBJECT_TYPE_INFORMATION_NT) <= endPtr; ++i) {
                const auto* oti = reinterpret_cast<const OBJECT_TYPE_INFORMATION_NT*>(ptr);
                if (oti->TypeName.Buffer && oti->TypeName.Length > 0) {
                    std::wstring wname(oti->TypeName.Buffer, oti->TypeName.Length / sizeof(wchar_t));
                    USHORT idx = static_cast<USHORT>(oti->TypeIndex);
                    if (indexToName.find(idx) == indexToName.end()) {
                        indexToName[idx] = wideToUtf8(wname);
                    }
                }
                uintptr_t strEnd = reinterpret_cast<uintptr_t>(oti->TypeName.Buffer) + oti->TypeName.MaximumLength;
                uintptr_t next = (strEnd + sizeof(ULONG_PTR) - 1) & ~(sizeof(ULONG_PTR) - 1);
                if (next <= ptr) break;
                ptr = next;
            }
            return;
        }
        if (st == STATUS_INFO_LENGTH_MISMATCH_CODE) {
            size = std::max(size * 2, retLen + 4096u);
            continue;
        }
        return;
    }
}

TypeMapResult buildKnownTypeMap(const NtApi& nt, const SYSTEM_HANDLE_INFORMATION_EX* info, const DummyHandles& dummies) {
    TypeMapResult res;
    populateObjectTypesFromKernel(nt, res.indexToName);
    const ULONG_PTR selfPid = static_cast<ULONG_PTR>(GetCurrentProcessId());
    auto expected = dummies.handleValueToName();
    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        if (e.UniqueProcessId != selfPid) continue;
        auto it = expected.find(e.HandleValue);
        if (it != expected.end()) {
            res.indexToName[e.ObjectTypeIndex] = it->second;
            if (it->second == "Process") {
                res.processTypeIndex = e.ObjectTypeIndex;
                res.hasProcessType = true;
            } else if (it->second == "File") {
                res.fileTypeIndex = e.ObjectTypeIndex;
                res.hasFileType = true;
            }
        }
    }
    return res;
}

struct ProcessObjectInfo {
    bool inspected = false;
    DWORD targetPid = 0;
    bool isZombie = false;
    DWORD exitCode = 0;
    uint64_t createTime = 0;
    std::string fullPath;
    std::string imageName;
};

ProcessObjectInfo inspectProcessHandle(const NtApi& nt, HANDLE hHolder, HANDLE remoteHandleVal) {
    ProcessObjectInfo info;
    HANDLE rawDup = nullptr;
    NTSTATUS st = nt.DuplicateObject(
        hHolder,
        remoteHandleVal,
        GetCurrentProcess(),
        &rawDup,
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
        0,
        0);
    bool hasSync = true;
    if (st != STATUS_SUCCESS_CODE || !rawDup) {
        hasSync = false;
        st = nt.DuplicateObject(
            hHolder,
            remoteHandleVal,
            GetCurrentProcess(),
            &rawDup,
            PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            0);
    }
    if (st != STATUS_SUCCESS_CODE || !rawDup) {
        return info;
    }
    UniqueHandle hDup(rawDup);
    info.inspected = true;
    info.targetPid = GetProcessId(hDup.get());

    DWORD ec = 0;
    BOOL gotExitCode = GetExitCodeProcess(hDup.get(), &ec);
    if (gotExitCode) {
        info.exitCode = ec;
    }

    bool exitedByWait = false;
    if (hasSync) {
        DWORD w = WaitForSingleObject(hDup.get(), 0);
        if (w == WAIT_OBJECT_0) {
            exitedByWait = true;
        }
    }

    FILETIME ftCreate{}, ftExit{}, ftKernel{}, ftUser{};
    bool exitedByTime = false;
    if (GetProcessTimes(hDup.get(), &ftCreate, &ftExit, &ftKernel, &ftUser)) {
        ULARGE_INTEGER uc{};
        uc.LowPart = ftCreate.dwLowDateTime;
        uc.HighPart = ftCreate.dwHighDateTime;
        info.createTime = uc.QuadPart;
        if (ftExit.dwHighDateTime != 0 || ftExit.dwLowDateTime != 0) {
            exitedByTime = true;
        }
    }

    info.isZombie = exitedByWait || exitedByTime || (gotExitCode && ec != STILL_ACTIVE);
    info.fullPath = queryProcessImageUtf8(hDup.get());
    info.imageName = baseNameFromPath(info.fullPath);
    if (info.imageName.empty()) {
        if (info.targetPid == 0) info.imageName = "System Idle Process";
        else if (info.targetPid == 4) info.imageName = "System";
        else info.imageName = "<unknown>";
    }
    return info;
}

int runZombiesMode(const NtApi& nt, bool seDebug, const std::wstring& outPath) {
    DummyHandles dummies;
    dummies.openAll();

    std::vector<uint8_t> buf;
    SYSTEM_HANDLE_INFORMATION_EX* info = nullptr;
    if (!querySystemHandles(nt, buf, info)) return 2;

    TypeMapResult tmap = buildKnownTypeMap(nt, info, dummies);
    if (!tmap.hasProcessType) {
        std::fprintf(stderr, "Failed to resolve Process ObjectTypeIndex\n");
        return 3;
    }

    std::unordered_map<DWORD, UniqueHandle> holderProcCache;
    std::unordered_set<DWORD> holderOpenFailed;
    auto getHolder = [&](DWORD pid) -> HANDLE {
        auto it = holderProcCache.find(pid);
        if (it != holderProcCache.end()) return it->second.get();
        if (holderOpenFailed.count(pid)) return nullptr;
        UniqueHandle h(OpenProcess(PROCESS_DUP_HANDLE, FALSE, pid));
        if (!h) {
            holderOpenFailed.insert(pid);
            return nullptr;
        }
        HANDLE raw = h.get();
        holderProcCache.emplace(pid, std::move(h));
        return raw;
    };

    std::unordered_map<PVOID, ProcessObjectInfo> ptrObjCache;
    auto makeObjKey = [](PVOID ptr, const ProcessObjectInfo& poi) -> std::string {
        if (ptr != nullptr) {
            return "P:" + hexU64(reinterpret_cast<uint64_t>(ptr));
        }
        return "T:" + std::to_string(poi.targetPid) + ":" + std::to_string(poi.createTime);
    };
    struct HolderAgg {
        DWORD pid = 0;
        uint64_t totalProcessHandles = 0;
        uint64_t inspectFailed = 0;
        std::unordered_set<std::string> uniqueObjects;
        std::unordered_set<std::string> uniqueZombieObjects;
        std::unordered_set<std::string> uniqueAliveObjects;
        uint64_t zombieHandleCount = 0;
        uint64_t aliveHandleCount = 0;
        std::unordered_map<std::string, uint64_t> zombieImages;
        std::unordered_map<std::string, std::unordered_set<std::string>> zombieImagesUnique;
    };
    std::unordered_map<DWORD, HolderAgg> holders;
    std::unordered_set<std::string> systemAllObjs;
    std::unordered_set<std::string> systemZombieObjs;
    std::unordered_set<std::string> systemAliveObjs;
    uint64_t systemTotalProcHandles = 0;
    uint64_t systemInspectFailed = 0;
    bool kernelPointersRedacted = false;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        if (e.ObjectTypeIndex != tmap.processTypeIndex) continue;
        ++systemTotalProcHandles;
        if (e.Object == nullptr) kernelPointersRedacted = true;
        DWORD hpid = static_cast<DWORD>(e.UniqueProcessId);
        auto& agg = holders[hpid];
        agg.pid = hpid;
        ++agg.totalProcessHandles;

        ProcessObjectInfo localPoi;
        const ProcessObjectInfo* poiPtr = nullptr;
        if (e.Object != nullptr) {
            auto oit = ptrObjCache.find(e.Object);
            if (oit != ptrObjCache.end() && oit->second.inspected) {
                poiPtr = &oit->second;
            }
        }
        if (!poiPtr) {
            HANDLE hHolder = getHolder(hpid);
            if (hHolder) {
                localPoi = inspectProcessHandle(nt, hHolder, reinterpret_cast<HANDLE>(e.HandleValue));
            }
            if (e.Object != nullptr && localPoi.inspected) {
                auto [it, _] = ptrObjCache.insert_or_assign(e.Object, std::move(localPoi));
                poiPtr = &it->second;
            } else {
                poiPtr = &localPoi;
            }
        }

        const auto& poi = *poiPtr;
        if (!poi.inspected) {
            ++agg.inspectFailed;
            ++systemInspectFailed;
            continue;
        }
        std::string objKey = makeObjKey(e.Object, poi);
        agg.uniqueObjects.insert(objKey);
        systemAllObjs.insert(objKey);
        if (poi.isZombie) {
            ++agg.zombieHandleCount;
            agg.uniqueZombieObjects.insert(objKey);
            systemZombieObjs.insert(objKey);
            ++agg.zombieImages[poi.imageName];
            agg.zombieImagesUnique[poi.imageName].insert(objKey);
        } else {
            ++agg.aliveHandleCount;
            agg.uniqueAliveObjects.insert(objKey);
            systemAliveObjs.insert(objKey);
        }
    }

    std::vector<const HolderAgg*> sorted;
    sorted.reserve(holders.size());
    for (const auto& kv : holders) {
        sorted.push_back(&kv.second);
    }
    std::sort(sorted.begin(), sorted.end(), [](const HolderAgg* a, const HolderAgg* b) {
        if (a->uniqueZombieObjects.size() != b->uniqueZombieObjects.size()) {
            return a->uniqueZombieObjects.size() > b->uniqueZombieObjects.size();
        }
        return a->totalProcessHandles > b->totalProcessHandles;
    });

    std::unordered_map<DWORD, std::string> pidNameCache;
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"mode\": \"zombies\",\n";
    oss << "  \"se_debug_enabled\": " << (seDebug ? "true" : "false") << ",\n";
    oss << "  \"kernel_pointers_redacted\": " << (kernelPointersRedacted ? "true" : "false") << ",\n";
    oss << "  \"process_type_index\": " << tmap.processTypeIndex << ",\n";
    oss << "  \"system_total_handles\": " << info->NumberOfHandles << ",\n";
    oss << "  \"system_total_process_handles\": " << systemTotalProcHandles << ",\n";
    oss << "  \"unique_process_objects_seen\": " << systemAllObjs.size() << ",\n";
    oss << "  \"unique_zombie_process_objects\": " << systemZombieObjs.size() << ",\n";
    oss << "  \"unique_alive_process_objects\": " << systemAliveObjs.size() << ",\n";
    oss << "  \"inspect_failed_handles\": " << systemInspectFailed << ",\n";
    oss << "  \"holders\": [\n";

    size_t maxHolders = std::min<size_t>(sorted.size(), 60);
    for (size_t idx = 0; idx < maxHolders; ++idx) {
        const HolderAgg* h = sorted[idx];
        std::string hName = lookupPidImageUtf8(h->pid, pidNameCache);

        std::vector<std::pair<std::string, uint64_t>> topImgs;
        topImgs.reserve(h->zombieImages.size());
        for (const auto& kv : h->zombieImages) {
            topImgs.emplace_back(kv.first, kv.second);
        }
        std::sort(topImgs.begin(), topImgs.end(), [](const auto& x, const auto& y) {
            return x.second > y.second;
        });

        oss << "    {\n";
        oss << "      \"pid\": " << h->pid << ",\n";
        oss << "      \"image\": \"" << jsonEscape(hName) << "\",\n";
        oss << "      \"total_process_handles\": " << h->totalProcessHandles << ",\n";
        oss << "      \"unique_process_objects\": " << h->uniqueObjects.size() << ",\n";
        oss << "      \"unique_zombie_objects\": " << h->uniqueZombieObjects.size() << ",\n";
        oss << "      \"zombie_handle_count\": " << h->zombieHandleCount << ",\n";
        oss << "      \"unique_alive_objects\": " << h->uniqueAliveObjects.size() << ",\n";
        oss << "      \"alive_handle_count\": " << h->aliveHandleCount << ",\n";
        oss << "      \"inspect_failed\": " << h->inspectFailed << ",\n";
        oss << "      \"top_zombie_targets\": [";
        size_t maxImgs = std::min<size_t>(topImgs.size(), 15);
        for (size_t j = 0; j < maxImgs; ++j) {
            const auto& img = topImgs[j].first;
            auto uit = h->zombieImagesUnique.find(img);
            size_t ucnt = (uit != h->zombieImagesUnique.end()) ? uit->second.size() : 0;
            if (j > 0) oss << ", ";
            oss << "{\"image\": \"" << jsonEscape(img) << "\", \"handles\": " << topImgs[j].second
                << ", \"unique_objects\": " << ucnt << "}";
        }
        oss << "]\n";
        oss << "    }" << ((idx + 1 < maxHolders) ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";

    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f) {
        std::fprintf(stderr, "Failed to open output file\n");
        return 4;
    }
    std::string body = oss.str();
    f.write(body.data(), static_cast<std::streamsize>(body.size()));
    return 0;
}

struct ModuleSpan {
    uint64_t base = 0;
    uint64_t size = 0;
    std::string name;
};

std::vector<ModuleSpan> enumerateModules(DWORD pid) {
    std::vector<ModuleSpan> mods;
    UniqueHandle snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap) return mods;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap.get(), &me)) {
        do {
            ModuleSpan ms;
            ms.base = reinterpret_cast<uint64_t>(me.modBaseAddr);
            ms.size = static_cast<uint64_t>(me.modBaseSize);
            ms.name = wideToUtf8(me.szModule);
            mods.push_back(std::move(ms));
        } while (Module32NextW(snap.get(), &me));
    }
    return mods;
}

std::string resolveAddr(uint64_t addr, const std::vector<ModuleSpan>& mods) {
    if (addr == 0) return "0x0";
    for (const auto& m : mods) {
        if (addr >= m.base && addr < m.base + m.size) {
            uint64_t rva = addr - m.base;
            char buf[64];
            std::snprintf(buf, sizeof(buf), "+0x%llX", static_cast<unsigned long long>(rva));
            return m.name + buf;
        }
    }
    return hexU64(addr);
}

uint64_t filetimeToMs(const FILETIME& ft) {
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart / 10000ULL;
}

std::string queryHandleTypeNameSafe(const NtApi& nt, HANDLE hTargetProc, HANDLE remoteHandleVal) {
    HANDLE rawDup = nullptr;
    NTSTATUS st = nt.DuplicateObject(hTargetProc, remoteHandleVal, GetCurrentProcess(), &rawDup, 0, 0, 0);
    if (st != STATUS_SUCCESS_CODE || !rawDup) {
        st = nt.DuplicateObject(hTargetProc, remoteHandleVal, GetCurrentProcess(), &rawDup, 0, 0, DUPLICATE_SAME_ACCESS);
    }
    if (st != STATUS_SUCCESS_CODE || !rawDup) return {};
    UniqueHandle hDup(rawDup);

    std::vector<uint8_t> buf(4096);
    ULONG retLen = 0;
    st = nt.QueryObject(hDup.get(), 2 /* ObjectTypeInformation */, buf.data(), static_cast<ULONG>(buf.size()), &retLen);
    if (st != STATUS_SUCCESS_CODE) return {};
    auto* oti = reinterpret_cast<const OBJECT_TYPE_INFORMATION_NT*>(buf.data());
    if (oti->TypeName.Buffer && oti->TypeName.Length > 0) {
        return wideToUtf8(std::wstring(oti->TypeName.Buffer, oti->TypeName.Length / sizeof(wchar_t)));
    }
    return {};
}

int runPidMode(const NtApi& nt, bool seDebug, DWORD targetPid, const std::wstring& outPath) {
    DummyHandles dummies;
    dummies.openAll();

    std::vector<uint8_t> buf;
    SYSTEM_HANDLE_INFORMATION_EX* info = nullptr;
    if (!querySystemHandles(nt, buf, info)) return 2;

    TypeMapResult tmap = buildKnownTypeMap(nt, info, dummies);
    std::unordered_map<DWORD, std::string> pidNameCache;
    std::string targetImage = lookupPidImageUtf8(targetPid, pidNameCache);

    UniqueHandle hTargetDup(OpenProcess(PROCESS_DUP_HANDLE, FALSE, targetPid));

    struct TypeAgg {
        USHORT typeIndex = 0;
        std::string typeName;
        uint64_t handleCount = 0;
        std::unordered_set<PVOID> uniqueObjs;
    };
    std::unordered_map<USHORT, TypeAgg> byType;

    std::unordered_set<std::string> procUniqueAll;
    std::unordered_set<std::string> procUniqueAlive;
    std::unordered_set<std::string> procUniqueZombie;
    uint64_t totalHandles = 0;
    uint64_t procTotal = 0;
    uint64_t procInspectFailed = 0;
    bool kernelPointersRedacted = false;

    struct ProcTargetGroup {
        DWORD targetPid = 0;
        std::string image;
        bool isZombie = false;
        uint64_t handleCount = 0;
        std::unordered_set<std::string> uniqueObjs;
        ULONG grantedAccessMask = 0;
        DWORD exitCode = 0;
    };
    std::unordered_map<std::string, ProcTargetGroup> procGroups;

    for (ULONG_PTR i = 0; i < info->NumberOfHandles; ++i) {
        const auto& e = info->Handles[i];
        if (static_cast<DWORD>(e.UniqueProcessId) != targetPid) continue;
        ++totalHandles;
        if (e.Object == nullptr) kernelPointersRedacted = true;

        auto& ta = byType[e.ObjectTypeIndex];
        ta.typeIndex = e.ObjectTypeIndex;
        if (ta.typeName.empty()) {
            auto kit = tmap.indexToName.find(e.ObjectTypeIndex);
            if (kit != tmap.indexToName.end()) {
                ta.typeName = kit->second;
            } else if (hTargetDup && (!tmap.hasFileType || e.ObjectTypeIndex != tmap.fileTypeIndex)) {
                std::string resolved = queryHandleTypeNameSafe(nt, hTargetDup.get(), reinterpret_cast<HANDLE>(e.HandleValue));
                if (!resolved.empty()) {
                    tmap.indexToName[e.ObjectTypeIndex] = resolved;
                    ta.typeName = resolved;
                }
            }
            if (ta.typeName.empty()) {
                ta.typeName = "Type_" + std::to_string(e.ObjectTypeIndex);
            }
        }
        ++ta.handleCount;
        if (e.Object != nullptr) {
            ta.uniqueObjs.insert(e.Object);
        }

        if (tmap.hasProcessType && e.ObjectTypeIndex == tmap.processTypeIndex) {
            ++procTotal;
            if (!hTargetDup) {
                ++procInspectFailed;
                continue;
            }
            ProcessObjectInfo poi = inspectProcessHandle(nt, hTargetDup.get(), reinterpret_cast<HANDLE>(e.HandleValue));
            if (!poi.inspected) {
                ++procInspectFailed;
                continue;
            }
            std::string objKey = (e.Object != nullptr)
                ? ("P:" + hexU64(reinterpret_cast<uint64_t>(e.Object)))
                : ("T:" + std::to_string(poi.targetPid) + ":" + std::to_string(poi.createTime));
            procUniqueAll.insert(objKey);
            if (poi.isZombie) procUniqueZombie.insert(objKey);
            else procUniqueAlive.insert(objKey);

            std::string key = std::to_string(poi.targetPid) + "|" + (poi.isZombie ? "1" : "0") + "|" + poi.imageName;
            auto& grp = procGroups[key];
            grp.targetPid = poi.targetPid;
            grp.image = poi.imageName;
            grp.isZombie = poi.isZombie;
            ++grp.handleCount;
            grp.uniqueObjs.insert(objKey);
            grp.grantedAccessMask |= e.GrantedAccess;
            grp.exitCode = poi.exitCode;
        }
    }

    std::vector<const TypeAgg*> sortedTypes;
    for (const auto& kv : byType) sortedTypes.push_back(&kv.second);
    std::sort(sortedTypes.begin(), sortedTypes.end(), [](const TypeAgg* a, const TypeAgg* b) {
        return a->handleCount > b->handleCount;
    });

    std::vector<const ProcTargetGroup*> sortedTargets;
    for (const auto& kv : procGroups) sortedTargets.push_back(&kv.second);
    std::sort(sortedTargets.begin(), sortedTargets.end(), [](const ProcTargetGroup* a, const ProcTargetGroup* b) {
        if (a->isZombie != b->isZombie) return a->isZombie > b->isZombie;
        if (a->handleCount != b->handleCount) return a->handleCount > b->handleCount;
        return a->targetPid < b->targetPid;
    });

    // Thread inventory
    struct ThreadRow {
        DWORD tid = 0;
        uint64_t startAddress = 0;
        std::string startSymbol;
        uint64_t kernelMs = 0;
        uint64_t userMs = 0;
        LONG basePriority = 0;
    };
    std::vector<ThreadRow> threads;
    auto mods = enumerateModules(targetPid);
    UniqueHandle threadSnap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (threadSnap) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(threadSnap.get(), &te)) {
            do {
                if (te.th32OwnerProcessID != targetPid) continue;
                ThreadRow row;
                row.tid = te.th32ThreadID;
                row.basePriority = te.tpBasePri;
                UniqueHandle ht(OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID));
                if (!ht) {
                    ht.reset(OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID));
                }
                if (ht) {
                    PVOID sa = nullptr;
                    NTSTATUS st = nt.QueryInformationThread(ht.get(), 9 /* ThreadQuerySetWin32StartAddress */, &sa, sizeof(sa), nullptr);
                    if (st == STATUS_SUCCESS_CODE) {
                        row.startAddress = reinterpret_cast<uint64_t>(sa);
                        row.startSymbol = resolveAddr(row.startAddress, mods);
                    }
                    FILETIME c{}, ex{}, k{}, u{};
                    if (GetThreadTimes(ht.get(), &c, &ex, &k, &u)) {
                        row.kernelMs = filetimeToMs(k);
                        row.userMs = filetimeToMs(u);
                    }
                }
                if (row.startSymbol.empty()) row.startSymbol = "<unavailable>";
                threads.push_back(std::move(row));
            } while (Thread32Next(threadSnap.get(), &te));
        }
    }

    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"mode\": \"pid\",\n";
    oss << "  \"pid\": " << targetPid << ",\n";
    oss << "  \"image\": \"" << jsonEscape(targetImage) << "\",\n";
    oss << "  \"se_debug_enabled\": " << (seDebug ? "true" : "false") << ",\n";
    oss << "  \"kernel_pointers_redacted\": " << (kernelPointersRedacted ? "true" : "false") << ",\n";
    oss << "  \"total_handles\": " << totalHandles << ",\n";
    oss << "  \"by_type\": [\n";
    for (size_t i = 0; i < sortedTypes.size(); ++i) {
        const TypeAgg* t = sortedTypes[i];
        oss << "    {\"type_index\": " << t->typeIndex
            << ", \"type_name\": \"" << jsonEscape(t->typeName) << "\""
            << ", \"handle_count\": " << t->handleCount
            << ", \"unique_objects\": " << t->uniqueObjs.size() << "}"
            << ((i + 1 < sortedTypes.size()) ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"process_handles_summary\": {\n";
    oss << "    \"total_handles\": " << procTotal << ",\n";
    oss << "    \"unique_targets\": " << procUniqueAll.size() << ",\n";
    oss << "    \"alive_targets\": " << procUniqueAlive.size() << ",\n";
    oss << "    \"zombie_targets\": " << procUniqueZombie.size() << ",\n";
    oss << "    \"inspect_failed\": " << procInspectFailed << "\n";
    oss << "  },\n";
    oss << "  \"process_targets\": [\n";
    size_t maxTgt = std::min<size_t>(sortedTargets.size(), 100);
    for (size_t i = 0; i < maxTgt; ++i) {
        const ProcTargetGroup* g = sortedTargets[i];
        oss << "    {\"target_pid\": " << g->targetPid
            << ", \"image\": \"" << jsonEscape(g->image) << "\""
            << ", \"is_zombie\": " << (g->isZombie ? "true" : "false")
            << ", \"handle_count\": " << g->handleCount
            << ", \"unique_objects\": " << g->uniqueObjs.size()
            << ", \"granted_access\": \"" << hexU64(g->grantedAccessMask) << "\""
            << ", \"exit_code\": " << g->exitCode << "}"
            << ((i + 1 < maxTgt) ? "," : "") << "\n";
    }
    oss << "  ],\n";
    oss << "  \"thread_count\": " << threads.size() << ",\n";
    oss << "  \"threads\": [\n";
    for (size_t i = 0; i < threads.size(); ++i) {
        const auto& tr = threads[i];
        oss << "    {\"tid\": " << tr.tid
            << ", \"start_address\": \"" << hexU64(tr.startAddress) << "\""
            << ", \"start_symbol\": \"" << jsonEscape(tr.startSymbol) << "\""
            << ", \"kernel_ms\": " << tr.kernelMs
            << ", \"user_ms\": " << tr.userMs
            << ", \"base_priority\": " << tr.basePriority << "}"
            << ((i + 1 < threads.size()) ? "," : "") << "\n";
    }
    oss << "  ]\n";
    oss << "}\n";

    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f) {
        std::fprintf(stderr, "Failed to open output file\n");
        return 4;
    }
    std::string body = oss.str();
    f.write(body.data(), static_cast<std::streamsize>(body.size()));
    return 0;
}

} // namespace

int wmain(int argc, wchar_t* argv[]) {
    NtApi nt;
    if (!nt.init()) {
        std::fprintf(stderr, "Failed to resolve ntdll APIs\n");
        return 1;
    }
    bool seDebug = enableSeDebugPrivilege();

    if (argc == 3 && std::wcscmp(argv[1], L"--zombies") == 0) {
        return runZombiesMode(nt, seDebug, argv[2]);
    }
    if (argc == 4 && std::wcscmp(argv[1], L"--pid") == 0) {
        wchar_t* endPtr = nullptr;
        unsigned long pid = std::wcstoul(argv[2], &endPtr, 10);
        if (!argv[2][0] || (endPtr && *endPtr != L'\0')) {
            std::fprintf(stderr, "Invalid PID\n");
            return 1;
        }
        return runPidMode(nt, seDebug, static_cast<DWORD>(pid), argv[3]);
    }
    std::fprintf(stderr, "Usage:\n  HandleAuditor.exe --zombies <out.json>\n  HandleAuditor.exe --pid <PID> <out.json>\n");
    return 1;
}
