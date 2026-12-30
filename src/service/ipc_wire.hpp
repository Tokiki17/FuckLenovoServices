#pragma once

#include <windows.h>
#include <fltuser.h>

#include <cstddef>
#include <cstdint>

namespace tbm::wire {

inline constexpr const wchar_t* kPrimaryPipeName     = L"\\\\.\\Pipe\\Lenovo.Dispatcher.EndPoint_041978ea";
inline constexpr const wchar_t* kPrimaryPipeSddl     = L"D:(A;;GRGW;;;SY)";

inline constexpr const wchar_t* kSecondaryPipeName   = L"\\\\.\\Pipe\\Lenovo.DispatcherSE.EndPoint_77320edf";
inline constexpr const wchar_t* kSecondaryPipeSddl   = L"D:(A;;GRGW;;;SY)";

inline constexpr const wchar_t* kRpcProtseq          = L"ncacn_np";
inline constexpr const wchar_t* kRpcEndpoint         = L"\\pipe\\Lenovo.ProcessManager.EndPoint_576a0c";
inline constexpr const wchar_t* kRpcSddl             = L"D:(A;;GRGW;;;S-1-2-1)(A;;GA;;;BA)";
inline constexpr unsigned long  kRpcMaxSize          = 4096u;
inline constexpr unsigned long  kRpcMaxCalls         = 4u;

inline constexpr const wchar_t* kMinifilterPortName  = L"\\LnvMiniFilterDriverPort";
inline constexpr const wchar_t* kCompanionExeName    = L"ThinkBookDES.exe";
inline constexpr const wchar_t* kServiceName         = L"LenovoProcessManagement";
inline constexpr const wchar_t* kAiPerfServiceName   = L"AiPerfSvc";
inline constexpr const wchar_t* kEnergyDrvPath       = L"\\\\.\\EnergyDrv";

// Primary 041978ea command opcodes.
inline constexpr std::uint16_t kCmdStop              = 0x0001u;
inline constexpr std::uint16_t kCmdIntelOpstGfx      = 0x1001u;
inline constexpr std::uint16_t kCmdMiniWin           = 0x1002u;
inline constexpr std::uint16_t kCmdThermalHookGate   = 0x1004u;
inline constexpr std::uint16_t kCmdSwOemv            = 0x1005u;
inline constexpr std::uint16_t kCmdVbExcluded        = 0x1006u;
inline constexpr std::uint16_t kCmdProcExit          = 0x1007u;

inline constexpr std::uint8_t  kReplyOk              = 0u;
inline constexpr std::uint8_t  kReplyError           = 6u;

// Secondary 77320edf AiPerfSvc commands.
inline constexpr std::uint32_t kSeTurboCmdId1000     = 0x000003E8u;
inline constexpr std::uint32_t kSeTurboCmdId1001     = 0x000003E9u;

// MS-RPC SendWin32Message flags and matching SCM control codes.
inline constexpr unsigned long kRpcFlagFgChange      = 1u; // 0xB2
inline constexpr unsigned long kRpcFlagFgChangeApp   = 2u; // 0x94
inline constexpr unsigned long kRpcFlagFocusUi       = 3u; // 0xB3
inline constexpr unsigned long kRpcFlagAqmBackground = 4u; // 0xB4

#pragma pack(push, 1)

struct DispatcherPipeHeader {
    std::uint8_t  seq;
    std::uint8_t  reserved0;
    std::uint16_t cmd;
    std::uint8_t  reserved1;
    std::uint8_t  status;
    std::uint16_t payload_len;
};

struct CmdStopFrame {
    DispatcherPipeHeader header;
};

struct CmdOpstPayload {
    std::uint8_t  itsMode;
    std::uint8_t  enable;
    std::uint8_t  arg2;
    std::uint8_t  arg3;
    std::uint16_t extra;
};

struct CmdOpstFrame {
    DispatcherPipeHeader header;
    CmdOpstPayload       payload;
};

struct CmdMiniWinPayload {
    std::uint8_t enable;
};

struct CmdMiniWinFrame {
    DispatcherPipeHeader header;
    CmdMiniWinPayload    payload;
};

struct CmdThermalGatePayload {
    std::uint8_t level;
};

struct CmdThermalGateFrame {
    DispatcherPipeHeader  header;
    CmdThermalGatePayload payload;
};

struct CmdSwOemvPayload {
    std::uint16_t p0;
    std::uint16_t p1;
    std::uint16_t p2;
};

struct CmdSwOemvFrame {
    DispatcherPipeHeader header;
    CmdSwOemvPayload     payload;
};

struct CmdVbPayload {
    std::uint8_t itsMode;
    std::uint8_t arg1;
};

struct CmdVbFrame {
    DispatcherPipeHeader header;
    CmdVbPayload         payload;
};

struct CmdProcExitPayload {
    std::uint32_t pids[8];
};

struct CmdProcExitFrame {
    DispatcherPipeHeader header;
    CmdProcExitPayload   payload;
};

// Secondary pipe 77320edf structs.
struct SeTurboPipeHeader {
    std::uint32_t cmd_id;
};

struct SeTurboCmd1000 {
    std::uint32_t cmd_id;
    std::uint32_t process_id;
    std::uint32_t turbo_time;
};

struct SeTurboCmd1001 {
    std::uint32_t cmd_id;
    wchar_t       app_name[50];
};

// MS-RPC SendWin32Message 0x88-byte payload (flags 1, 2, 4).
struct RpcForegroundPayload {
    std::uint32_t pid;
    wchar_t       imageName[0x3E]; // 124 bytes UTF-16LE, NUL-terminated
    std::uint32_t dwAPPInfo2AI;
    std::uint32_t reserved;
};

#pragma pack(pop)

// LnvMSRIO.sys minifilter wire structs (spec-msrio.md Section 3.1).
enum class LnvFilterEventType : std::uint32_t {
    ProcessCreate       = 0,
    ProcessExit         = 1,
    ConsoleDisplayState = 2,
};

struct LnvFilterEventPayload {
    LnvFilterEventType eventType;
    std::uint32_t      reserved0;
    std::uint32_t      pidOrDisplayState;
    std::uint8_t       isCreate;
    std::uint8_t       pad0[3];
    std::uint32_t      parentPid;
    wchar_t            imageFileName[260];
    wchar_t            commandLine[1024];
    std::uint8_t       pad1[4];
    std::uint64_t      timestamp100ns;
};

struct LnvFilterMessage {
    FILTER_MESSAGE_HEADER header;
    LnvFilterEventPayload payload;
};

struct ProcQueueEntry {
    std::uint32_t pid;
    std::uint32_t parentPid;
    wchar_t       imageFileName[260];
    wchar_t       commandLine[1024];
};

// Static ABI assertions matching specs.
static_assert(sizeof(DispatcherPipeHeader) == 8);
static_assert(offsetof(DispatcherPipeHeader, seq) == 0);
static_assert(offsetof(DispatcherPipeHeader, reserved0) == 1);
static_assert(offsetof(DispatcherPipeHeader, cmd) == 2);
static_assert(offsetof(DispatcherPipeHeader, reserved1) == 4);
static_assert(offsetof(DispatcherPipeHeader, status) == 5);
static_assert(offsetof(DispatcherPipeHeader, payload_len) == 6);

static_assert(sizeof(CmdStopFrame) == 8);
static_assert(sizeof(CmdOpstFrame) == 14);
static_assert(sizeof(CmdMiniWinFrame) == 9);
static_assert(sizeof(CmdThermalGateFrame) == 9);
static_assert(sizeof(CmdSwOemvFrame) == 14);
static_assert(sizeof(CmdVbFrame) == 10);
static_assert(sizeof(CmdProcExitFrame) == 40);

static_assert(sizeof(SeTurboPipeHeader) == 4);
static_assert(sizeof(SeTurboCmd1000) == 12);
static_assert(offsetof(SeTurboCmd1000, process_id) == 4);
static_assert(offsetof(SeTurboCmd1000, turbo_time) == 8);
static_assert(sizeof(SeTurboCmd1001) == 104);
static_assert(offsetof(SeTurboCmd1001, app_name) == 4);

static_assert(sizeof(RpcForegroundPayload) == 0x88);
static_assert(offsetof(RpcForegroundPayload, pid) == 0x00);
static_assert(offsetof(RpcForegroundPayload, imageName) == 0x04);
static_assert(offsetof(RpcForegroundPayload, dwAPPInfo2AI) == 0x80);
static_assert(offsetof(RpcForegroundPayload, reserved) == 0x84);

static_assert(sizeof(FILTER_MESSAGE_HEADER) == 0x10);
static_assert(sizeof(LnvFilterEventPayload) == 0xA28);
static_assert(offsetof(LnvFilterEventPayload, eventType) == 0x000);
static_assert(offsetof(LnvFilterEventPayload, reserved0) == 0x004);
static_assert(offsetof(LnvFilterEventPayload, pidOrDisplayState) == 0x008);
static_assert(offsetof(LnvFilterEventPayload, isCreate) == 0x00C);
static_assert(offsetof(LnvFilterEventPayload, parentPid) == 0x010);
static_assert(offsetof(LnvFilterEventPayload, imageFileName) == 0x014);
static_assert(offsetof(LnvFilterEventPayload, commandLine) == 0x21C);
static_assert(offsetof(LnvFilterEventPayload, timestamp100ns) == 0xA20);
static_assert(sizeof(LnvFilterMessage) == 0xA38);
static_assert(offsetof(LnvFilterMessage, payload) == 0x10);

static_assert(sizeof(ProcQueueEntry) == 0xA10);
static_assert(offsetof(ProcQueueEntry, pid) == 0x000);
static_assert(offsetof(ProcQueueEntry, parentPid) == 0x004);
static_assert(offsetof(ProcQueueEntry, imageFileName) == 0x008);
static_assert(offsetof(ProcQueueEntry, commandLine) == 0x210);
static_assert(0xC8 * sizeof(ProcQueueEntry) == 0x7DC80);

// LenovoIPF.dll wire structs (spec-ipf-focus.md Section 1.2).
struct IpfOemVariable {
    std::uint32_t id;
    std::uint32_t value;
};
static_assert(sizeof(IpfOemVariable) == 8);

#pragma pack(push, 1)
struct IpfBroadcastEventHeader {
    std::uint8_t  guid[16];
    std::uint32_t payloadSize;
};
struct IpfBroadcastEventSingle {
    IpfBroadcastEventHeader header;
    IpfOemVariable          var;
};
struct IpfEsifAppConfig {
    std::uint32_t version;
    char          appName[0x40];
    char          appVersion[0x14];
    char          description[0x40];
    std::uint8_t  reserved[0x400];
    char          sessionPath[0x104];
    char          sdkVersion[0x14];
};
#pragma pack(pop)
static_assert(sizeof(IpfBroadcastEventHeader) == 0x14);
static_assert(sizeof(IpfBroadcastEventSingle) == 0x1C);
static_assert(sizeof(IpfEsifAppConfig) == 0x5B0);

} // namespace tbm::wire
