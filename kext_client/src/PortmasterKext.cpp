#include "PortmasterKext.h"

#include <winsock2.h>
#include <ws2tcpip.h>

#include <windows.h>
#include <winsvc.h>
#include <fwpmu.h>

#include <cstdio>
#include <cstring>
#include <exception>
#include <string>

namespace pmkext {
namespace {

// ControlCode values, computed the same way as driver/src/common.rs:36.
// CTL_CODE(40000, function, METHOD_BUFFERED, FILE_READ_DATA|FILE_WRITE_DATA)
constexpr uint32_t kDeviceType = 40000;
constexpr uint32_t kMethodBuffered = 0;
constexpr uint32_t kAccessReadWrite = 0x0001 | 0x0002;

constexpr uint32_t MakeCtlCode(uint32_t function) {
    return (kDeviceType << 16) | (kAccessReadWrite << 14) | (function << 2) | kMethodBuffered;
}

constexpr uint32_t kIoctlVersion = MakeCtlCode(0x800);
constexpr uint32_t kIoctlShutdown = MakeCtlCode(0x801);
constexpr uint32_t kIoctlStartProcessMonitoring = MakeCtlCode(0x803);
constexpr uint32_t kIoctlSetAppInterface = MakeCtlCode(0x804);
constexpr uint32_t kIoctlSetAuthorizeOutboundUdpAtAle = MakeCtlCode(0x805);
constexpr uint32_t kIoctlSetInboundUdpPidFallback = MakeCtlCode(0x806);
constexpr uint32_t kIoctlAbortUdpFlowV4 = MakeCtlCode(0x807);
constexpr uint32_t kIoctlAbortUdpFlowV6 = MakeCtlCode(0x808);
constexpr uint32_t kIoctlSetAppSourceV4 = MakeCtlCode(0x809);
constexpr uint32_t kIoctlSetAppSourceV6 = MakeCtlCode(0x80a);
static_assert(kIoctlSetAuthorizeOutboundUdpAtAle == 0x9c40e014);
static_assert(kIoctlSetInboundUdpPidFallback == 0x9c40e018);
static_assert(kIoctlAbortUdpFlowV4 == 0x9c40e01c);
static_assert(kIoctlAbortUdpFlowV6 == 0x9c40e020);
static_assert(kIoctlSetAppSourceV4 == 0x9c40e024);
static_assert(kIoctlSetAppSourceV6 == 0x9c40e028);
static_assert(kIoctlSetAppInterface == 0x9c40e010);
static_assert(kIoctlStartProcessMonitoring == 0x9c40e00c);

// Every record is [InfoType: u8, size: u32 LE, payload: size bytes].
constexpr size_t kRecordHeaderSize = 5;

std::string LastErrorText(DWORD err) {
    char buf[256] = {};
    std::snprintf(buf, sizeof(buf), "error %lu", err);
    return buf;
}

// Little-endian readers. The driver writes all integers via to_le_bytes.
uint16_t ReadU16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t ReadU32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t ReadU64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

} // namespace

// ------------------------------------------------------------------- to-string

const char* ToString(Verdict v) {
    switch (v) {
        case Verdict::Undecided:           return "Undecided";
        case Verdict::Undeterminable:      return "Undeterminable";
        case Verdict::Accept:              return "Accept";
        case Verdict::PermanentAccept:     return "PermanentAccept";
        case Verdict::Block:               return "Block";
        case Verdict::PermanentBlock:      return "PermanentBlock";
        case Verdict::Drop:                return "Drop";
        case Verdict::PermanentDrop:       return "PermanentDrop";
        case Verdict::Failed:              return "Failed";
    }
    return "Unknown";
}

const char* ToString(Severity s) {
    switch (s) {
        case Severity::Trace:    return "TRACE";
        case Severity::Debug:    return "DEBUG";
        case Severity::Info:     return "INFO";
        case Severity::Warning:  return "WARN";
        case Severity::Error:    return "ERROR";
        case Severity::Critical: return "CRIT";
        case Severity::Disabled: return "OFF";
    }
    return "?";
}

const char* ToString(InfoType t) {
    switch (t) {
        case InfoType::LogLine:              return "LogLine";
        case InfoType::ConnectionIpv4:       return "ConnectionIpv4";
        case InfoType::ConnectionIpv6:       return "ConnectionIpv6";
        case InfoType::ConnectionEndEventV4: return "ConnectionEndV4";
        case InfoType::ConnectionEndEventV6: return "ConnectionEndV6";
        case InfoType::BandwidthStatsV4:     return "BandwidthStatsV4";
        case InfoType::BandwidthStatsV6:     return "BandwidthStatsV6";
        case InfoType::ProcessCreated:       return "ProcessCreated";
        case InfoType::ProcessTerminated:    return "ProcessTerminated";
    }
    return "Unknown";
}

const char* PayloadLayerToString(uint8_t layer) {
    switch (layer) {
        case 3:  return "network";    // packet layer, id_cache.rs:101
        case 4:  return "transport";  // ALE layer, id_cache.rs:99
        default: return "unknown";
    }
}

const char* ProtocolToString(uint8_t proto) {
    switch (proto) {
        case 1:   return "ICMP";
        case 6:   return "TCP";
        case 17:  return "UDP";
        case 58:  return "ICMPv6";
        default:  return "other";
    }
}

const char* DirectionToString(uint8_t dir) {
    // driver/src/common.rs:14
    return dir == 0 ? "outbound" : "inbound";
}

std::string FormatIpv4(const uint8_t ip[4]) {
    char buf[16] = {};
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

std::string FormatIpv6(const uint8_t ip[16]) {
    char buf[64] = {};
    std::snprintf(buf, sizeof(buf),
                  "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                  ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7],
                  ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]);
    return buf;
}

bool NormalizeIpAddress(const std::wstring& literal, std::string& normalized) {
    uint8_t ip[16] = {};
    if (InetPtonW(AF_INET, literal.c_str(), ip) == 1) {
        normalized = FormatIpv4(ip);
        return true;
    }
    if (InetPtonW(AF_INET6, literal.c_str(), ip) == 1) {
        normalized = FormatIpv6(ip);
        return true;
    }
    return false;
}

std::string Connection::LocalIpString() const {
    return ipv6 ? FormatIpv6(local_ip) : FormatIpv4(local_ip);
}
std::string Connection::RemoteIpString() const {
    return ipv6 ? FormatIpv6(remote_ip) : FormatIpv4(remote_ip);
}
std::string Connection::PayloadHexString() const {
    // Built by hand rather than with a stream: two table lookups per byte, no
    // formatting machinery, and the result is what a hex dump is normally pasted
    // into - one unbroken lowercase string.
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    out.reserve(payload.size() * 2);
    for (uint8_t b : payload) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0x0f]);
    }
    return out;
}
std::string ConnectionEnd::LocalIpString() const {
    return ipv6 ? FormatIpv6(local_ip) : FormatIpv4(local_ip);
}
std::string ConnectionEnd::RemoteIpString() const {
    return ipv6 ? FormatIpv6(remote_ip) : FormatIpv4(remote_ip);
}
std::string BandwidthEntry::LocalIpString() const {
    return ipv6 ? FormatIpv6(local_ip) : FormatIpv4(local_ip);
}
std::string BandwidthEntry::RemoteIpString() const {
    return ipv6 ? FormatIpv6(remote_ip) : FormatIpv4(remote_ip);
}

// -------------------------------------------------------------- service setup

Driver::Driver(std::wstring service_name)
    : service_name_(std::move(service_name)) {}

Driver::~Driver() {
    Cleanup();
}

bool Driver::Install(const std::wstring& sys_path, std::string& error,
                     bool inbound_udp_pid_fallback) {
    scm_ = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (scm_ == nullptr) {
        error = "OpenSCManager failed (Administrator required): " + LastErrorText(GetLastError());
        return false;
    }

    SC_HANDLE service = CreateServiceW(
        static_cast<SC_HANDLE>(scm_), service_name_.c_str(), service_name_.c_str(),
        SERVICE_ALL_ACCESS, SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, sys_path.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr);

    if (service == nullptr) {
        const DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            error = "the PortmasterKext service already exists; another controller may own it";
            CloseServiceHandle(static_cast<SC_HANDLE>(scm_));
            scm_ = nullptr;
            return false;
        }
        error = "CreateService failed: " + LastErrorText(err);
        CloseServiceHandle(static_cast<SC_HANDLE>(scm_));
        scm_ = nullptr;
        return false;
    }
    service_created_ = true;

    // Publish settings before the driver's initial registry read. A failed write
    // must not start it with stale/default settings; the existing service_created_
    // cleanup still applies.
    const std::wstring parameters_path =
        L"SYSTEM\\CurrentControlSet\\Services\\" + service_name_ + L"\\Parameters";
    HKEY parameters = nullptr;
    LSTATUS registry_status = RegCreateKeyExW(
        HKEY_LOCAL_MACHINE, parameters_path.c_str(), 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &parameters, nullptr);
    if (registry_status != ERROR_SUCCESS) {
        error = "RegCreateKeyEx for driver Parameters failed: " + LastErrorText(registry_status);
        CloseServiceHandle(service);
        return false;
    }
    const DWORD enabled = inbound_udp_pid_fallback ? 1u : 0u;
    registry_status = RegSetValueExW(
        parameters, L"EnableInboundUdpCacheMissPidFallback", 0, REG_DWORD,
        reinterpret_cast<const BYTE*>(&enabled), sizeof(enabled));
    if (registry_status != ERROR_SUCCESS) {
        RegCloseKey(parameters);
        error = "RegSetValueEx for inbound UDP PID fallback failed: " + LastErrorText(registry_status);
        CloseServiceHandle(service);
        return false;
    }
    RegCloseKey(parameters);

    if (StartServiceW(service, 0, nullptr) == 0) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_ALREADY_RUNNING) {
            error = "StartService failed: " + LastErrorText(err);
            CloseServiceHandle(service);
            return false;
        }
    }
    service_started_ = true;
    CloseServiceHandle(service);
    return true;
}

bool Driver::Open(std::string& error) {
    const std::wstring path = L"\\\\.\\" + service_name_;
    // FILE_FLAG_OVERLAPPED prevents the I/O manager from serialising requests on
    // this handle. Without it, a blocked read holds the file object lock and
    // every command from another thread queues behind it. See the header.
    device_ = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                          nullptr);
    if (device_ == INVALID_HANDLE_VALUE) {
        device_ = nullptr;
        error = "CreateFile on device failed: " + LastErrorText(GetLastError());
        return false;
    }

    // Manual-reset, initially unsignalled.
    stop_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (stop_event_ == nullptr) {
        error = "CreateEvent failed: " + LastErrorText(GetLastError());
        return false;
    }

    shutdown_requested_.store(false, std::memory_order_release);
    return true;
}

void Driver::Cleanup() {
    if (device_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(device_));
        device_ = nullptr;
    }
    if (stop_event_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(stop_event_));
        stop_event_ = nullptr;
    }

    if (scm_ == nullptr) {
        return;
    }

    if (service_created_ || service_started_) {
        SC_HANDLE service = OpenServiceW(static_cast<SC_HANDLE>(scm_), service_name_.c_str(),
                                         SERVICE_ALL_ACCESS);
        if (service != nullptr) {
            if (service_started_) {
                SERVICE_STATUS status = {};
                // Best effort: the driver may already be unloading.
                ControlService(service, SERVICE_CONTROL_STOP, &status);
            }
            if (service_created_) {
                DeleteService(service);
            }
            CloseServiceHandle(service);
        }
    }
    service_created_ = false;
    service_started_ = false;

    CloseServiceHandle(static_cast<SC_HANDLE>(scm_));
    scm_ = nullptr;
}

// ------------------------------------------------------------------- commands

namespace {

// Waits for an overlapped operation started on an overlapped handle to finish.
// `started_ok` is the BOOL the initiating call returned.
bool FinishOverlapped(HANDLE device, OVERLAPPED* ov, BOOL started_ok,
                      const char* what, DWORD* transferred, std::string& error) {
    if (started_ok == 0) {
        const DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
            error = std::string(what) + " failed: " + LastErrorText(err);
            return false;
        }
    }
    DWORD local = 0;
    DWORD* out = (transferred != nullptr) ? transferred : &local;
    if (GetOverlappedResult(device, ov, out, TRUE) == 0) {
        error = std::string(what) + " failed: " + LastErrorText(GetLastError());
        return false;
    }
    return true;
}

// RAII wrapper for an OVERLAPPED with its own auto-reset event. Each concurrent
// operation needs a distinct event; sharing one would let completions cross.
class Overlap {
public:
    Overlap() {
        std::memset(&ov_, 0, sizeof(ov_));
        ov_.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    ~Overlap() {
        if (ov_.hEvent != nullptr) {
            CloseHandle(ov_.hEvent);
        }
    }
    Overlap(const Overlap&) = delete;
    Overlap& operator=(const Overlap&) = delete;

    bool valid() const { return ov_.hEvent != nullptr; }
    OVERLAPPED* get() { return &ov_; }

private:
    OVERLAPPED ov_;
};

} // namespace

bool Driver::DeviceControl(uint32_t code, uint8_t* out, uint32_t out_len, std::string& error,
                           const uint8_t* input, uint32_t input_len) {
    if (device_ == nullptr) {
        error = "device not open";
        return false;
    }
    Overlap ov;
    if (!ov.valid()) {
        error = "CreateEvent failed: " + LastErrorText(GetLastError());
        return false;
    }
    HANDLE device = static_cast<HANDLE>(device_);
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(device, code, const_cast<uint8_t*>(input), input_len, out, out_len,
                                    &returned, ov.get());
    return FinishOverlapped(device, ov.get(), ok, "DeviceIoControl", nullptr, error);
}

bool Driver::GetVersion(uint8_t out[4], std::string& error) {
    return DeviceControl(kIoctlVersion, out, 4, error);
}

bool Driver::RequestShutdown(std::string& error) {
    return DeviceControl(kIoctlShutdown, nullptr, 0, error);
}

bool Driver::StartProcessMonitoring(std::string& error, bool via_write) {
    if (via_write) {
        const uint8_t buf[] = {static_cast<uint8_t>(CommandType::StartProcessMonitoring)};
        return SendCommand(buf, sizeof(buf), error);
    }
    return DeviceControl(kIoctlStartProcessMonitoring, nullptr, 0, error);
}

bool Driver::BuildAppPolicyCommand(const std::wstring& path, CommandType type,
                                   const uint8_t* fixed_header, size_t fixed_header_size,
                                   std::vector<uint8_t>& command, std::string& error) {
    command.clear();
    if (path.empty() || path.find(wchar_t{}) != std::wstring::npos) {
        error = "application path is empty or contains an embedded NUL";
        return false;
    }
    FWP_BYTE_BLOB* app_id = nullptr;
    const DWORD status = FwpmGetAppIdFromFileName0(path.c_str(), &app_id);
    if (status != ERROR_SUCCESS) {
        error = "FwpmGetAppIdFromFileName failed: " + LastErrorText(status);
        return false;
    }
    struct AppIdGuard {
        FWP_BYTE_BLOB* value;
        ~AppIdGuard() { FwpmFreeMemory0(reinterpret_cast<void**>(&value)); }
    } guard{app_id};
    constexpr uint32_t kMaxAppIdSize = 65534;
    if (app_id == nullptr || app_id->data == nullptr || app_id->size < 4 ||
        app_id->size > kMaxAppIdSize || (app_id->size & 1) != 0) {
        error = "FwpmGetAppIdFromFileName returned an invalid UTF-16 app ID";
        return false;
    }

    command.resize(1 + fixed_header_size + 4 + app_id->size);
    command[0] = static_cast<uint8_t>(type);
    if (fixed_header_size != 0) {
        std::memcpy(command.data() + 1, fixed_header, fixed_header_size);
    }
    const size_t size_offset = 1 + fixed_header_size;
    for (unsigned i = 0; i < 4; ++i) {
        command[size_offset + i] = static_cast<uint8_t>(app_id->size >> (i * 8));
    }
    std::memcpy(command.data() + size_offset + 4, app_id->data, app_id->size);
    return true;
}

bool Driver::BuildAppInterfaceCommand(const std::wstring& path, uint64_t luid,
                                      std::vector<uint8_t>& command, std::string& error) {
    uint8_t header[8] = {};
    for (unsigned i = 0; i < 8; ++i) {
        header[i] = static_cast<uint8_t>(luid >> (i * 8));
    }
    return BuildAppPolicyCommand(path, CommandType::SetAppInterface, header, sizeof(header),
                                 command, error);
}

bool Driver::BuildAppSourceV4Command(const std::wstring& path, const uint8_t source_ip[4],
                                     std::vector<uint8_t>& command, std::string& error) {
    if (source_ip == nullptr) {
        command.clear();
        error = "IPv4 source address is null";
        return false;
    }
    return BuildAppPolicyCommand(path, CommandType::SetAppSourceV4, source_ip, 4, command, error);
}

bool Driver::BuildAppSourceV6Command(const std::wstring& path, const uint8_t source_ip[16],
                                     std::vector<uint8_t>& command, std::string& error) {
    if (source_ip == nullptr) {
        command.clear();
        error = "IPv6 source address is null";
        return false;
    }
    return BuildAppPolicyCommand(path, CommandType::SetAppSourceV6, source_ip, 16, command, error);
}

bool Driver::SetAppInterface(const std::wstring& path, uint64_t luid, std::string& error,
                             bool via_write) {
    std::vector<uint8_t> command;
    if (!BuildAppInterfaceCommand(path, luid, command, error)) {
        return false;
    }
    if (via_write) {
        return SendCommand(command.data(), command.size(), error);
    }
    return DeviceControl(kIoctlSetAppInterface, nullptr, 0, error, command.data() + 1,
                         static_cast<uint32_t>(command.size() - 1));
}

bool Driver::SetAppSourceV4(const std::wstring& path, const uint8_t source_ip[4],
                            std::string& error, bool via_write) {
    std::vector<uint8_t> command;
    if (!BuildAppSourceV4Command(path, source_ip, command, error)) {
        return false;
    }
    if (via_write) {
        return SendCommand(command.data(), command.size(), error);
    }
    return DeviceControl(kIoctlSetAppSourceV4, nullptr, 0, error, command.data() + 1,
                         static_cast<uint32_t>(command.size() - 1));
}

bool Driver::SetAppSourceV6(const std::wstring& path, const uint8_t source_ip[16],
                            std::string& error, bool via_write) {
    std::vector<uint8_t> command;
    if (!BuildAppSourceV6Command(path, source_ip, command, error)) {
        return false;
    }
    if (via_write) {
        return SendCommand(command.data(), command.size(), error);
    }
    return DeviceControl(kIoctlSetAppSourceV6, nullptr, 0, error, command.data() + 1,
                         static_cast<uint32_t>(command.size() - 1));
}

bool Driver::SetAuthorizeOutboundUdpAtAle(bool enabled, std::string& error, bool via_write) {
    const uint8_t command[] = {static_cast<uint8_t>(CommandType::SetAuthorizeOutboundUdpAtAle),
                               static_cast<uint8_t>(enabled)};
    if (via_write) {
        return SendCommand(command, sizeof(command), error);
    }
    return DeviceControl(kIoctlSetAuthorizeOutboundUdpAtAle, nullptr, 0, error, command + 1, 1);
}

bool Driver::SetInboundUdpPidFallback(bool enabled, std::string& error, bool via_write) {
    const uint8_t command[] = {static_cast<uint8_t>(CommandType::SetInboundUdpPidFallback),
                               static_cast<uint8_t>(enabled)};
    if (via_write) {
        return SendCommand(command, sizeof(command), error);
    }
    return DeviceControl(kIoctlSetInboundUdpPidFallback, nullptr, 0, error, command + 1, 1);
}

bool Driver::AbortUdpFlowV4(const uint8_t local_ip[4], uint16_t local_port,
                            const uint8_t remote_ip[4], uint16_t remote_port,
                            std::string& error, bool via_write) {
    uint8_t command[1 + 12] = {static_cast<uint8_t>(CommandType::AbortUdpFlowV4)};
    std::memcpy(command + 1, local_ip, 4);
    command[5] = static_cast<uint8_t>(local_port);
    command[6] = static_cast<uint8_t>(local_port >> 8);
    std::memcpy(command + 7, remote_ip, 4);
    command[11] = static_cast<uint8_t>(remote_port);
    command[12] = static_cast<uint8_t>(remote_port >> 8);
    if (via_write) {
        return SendCommand(command, sizeof(command), error);
    }
    return DeviceControl(kIoctlAbortUdpFlowV4, nullptr, 0, error, command + 1, 12);
}

bool Driver::AbortUdpFlowV6(const uint8_t local_ip[16], uint16_t local_port,
                            const uint8_t remote_ip[16], uint16_t remote_port,
                            std::string& error, bool via_write) {
    uint8_t command[1 + 36] = {static_cast<uint8_t>(CommandType::AbortUdpFlowV6)};
    std::memcpy(command + 1, local_ip, 16);
    command[17] = static_cast<uint8_t>(local_port);
    command[18] = static_cast<uint8_t>(local_port >> 8);
    std::memcpy(command + 19, remote_ip, 16);
    command[35] = static_cast<uint8_t>(remote_port);
    command[36] = static_cast<uint8_t>(remote_port >> 8);
    if (via_write) {
        return SendCommand(command, sizeof(command), error);
    }
    return DeviceControl(kIoctlAbortUdpFlowV6, nullptr, 0, error, command + 1, 36);
}

bool Driver::SendCommand(const uint8_t* data, size_t len, std::string& error) {
    if (device_ == nullptr) {
        error = "device not open";
        return false;
    }
    // Writes come from both the polling thread and the Ctrl+C handler while the
    // reader thread sits blocked in the driver. Serialise them to preserve command
    // ordering; each buffer may contain one or more complete command records.
    std::lock_guard<std::mutex> guard(write_mutex_);

    Overlap ov;
    if (!ov.valid()) {
        error = "CreateEvent failed: " + LastErrorText(GetLastError());
        return false;
    }
    HANDLE device = static_cast<HANDLE>(device_);
    DWORD written = 0;
    const BOOL ok = WriteFile(device, data, static_cast<DWORD>(len), &written, ov.get());
    return FinishOverlapped(device, ov.get(), ok, "WriteFile", nullptr, error);
}

bool Driver::SendVerdict(uint64_t id, Verdict verdict, std::string& error) {
    // CommandType::Verdict followed by struct Verdict { u64 id; u8 verdict; }
    // packed, from protocol/src/command.rs:29.
    uint8_t buf[1 + 8 + 1] = {};
    buf[0] = static_cast<uint8_t>(CommandType::Verdict);
    for (int i = 0; i < 8; ++i) {
        buf[1 + i] = static_cast<uint8_t>((id >> (i * 8)) & 0xFF);
    }
    buf[9] = static_cast<uint8_t>(verdict);
    return SendCommand(buf, sizeof(buf), error);
}

bool Driver::RequestLogs(std::string& error) {
    const uint8_t buf[1] = {static_cast<uint8_t>(CommandType::GetLogs)};
    return SendCommand(buf, sizeof(buf), error);
}

bool Driver::RequestBandwidthStats(std::string& error) {
    const uint8_t buf[1] = {static_cast<uint8_t>(CommandType::GetBandwidthStats)};
    return SendCommand(buf, sizeof(buf), error);
}

bool Driver::RequestMemoryStats(std::string& error) {
    const uint8_t buf[1] = {static_cast<uint8_t>(CommandType::PrintMemoryStats)};
    return SendCommand(buf, sizeof(buf), error);
}

bool Driver::RequestCleanEndedConnections(std::string& error) {
    const uint8_t buf[1] = {static_cast<uint8_t>(CommandType::CleanEndedConnections)};
    return SendCommand(buf, sizeof(buf), error);
}

bool Driver::RequestClearCache(std::string& error) {
    const uint8_t buf[1] = {static_cast<uint8_t>(CommandType::ClearCache)};
    return SendCommand(buf, sizeof(buf), error);
}

void Driver::Stop() {
    // Wake Run() and ReaderLoop first. The shutdown IOCTL below releases the
    // driver's pending read; the event also bounds the reader with CancelIoEx if
    // the IOCTL cannot be completed.
    if (stop_event_ != nullptr) {
        SetEvent(static_cast<HANDLE>(stop_event_));
    }

    if (device_ == nullptr) {
        return;
    }

    bool expected = false;
    if (!shutdown_requested_.compare_exchange_strong(
            expected, true, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return;
    }

    std::string ignored;
    RequestShutdown(ignored);
}

// -------------------------------------------------------------------- parsing

size_t Driver::Dispatch(const Handlers& handlers) {
    size_t offset = 0;

    for (;;) {
        const size_t available = buffer_.size() - offset;
        if (available < kRecordHeaderSize) {
            break;
        }

        const uint8_t* rec = buffer_.data() + offset;
        const uint32_t size = ReadU32(rec + 1);
        const size_t n = static_cast<size_t>(size);

        if (n > available - kRecordHeaderSize) {
            break; // partial record, wait for more data
        }

        const size_t record_size = kRecordHeaderSize + n;
        const auto type = static_cast<InfoType>(rec[0]);
        const uint8_t* p = rec + kRecordHeaderSize;

        switch (type) {
            case InfoType::LogLine: {
                // log_line() writes severity as the first payload byte
                // (info.rs:313), then log_internal! appends "file:line message".
                if (n < 1) {
                    if (handlers.on_warning) handlers.on_warning("LogLine record too short");
                    break;
                }
                LogLine line;
                line.severity = static_cast<Severity>(p[0]);
                line.message.assign(reinterpret_cast<const char*>(p + 1), n - 1);
                if (handlers.on_log) handlers.on_log(line);
                break;
            }

            case InfoType::ConnectionIpv4:
            case InfoType::ConnectionIpv6: {
                const bool v6 = (type == InfoType::ConnectionIpv6);
                const size_t addr_len = v6 ? 16 : 4;
                // id(8) pid(8) tid(8) compartment(4) condition_flags(4) interface(4) subinterface(4)
                // dir(1) proto(1) local_ip remote_ip lport(2) rport(2) layer(1) payload_len(4)
                const size_t fixed = 8 + 8 + 8 + 4 + 4 + 4 + 4 + 1 + 1 + addr_len * 2 + 2 + 2 + 1 + 4;
                if (n < fixed) {
                    if (handlers.on_warning) handlers.on_warning("Connection record too short");
                    break;
                }
                Connection c;
                c.ipv6 = v6;
                size_t o = 0;
                c.id = ReadU64(p + o);          o += 8;
                c.process_id = ReadU64(p + o);  o += 8;
                c.tid = ReadU64(p + o);         o += 8;
                c.compartment_id = ReadU32(p + o);      o += 4;
                c.condition_flags = ReadU32(p + o);     o += 4;
                c.interface_index = ReadU32(p + o);     o += 4;
                c.sub_interface_index = ReadU32(p + o); o += 4;
                c.direction = p[o];             o += 1;
                c.protocol = p[o];              o += 1;
                std::memcpy(c.local_ip, p + o, addr_len);  o += addr_len;
                std::memcpy(c.remote_ip, p + o, addr_len); o += addr_len;
                c.local_port = ReadU16(p + o);  o += 2;
                c.remote_port = ReadU16(p + o); o += 2;
                c.payload_layer = p[o];         o += 1;
                c.payload_size = ReadU32(p + o); o += 4;

                // The payload follows the size field. Copy only what the record
                // actually contains: payload_size is what the driver captured, and
                // trusting it as a length would read past the record if the two
                // ever disagree.
                if (o < n) {
                    const size_t in_record = n - o;
                    const size_t take = (c.payload_size < in_record) ? c.payload_size
                                                                     : in_record;
                    c.payload.assign(p + o, p + o + take);
                    if (take < c.payload_size && handlers.on_warning) {
                        handlers.on_warning("Connection payload truncated: record holds "
                                            + std::to_string(in_record) + " of "
                                            + std::to_string(c.payload_size) + " bytes");
                    }
                }
                if (handlers.on_connection) handlers.on_connection(c);
                break;
            }

            case InfoType::ConnectionEndEventV4:
            case InfoType::ConnectionEndEventV6: {
                const bool v6 = (type == InfoType::ConnectionEndEventV6);
                const size_t addr_len = v6 ? 16 : 4;
                const size_t fixed = 8 + 1 + 1 + addr_len * 2 + 2 + 2;
                if (n < fixed) {
                    if (handlers.on_warning) handlers.on_warning("ConnectionEnd record too short");
                    break;
                }
                ConnectionEnd e;
                e.ipv6 = v6;
                size_t o = 0;
                e.process_id = ReadU64(p + o);  o += 8;
                e.direction = p[o];             o += 1;
                e.protocol = p[o];              o += 1;
                std::memcpy(e.local_ip, p + o, addr_len);  o += addr_len;
                std::memcpy(e.remote_ip, p + o, addr_len); o += addr_len;
                e.local_port = ReadU16(p + o);  o += 2;
                e.remote_port = ReadU16(p + o);
                if (handlers.on_connection_end) handlers.on_connection_end(e);
                break;
            }

            case InfoType::BandwidthStatsV4:
            case InfoType::BandwidthStatsV6: {
                const bool v6 = (type == InfoType::BandwidthStatsV6);
                const size_t addr_len = v6 ? 16 : 4;
                const size_t entry_size = addr_len * 2 + 2 + 2 + 8 + 8;
                if (n < 5) {
                    if (handlers.on_warning) handlers.on_warning("Bandwidth record too short");
                    break;
                }
                BandwidthStats stats;
                stats.protocol = p[0];
                const uint32_t count = ReadU32(p + 1);
                if (n < 5 + entry_size * static_cast<size_t>(count)) {
                    if (handlers.on_warning) {
                        handlers.on_warning("Bandwidth record truncated: count exceeds payload");
                    }
                    break;
                }
                stats.entries.reserve(count);
                size_t o = 5;
                for (uint32_t i = 0; i < count; ++i) {
                    BandwidthEntry e;
                    e.ipv6 = v6;
                    std::memcpy(e.local_ip, p + o, addr_len);  o += addr_len;
                    e.local_port = ReadU16(p + o);  o += 2;
                    std::memcpy(e.remote_ip, p + o, addr_len); o += addr_len;
                    e.remote_port = ReadU16(p + o); o += 2;
                    e.transmitted_bytes = ReadU64(p + o); o += 8;
                    e.received_bytes = ReadU64(p + o);    o += 8;
                    stats.entries.push_back(e);
                }
                if (handlers.on_bandwidth) handlers.on_bandwidth(stats);
                break;
            }

            case InfoType::ProcessCreated: {
                // A process-created frame is a consecutive packed sequence of
                // { u64 pid, u64 parent_pid }, with no count or snapshot marker.
                // Reject a malformed whole frame before decoding any entry, then
                // consume it so a following valid frame remains aligned.
                constexpr size_t kEntrySize = 16;
                if (n % kEntrySize != 0) {
                    if (handlers.on_warning) {
                        handlers.on_warning("ProcessCreated record size is not a multiple of 16");
                    }
                    break;
                }
                std::vector<ProcessCreated> created;
                created.reserve(n / kEntrySize);
                for (size_t o = 0; o < n; o += kEntrySize) {
                    ProcessCreated entry;
                    entry.pid = ReadU64(p + o);
                    entry.parent_pid = ReadU64(p + o + 8);
                    created.push_back(entry);
                }
                if (handlers.on_process_created) handlers.on_process_created(created);
                break;
            }

            case InfoType::ProcessTerminated: {
                // A process-terminated frame is a consecutive packed sequence
                // of u64 PIDs, again with no count field.
                constexpr size_t kEntrySize = 8;
                if (n % kEntrySize != 0) {
                    if (handlers.on_warning) {
                        handlers.on_warning("ProcessTerminated record size is not a multiple of 8");
                    }
                    break;
                }
                std::vector<ProcessTerminated> terminated;
                terminated.reserve(n / kEntrySize);
                for (size_t o = 0; o < n; o += kEntrySize) {
                    ProcessTerminated entry;
                    entry.pid = ReadU64(p + o);
                    terminated.push_back(entry);
                }
                if (handlers.on_process_terminated) handlers.on_process_terminated(terminated);
                break;
            }

            default: {
                if (handlers.on_warning) {
                    char msg[96] = {};
                    std::snprintf(msg, sizeof(msg),
                                  "unknown InfoType %u, skipping %u bytes",
                                  static_cast<unsigned>(rec[0]), size);
                    handlers.on_warning(msg);
                }
                break;
            }
        }

        offset += record_size;
    }

    return offset;
}

void Driver::ReaderLoop(const Handlers& handlers) {
    // The driver packs as many records as fit into each read (device.rs:121),
    // and splits a record across reads when the buffer fills, saving the
    // remainder (device.rs:83). So partial records must be accumulated.
    std::vector<uint8_t> chunk(64 * 1024);
    HANDLE device = static_cast<HANDLE>(device_);
    HANDLE stop_event = static_cast<HANDLE>(stop_event_);

    while (WaitForSingleObject(stop_event, 0) != WAIT_OBJECT_0) {
        Overlap ov;
        if (!ov.valid()) {
            if (handlers.on_warning) {
                handlers.on_warning("CreateEvent failed: " + LastErrorText(GetLastError()));
            }
            break;
        }

        DWORD read = 0;
        BOOL ok = ReadFile(device, chunk.data(), static_cast<DWORD>(chunk.size()),
                           &read, ov.get());

        if (ok == 0) {
            const DWORD err = GetLastError();
            // ERROR_HANDLE_EOF is the normal end of a run: the shutdown
            // IOCTL runs down the driver's event queue and completes the
            // blocked read as EOF. A handle cleanup reports
            // ERROR_OPERATION_ABORTED and is handled below as another normal
            // stop path.
            if (err == ERROR_OPERATION_ABORTED || err == ERROR_INVALID_HANDLE ||
                err == ERROR_HANDLE_EOF) {
                break;
            }
            if (err != ERROR_IO_PENDING) {
                if (handlers.on_warning) {
                    handlers.on_warning("ReadFile failed: " + LastErrorText(err));
                }
                break;
            }

            // Pending: wait for completion or for Stop(). Stop() sends the
            // shutdown IOCTL, while handle cleanup can complete the read as
            // ERROR_OPERATION_ABORTED. Both paths signal the OVERLAPPED event.
            HANDLE waits[2] = {ov.get()->hEvent, stop_event};
            const DWORD result = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (result == WAIT_OBJECT_0 + 1) {
                // Stop requested. Give the driver a moment to complete the read
                // it is about to release, then reap it so the OVERLAPPED and
                // buffer (this stack frame) are no longer referenced.
                if (WaitForSingleObject(ov.get()->hEvent, 2000) != WAIT_OBJECT_0) {
                    CancelIoEx(device, ov.get());
                }
                DWORD ignored = 0;
                GetOverlappedResult(device, ov.get(), &ignored, TRUE);
                break;
            }
            if (result != WAIT_OBJECT_0) {
                if (handlers.on_warning) {
                    handlers.on_warning("wait failed: " + LastErrorText(GetLastError()));
                }
                break;
            }

            if (GetOverlappedResult(device, ov.get(), &read, TRUE) == 0) {
                const DWORD err2 = GetLastError();
                if (err2 == ERROR_OPERATION_ABORTED || err2 == ERROR_INVALID_HANDLE ||
                    err2 == ERROR_HANDLE_EOF) {
                    break;
                }
                if (handlers.on_warning) {
                    handlers.on_warning("GetOverlappedResult failed: " + LastErrorText(err2));
                }
                break;
            }
        }

        if (read == 0) {
            // EOF: the driver ran down the event queue (for example after Stop()
            // issues the shutdown IOCTL). Cleanup cancellation normally takes the
            // error path above instead.
            break;
        }

        buffer_.insert(buffer_.end(), chunk.begin(), chunk.begin() + read);
        const size_t consumed = Dispatch(handlers);
        if (consumed > 0) {
            buffer_.erase(buffer_.begin(), buffer_.begin() + consumed);
        }
    }
}

void Driver::Run(const Handlers& handlers, unsigned poll_interval_ms) {
    HANDLE stop_event = static_cast<HANDLE>(stop_event_);

    // Reads must live on their own thread: they block inside the driver, while
    // Stop() and the polling cadence continue independently on this thread.
    std::thread reader([this, &handlers]() {
        const auto fail = [&](const char* message) {
            try {
                if (handlers.on_warning) {
                    handlers.on_warning(message);
                }
            } catch (...) {
                // Reporting may allocate too; stopping must still happen.
            }
            try {
                Stop();
            } catch (...) {
                // Stop already signalled its event before issuing the IOCTL.
            }
        };
        try {
            ReaderLoop(handlers);
        } catch (const std::exception& error) {
            fail(error.what());
        } catch (...) {
            fail("reader failed with an unknown exception");
        }
    });

    // Poll immediately, then on a fixed cadence. WaitForSingleObject on the
    // stop event doubles as the sleep, so Stop() cuts the wait short.
    for (;;) {
        if (handlers.on_poll) {
            handlers.on_poll();
        }
        if (WaitForSingleObject(stop_event, poll_interval_ms) == WAIT_OBJECT_0) {
            break;
        }
    }

    reader.join();
}

} // namespace pmkext
