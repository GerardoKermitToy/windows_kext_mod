// Client library for the Portmaster kernel extension (windows_kext driver).
//
// Wire format is defined by windows_kext/protocol/src/info.rs and
// windows_kext/protocol/src/command.rs. Every field is little-endian.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace pmkext {

// InfoType, from protocol/src/info.rs:5
enum class InfoType : uint8_t {
    LogLine              = 0,
    // Values 1 and 2 are reserved for the legacy connection format.
    ConnectionIpv4       = 7,
    ConnectionIpv6       = 8,
    ConnectionEndEventV4 = 3,
    ConnectionEndEventV6 = 4,
    BandwidthStatsV4     = 5,
    BandwidthStatsV6     = 6,
    // Process batches are emitted only after StartProcessMonitoring is requested. Their payloads
    // contain packed entries without a count field; the enclosing record size
    // determines the batch length.
    ProcessCreated       = 9,
    ProcessTerminated    = 10,
};

// CommandType, from protocol/src/command.rs:9
enum class CommandType : uint8_t {
    Shutdown              = 0,
    Verdict               = 1,
    UpdateV4              = 2,
    UpdateV6              = 3,
    ClearCache            = 4,
    GetLogs               = 5,
    GetBandwidthStats     = 6,
    PrintMemoryStats      = 7,
    CleanEndedConnections = 8,
    StartProcessMonitoring = 9,
    SetAppInterface       = 10,
    SetAuthorizeOutboundUdpAtAle = 11,
    SetInboundUdpPidFallback = 12,
    AbortUdpFlowV4        = 13,
    AbortUdpFlowV6        = 14,
    SetAppSourceV4        = 15,
    SetAppSourceV6        = 16,
};

// Verdict, from driver/src/connection.rs:22
enum class Verdict : uint8_t {
    Undecided           = 0,
    Undeterminable      = 1,
    Accept              = 2,
    PermanentAccept     = 3,
    Block               = 4,
    PermanentBlock      = 5,
    Drop                = 6,
    PermanentDrop       = 7,
    // Values 8, 9 and 11 are reserved and must not be reused.
    Failed              = 10,
};

// Severity, from protocol/src/info.rs:288
enum class Severity : uint8_t {
    Trace    = 1,
    Debug    = 2,
    Info     = 3,
    Warning  = 4,
    Error    = 5,
    Critical = 6,
    Disabled = 7,
};

const char* ToString(Verdict v);
const char* ToString(Severity s);
const char* ToString(InfoType t);
// payload_layer: 4 = transport (ALE), 3 = network. id_cache.rs:99
const char* PayloadLayerToString(uint8_t layer);
const char* ProtocolToString(uint8_t proto);
const char* DirectionToString(uint8_t dir);

std::string FormatIpv4(const uint8_t ip[4]);
std::string FormatIpv6(const uint8_t ip[16]);
bool NormalizeIpAddress(const std::wstring& literal, std::string& normalized);

// ---------------------------------------------------------------- event types

struct Connection {
    bool     ipv6 = false;
    uint64_t id = 0;
    uint64_t process_id = 0;
    uint64_t tid = 0;
    uint32_t compartment_id = 0;
    uint32_t condition_flags = 0; // Raw FWP_CONDITION_FLAG_* mask for this indication.
    uint32_t interface_index = 0;
    uint32_t sub_interface_index = 0;
    uint8_t  direction = 0;
    uint8_t  protocol = 0;
    uint8_t  local_ip[16] = {};
    uint8_t  remote_ip[16] = {};
    uint16_t local_port = 0;
    uint16_t remote_port = 0;
    uint8_t  payload_layer = 0;
    // Size the driver reported. This is the length of the captured packet, which
    // can exceed `payload.size()` when the record was truncated in transit, so the
    // two are kept separate rather than collapsed into one field.
    uint32_t payload_size = 0;
    // Raw packet bytes, as many as actually arrived in the record.
    std::vector<uint8_t> payload;

    std::string LocalIpString() const;
    std::string RemoteIpString() const;
    // Payload as one unbroken lowercase hex string, no separators.
    std::string PayloadHexString() const;
};

struct ConnectionEnd {
    bool     ipv6 = false;
    uint64_t process_id = 0;
    uint8_t  direction = 0;
    uint8_t  protocol = 0;
    uint8_t  local_ip[16] = {};
    uint8_t  remote_ip[16] = {};
    uint16_t local_port = 0;
    uint16_t remote_port = 0;

    std::string LocalIpString() const;
    std::string RemoteIpString() const;
};

struct LogLine {
    Severity    severity = Severity::Trace;
    std::string message;
};

struct BandwidthEntry {
    bool     ipv6 = false;
    uint8_t  local_ip[16] = {};
    uint16_t local_port = 0;
    uint8_t  remote_ip[16] = {};
    uint16_t remote_port = 0;
    uint64_t transmitted_bytes = 0;
    uint64_t received_bytes = 0;

    std::string LocalIpString() const;
    std::string RemoteIpString() const;
};

struct BandwidthStats {
    uint8_t                     protocol = 0;
    std::vector<BandwidthEntry> entries;
};

// ProcessCreated payload entries are packed as { pid: u64 LE, parent_pid: u64 LE }.
// A ProcessCreated record can be an initial snapshot or an incremental update; both
// use the same upsert-shaped message without a snapshot marker.
struct ProcessCreated {
    uint64_t pid = 0;
    uint64_t parent_pid = 0;
};

// ProcessTerminated payload entries are packed as { pid: u64 LE }.
struct ProcessTerminated {
    uint64_t pid = 0;
};

// Callbacks invoked from Run(). All are optional.
struct Handlers {
    std::function<void(const Connection&)>     on_connection;
    std::function<void(const ConnectionEnd&)>  on_connection_end;
    std::function<void(const LogLine&)>        on_log;
    std::function<void(const BandwidthStats&)> on_bandwidth;
    // Process records are delivered in the batches carried by one wire frame.
    // Empty batches are valid and are delivered as empty vectors.
    std::function<void(const std::vector<ProcessCreated>&)> on_process_created;
    std::function<void(const std::vector<ProcessTerminated>&)> on_process_terminated;
    // Reports a protocol desync or an unknown InfoType.
    std::function<void(const std::string&)>    on_warning;
    // Fires every poll_interval_ms from Run()'s own thread, independently of
    // event traffic. Use it to request logs and bandwidth stats.
    std::function<void()>                      on_poll;
};

// Manages the driver service lifetime and the device handle.
//
// Requires Administrator: the device ACL is SDDL_DEVOBJ_SYS_ALL_ADM_ALL
// (c_helper/helper.c:49), and installing a service needs SC_MANAGER_CREATE_SERVICE.
class Driver {
public:
    // service_name is used both as the SCM service name and to derive the
    // device path \\.\<service_name>, matching the driver's own naming
    // (wdk/src/interface.rs:37 builds \Device\PortmasterKext).
    explicit Driver(std::wstring service_name = L"PortmasterKext");
    ~Driver();

    Driver(const Driver&) = delete;
    Driver& operator=(const Driver&) = delete;

    // Installs a new demand-start kernel service and starts it. Fails if a
    // PortmasterKext service already exists instead of taking ownership of an
    // independently managed driver instance. sys_path must be absolute.
    // Writes the inbound UDP cache-miss PID fallback setting before driver startup.
    bool Install(const std::wstring& sys_path, std::string& error,
                 bool inbound_udp_pid_fallback = true);

    // Opens the device directly with FILE_FLAG_OVERLAPPED. No named-pipe or
    // RPC server is started; all events are delivered to local handlers.
    //
    // Overlapped is mandatory, and not for asynchrony. Windows serialises I/O
    // on a handle opened WITHOUT that flag: the file object is marked
    // FO_SYNCHRONOUS_IO and the I/O manager holds its lock for the duration of
    // each request. Because a read on this device blocks in the driver for as
    // long as no event is queued, that lock is held indefinitely, and every
    // WriteFile or DeviceIoControl request from another thread waits behind it.
    // The shutdown IOCTL needed to stop would then also be delayed.
    //
    // With FILE_FLAG_OVERLAPPED there is no such serialisation, so commands
    // reach the driver while a read is still blocked. Every operation must then
    // supply an OVERLAPPED; passing nullptr fails with ERROR_INVALID_PARAMETER.
    // This mirrors the Go client (interception/windowskext/kext.go:330).
    bool Open(std::string& error);

    // Reads events until Stop() is called, dispatching to handlers.
    //
    // Reads run on a dedicated thread. The driver's read dispatch uses a short
    // bounded wait and observes IRP_MJ_CLEANUP cancellation, so closing the
    // handle releases a blocked read before this thread is joined.
    //
    // on_poll fires on a fixed cadence from Run()'s thread, independently of
    // event traffic. Other handlers are always invoked from the reader thread
    // after a complete wire record has been accumulated.
    void Run(const Handlers& handlers, unsigned poll_interval_ms = 1000);

    // Signals Run() to return, then issues IOCTL_SHUTDOWN_REQUEST so the driver
    // releases its blocked reader and pending packets. Safe to call repeatedly or
    // from a Ctrl+C handler; the shutdown IOCTL is submitted at most once.
    void Stop();

    // IOCTL_VERSION: returns the 4-byte driver version.
    bool GetVersion(uint8_t out[4], std::string& error);
    // IOCTL_SHUTDOWN_REQUEST: asks the driver to release pending packets.
    bool RequestShutdown(std::string& error);

    // Explicitly starts process collection and sends a full inventory, then live
    // events. Repeating restarts collection from scratch without discarding unread
    // records. Open() alone never starts it. By default uses IOCTL 0x9c40e00c;
    // via_write selects the equivalent one-byte WriteFile command (9).
    bool StartProcessMonitoring(std::string& error, bool via_write = false);

    // Selects an interface for new IPv4/IPv6 connections from every instance of
    // the executable at path (a fully qualified Unicode filename). The client
    // uses FwpmGetAppIdFromFileName0; the driver matches FWPM_CONDITION_ALE_APP_ID.
    // LUID 0 removes the policy. Policies also end on handle cleanup/shutdown,
    // not on process exit. Requires the Windows 11 kernel connection-policy API.
    // IOCTL 0x9c40e010 by default; via_write selects command 10.
    bool SetAppInterface(const std::wstring& path, uint64_t luid, std::string& error,
                         bool via_write = false);

    // Selects a local source address for new IPv4 connections from every instance
    // of the executable at path. source_ip is four raw network-order bytes; an
    // all-zero address removes only the IPv4 source assignment. Every source
    // command also removes an interface assignment, while an interface command
    // removes both source-family assignments. IPv4 and IPv6 source assignments
    // otherwise coexist. IOCTL 0x9c40e024 by default; via_write selects command 15.
    // A null source_ip is rejected without dereferencing it.
    bool SetAppSourceV4(const std::wstring& path, const uint8_t source_ip[4],
                        std::string& error, bool via_write = false);

    // As SetAppSourceV4 for a 16-byte IPv6 source address. An all-zero address
    // removes only the IPv6 source assignment. IOCTL 0x9c40e028 by default;
    // via_write selects command 16. A null source_ip is rejected.
    bool SetAppSourceV6(const std::wstring& path, const uint8_t source_ip[16],
                        std::string& error, bool via_write = false);

    // Runtime UDP settings. Both take exactly one byte (0/1); via_write selects
    // the equivalent two-byte command instead of METHOD_BUFFERED IOCTL.
    // Global until driver unload or another setter; does not update the registry,
    // clear cached verdicts, or reauthorize existing connections.
    // Experimental ALE mode (default false) is not compatible with Registered I/O.
    // IOCTL 0x9c40e014 / WriteFile command 11.
    bool SetAuthorizeOutboundUdpAtAle(bool enabled, std::string& error, bool via_write = false);
    // IOCTL 0x9c40e018 / WriteFile command 12. Initial value comes from the registry.
    bool SetInboundUdpPidFallback(bool enabled, std::string& error, bool via_write = false);

    // Best-effort UDP flow termination by exact local/remote tuple. The driver
    // always completes these IOCTLs successfully, even when no active flow is
    // found or WFP has already ended it. Neither form returns a flow ID or an
    // output payload to user space. Ports are host-order uint16 values; addresses
    // are the raw network-order bytes used by the wire protocol.
    // IOCTL 0x9c40e01c / WriteFile command 13.
    bool AbortUdpFlowV4(const uint8_t local_ip[4], uint16_t local_port,
                        const uint8_t remote_ip[4], uint16_t remote_port,
                        std::string& error, bool via_write = false);
    // IOCTL 0x9c40e020 / WriteFile command 14.
    bool AbortUdpFlowV6(const uint8_t local_ip[16], uint16_t local_port,
                        const uint8_t remote_ip[16], uint16_t remote_port,
                        std::string& error, bool via_write = false);

    // Commands written to the device (protocol/src/command.rs).
    bool SendVerdict(uint64_t id, Verdict verdict, std::string& error);
    bool RequestLogs(std::string& error);
    bool RequestBandwidthStats(std::string& error);
    bool RequestMemoryStats(std::string& error);
    bool RequestCleanEndedConnections(std::string& error);
    bool RequestClearCache(std::string& error);

    // Closes the device handle. Stops the service only if this instance started
    // it, and deletes the service only if this instance created it.
    void Cleanup();

private:
    friend struct DriverTestAccess;

    static bool BuildAppPolicyCommand(const std::wstring& path, CommandType type,
                                      const uint8_t* fixed_header, size_t fixed_header_size,
                                      std::vector<uint8_t>& command, std::string& error);
    // Kept as a narrow wrapper for existing callers and offline wire tests.
    static bool BuildAppInterfaceCommand(const std::wstring& path, uint64_t luid,
                                         std::vector<uint8_t>& command, std::string& error);
    static bool BuildAppSourceV4Command(const std::wstring& path, const uint8_t source_ip[4],
                                        std::vector<uint8_t>& command, std::string& error);
    static bool BuildAppSourceV6Command(const std::wstring& path, const uint8_t source_ip[16],
                                        std::vector<uint8_t>& command, std::string& error);
    bool SendCommand(const uint8_t* data, size_t len, std::string& error);
    bool DeviceControl(uint32_t code, uint8_t* out, uint32_t out_len, std::string& error,
                       const uint8_t* input = nullptr, uint32_t input_len = 0);
    // Consumes whole records from buffer_, returns bytes consumed.
    size_t Dispatch(const Handlers& handlers);
    void ReaderLoop(const Handlers& handlers);

    std::wstring         service_name_;
    std::atomic<bool>    shutdown_requested_{false};
    void*                device_ = nullptr;   // HANDLE
    void*                scm_ = nullptr;      // SC_HANDLE
    void*                stop_event_ = nullptr;  // HANDLE, signals Stop()
    bool                 service_created_ = false;
    bool                 service_started_ = false;
    std::vector<uint8_t> buffer_;             // accumulates partial records
    // Serialises writes: the reader thread is blocked inside the driver's read
    // dispatch while the polling thread issues commands on the same handle.
    std::mutex           write_mutex_;
};

} // namespace pmkext
