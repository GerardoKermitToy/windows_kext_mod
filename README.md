**English** | [Русский](README.ru.md)

# Modified Portmaster Windows Kernel Extension

This repository contains a modified version of the original Portmaster Windows Kernel Extension. **API version 3 is not API-compatible with the original Portmaster Windows Kernel Extension.** The driver and its user-mode client must both support the version 3 connection-event format described below.

The modified driver is implemented in Rust as a `no_std` KMDF non-PnP Windows network driver. It registers Windows Filtering Platform (WFP) callouts, intercepts IPv4 and IPv6 traffic, delegates packet decisions to a user-mode process, caches verdicts, blocks or permits traffic, and collects TCP/UDP bandwidth statistics.

## API version and compatibility

The current API version is **3.0.0.13**, stored as `[3, 0, 0, 13]` in [windows_kext/kextinterface/version.txt](windows_kext/kextinterface/version.txt) and returned as four raw bytes by `IOCTL_VERSION`.

This is a **breaking API change**, not a drop-in replacement for the original driver or clients using the legacy connection-event layout:

- `ConnectionIpv4` now uses `info_type = 7`, and `ConnectionIpv6` uses `info_type = 8`. Values `1` and `2` remain reserved for the legacy format; the version 3 driver does not emit that format.
- Both connection events include `tid: u64`, `compartment_id: u32`, `condition_flags: u32`, `interface_index: u32`, and `sub_interface_index: u32` immediately after `process_id`. Their fixed payload sizes are now 59 bytes for IPv4 and 83 bytes for IPv6.
- The former `IOCTL_GET_THREAD_ID` (`0x9C40E008`) and C++ `Driver::GetThreadId` method have been removed. Read `Connection::tid` directly from the decoded event; no per-request IOCTL lookup is needed.
- Device paths, five-byte event framing, the layouts of commands `0–8`, and log, connection-end, and bandwidth event formats are retained. Commands `9–16`, process events `9`/`10`, and the IOCTLs below extend the API. Verdict values `8`, `9`, and `11` are reserved and rejected; traffic redirection is not supported. These retained parts do **not** make the complete API compatible with the original implementation.

Update the driver and client together. Clients must check `IOCTL_VERSION` and support the corresponding event IDs and layouts before processing traffic. A legacy client may reject or ignore the new decision requests and leave retained packets without verdicts. Unless stated otherwise, references to "the driver" below mean this modified version 3 implementation.

The connection layout includes `condition_flags` immediately after `compartment_id`; it is not compatible with earlier version 3 builds that omitted this field. Event IDs remain `7`/`8`, so driver and client must use the same layout; `IOCTL_VERSION` alone does not distinguish those earlier builds.

The driver and its user-mode controller operate as one system:

- `windows_kext/driver` — the driver and WFP callout handlers;
- `windows_kext/protocol` — the source of truth for the binary protocol;
- `windows_kext/wdk` and `windows_kext/c_helper` — wrappers around WDK, KMDF, WFP, and NDIS;
- `windows_kext/kextinterface` — legacy Go protocol reference and the shared driver-version file; its Go connection-event decoder has not been migrated to API version 3;
- `kext_client` — the C++ client library and `kext_monitor`, updated for API version 3.

The packet path through WFP is described in detail in [windows_kext/PacketFlow.md](windows_kext/PacketFlow.md). This document defines the complete external driver API: the control device, `ReadFile`/`WriteFile`, IOCTLs, commands, events, and enumeration values. Internal Rust functions are not part of the driver API.

## Key properties

The driver creates 16 WFP callouts:

- ALE authorization for outbound and inbound TCP/UDP connections over IPv4 and IPv6;
- ALE endpoint closure callouts for connection lifetime tracking;
- ALE flow-established callouts for PID attribution and flow lifetime tracking;
- stream and datagram callouts for TCP/UDP bandwidth statistics;
- inbound and outbound IP packet callouts for IPv4 and IPv6.

A new packet without a permanent cached decision is blocked and retained until the user-mode process responds. User mode receives a `ConnectionIpv4` or `ConnectionIpv6` event with a unique request ID and responds with a `Verdict` command. An accepted packet clone is then returned to the network stack asynchronously through a WFP injection API.

`Permanent*` in a verdict name means that the decision remains cached for the lifetime of that specific connection-cache instance. It does not create a global firewall rule. A new connection that reuses the same five-tuple after the old connection ends must receive a new decision.

## Registry settings

The driver supports an optional `REG_DWORD` value under:

```text
HKLM\SYSTEM\CurrentControlSet\Services\PortmasterKext\Parameters
```

Only a DWORD value of exactly `1` enables the option. A missing value, a different registry type, malformed data, or any other DWORD value leaves it disabled. The option is read **once in `DriverEntry`, before WFP filtering starts**. The driver does not monitor registry changes; a change takes effect only after unloading and reloading the driver, not after reopening the device or clearing the cache.

| Value name | Driver default when absent |
|---|---:|
| `EnableInboundUdpCacheMissPidFallback` | `0` (disabled) |

The registry initializes the PID-fallback setting at driver load. `SetInboundUdpPidFallback` (command `12` / IOCTL `0x9C40E018`) can override its in-memory value without reloading; that runtime setter does not modify the registry.

### `EnableInboundUdpCacheMissPidFallback`

With this option enabled, an inbound IPv4 or IPv6 UDP packet that misses the normal connection-cache lookup can borrow a PID from the first active UDP entry matching `(local_ip, local_port, remote_ip)` in the same IP family. The donor's `remote_port` is ignored. If several entries match, the first active match is used; this is heuristic PID attribution, not proof of the packet's socket owner.

If no match exists, or the selected PID is `0` or `4`, the packet proceeds to native `ALE_AUTH_RECV_ACCEPT` authorization. Disabling the option preserves this ALE path for inbound UDP cache misses. Exact cache hits are unchanged.

A successful fallback creates a separate inbound cache entry for the packet's **exact five-tuple**, with the borrowed PID, TID `0`, and its own initially `Undecided` policy and connection-instance ID. It does not copy the donor's verdict or lifetime, and it does not overwrite an exact entry registered concurrently. The user-mode decision request contains network-layer bytes (`payload_layer = 3`); a `PermanentAccept` or another permanent verdict is cached for this new exact instance, so later packets with the same tuple can reuse it in either direction.

Until associated with a native UDP endpoint, the heuristic entry is eligible for expiration after 60 seconds of inactivity during `CleanEndedConnections`. Once native lifecycle tracking is attached, endpoint closure governs its lifetime instead.

See [windows_kext/INBOUND_UDP_PID_FALLBACK.md](windows_kext/INBOUND_UDP_PID_FALLBACK.md) for matching and cache-lifecycle details.

Ports `53`, `717`, and `719` use ordinary exact-tuple connection lookup and policy
handling. There are no port-based bypasses or address/port rewriting.

## Device access

| Property | Value |
|---|---|
| NT device name | `\Device\PortmasterKext` |
| Win32 path | `\\.\PortmasterKext` |
| Control-device type | `FILE_DEVICE_NETWORK` |
| I/O mode | Buffered I/O |
| Required access | `GENERIC_READ | GENERIC_WRITE` |
| Share mode | `0` |
| ACL | Full access for `SYSTEM` and Administrators only |
| Concurrent clients | One open file object |

A second concurrent `CreateFile` request fails with `STATUS_SHARING_VIOLATION`. The driver records the PID that owns the handle and uses it when applying policy to Portmaster's own traffic.

For full-duplex communication, open the handle with `FILE_FLAG_OVERLAPPED`. Without this flag, a waiting `ReadFile` serializes I/O on the file object and can prevent another thread from executing `WriteFile` or `DeviceIoControl`. Every operation on an overlapped handle must use its own `OVERLAPPED` structure. A client should also serialize writes when commands may be sent by multiple threads.

Example:

```cpp
HANDLE device = CreateFileW(
    L"\\\\.\\PortmasterKext",
    GENERIC_READ | GENERIC_WRITE,
    0,
    nullptr,
    OPEN_EXISTING,
    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
    nullptr);
```

Use a single reader thread. `ReadFile`, `WriteFile`, and all IOCTL handlers require `PASSIVE_LEVEL` inside the driver.

## Wire-format conventions

- The protocol is binary and contains no alignment padding.
- Every multi-byte integer is encoded in little-endian order.
- IPv4 and IPv6 addresses are transmitted as 4 or 16 raw bytes in network order, as they appear in an IP packet.
- Ports are numeric `u16` values encoded in little-endian order on the wire.
- `protocol` is an IANA IP protocol number, such as TCP `6`, UDP `17`, ICMP `1`, or ICMPv6 `58`.
- `local_*` identifies the local endpoint and `remote_*` identifies the remote endpoint; these fields are not necessarily the source and destination of the current packet.
- The command and event streams are independent. Unless an IOCTL explicitly returns output, accepting a command does not produce a synchronous response.

## Reading events with `ReadFile`

The driver exposes a byte stream of records. Every record begins with the same five-byte header:

```text
Offset  Size  Field
0       1     info_type
1       4     payload_size (u32 LE)
5       N     payload
```

`payload_size` excludes the five-byte header.

One `ReadFile` call may return:

- multiple complete records;
- one or more complete records followed by the start of another record;
- an arbitrary fragment of one record.

A client must accumulate bytes until it has a complete header and then wait for all `5 + payload_size` bytes. `ReadFile` boundaries are not record boundaries. An unknown `info_type` can be skipped using its declared payload length.

When no event is available, the read waits. During shutdown, an already waiting read can complete as cancelled, while a new read after admission has closed can complete as EOF. A client should treat `STATUS_CANCELLED`/`ERROR_OPERATION_ABORTED` and `STATUS_END_OF_FILE`/`ERROR_HANDLE_EOF` as normal session termination, wait for every pending `OVERLAPPED` operation to complete, and only then release its buffer.

### Event types

| `info_type` | Name | Payload |
|---:|---|---|
| `0` | `LogLine` | Severity and message text |
| `1`, `2` | Reserved | Legacy connection formats; not emitted by the version 3 driver |
| `3` | `ConnectionEndEventV4` | IPv4 connection ended |
| `4` | `ConnectionEndEventV6` | IPv6 connection ended |
| `5` | `BandwidthStatsV4` | IPv4 bandwidth counters |
| `6` | `BandwidthStatsV6` | IPv6 bandwidth counters |
| `7` | `ConnectionIpv4` | IPv4 packet-decision request with thread and routing metadata |
| `8` | `ConnectionIpv6` | IPv6 packet-decision request with thread and routing metadata |
| `9` | `ProcessCreated` | Packed `(pid: u64, parent_pid: u64)` entries; initial snapshot or live creates |
| `10` | `ProcessTerminated` | Packed `pid: u64` entries for exited processes |

### `ConnectionIpv4` (`info_type = 7`)

The fixed payload is 59 bytes, followed by the captured packet bytes. Offsets are relative to the payload, excluding the five-byte record header:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0` | 8 | `id` | Request ID for a `Verdict` command; `0` is reserved as invalid |
| `8` | 8 | `process_id` | Attributed PID, or `0` when it cannot be determined |
| `16` | 8 | `tid` | Captured Windows thread ID (`u64`), or `0` when unavailable |
| `24` | 4 | `compartment_id` | WFP network compartment ID (`u32`), or `0` when unavailable |
| `28` | 4 | `condition_flags` | Raw `FWP_CONDITION_FLAG_*` bitmask (`u32`) from this WFP indication |
| `32` | 4 | `interface_index` | Interface index for the WFP indication (`u32`) |
| `36` | 4 | `sub_interface_index` | Subinterface index for the WFP indication (`u32`) |
| `40` | 1 | `direction` | Direction of the packet being decided |
| `41` | 1 | `protocol` | IP protocol number |
| `42` | 4 | `local_ip` | Local IPv4 address |
| `46` | 4 | `remote_ip` | Remote IPv4 address |
| `50` | 2 | `local_port` | Local port, or `0` for a protocol without ports |
| `52` | 2 | `remote_port` | Remote port, or `0` for a protocol without ports |
| `54` | 1 | `payload_layer` | Layer represented by the captured bytes |
| `55` | 4 | `captured_length` | Number of bytes that follow |
| `59` | N | `captured_bytes` | Captured packet bytes |

A valid payload length is `59 + captured_length`. A complete framed record is `5 + 59 + captured_length` bytes.

### `ConnectionIpv6` (`info_type = 8`)

The fixed payload is 83 bytes. The metadata prefix and its offsets are identical to IPv4; the larger addresses shift the following fields:

| Offset | Size | Field | Description |
|---:|---:|---|---|
| `0` | 8 | `id` | Request ID for a `Verdict` command |
| `8` | 8 | `process_id` | Attributed PID, or `0` when unknown |
| `16` | 8 | `tid` | Captured Windows thread ID (`u64`), or `0` when unavailable |
| `24` | 4 | `compartment_id` | WFP network compartment ID (`u32`), or `0` when unavailable |
| `28` | 4 | `condition_flags` | Raw `FWP_CONDITION_FLAG_*` bitmask (`u32`) from this WFP indication |
| `32` | 4 | `interface_index` | Interface index for the WFP indication (`u32`) |
| `36` | 4 | `sub_interface_index` | Subinterface index for the WFP indication (`u32`) |
| `40` | 1 | `direction` | Direction of the packet being decided |
| `41` | 1 | `protocol` | IP protocol number |
| `42` | 16 | `local_ip` | Local IPv6 address |
| `58` | 16 | `remote_ip` | Remote IPv6 address |
| `74` | 2 | `local_port` | Local port, or `0` |
| `76` | 2 | `remote_port` | Remote port, or `0` |
| `78` | 1 | `payload_layer` | Layer represented by the captured bytes |
| `79` | 4 | `captured_length` | Number of bytes that follow |
| `83` | N | `captured_bytes` | Captured packet bytes |

A valid payload length is `83 + captured_length`. A complete framed record is `5 + 83 + captured_length` bytes.

#### Connection-event field semantics

`direction`:

| Value | Name | Meaning |
|---:|---|---|
| `0` | `Outbound` | The packet is traveling from the local endpoint outward |
| `1` | `Inbound` | The packet is traveling toward the local endpoint |

In a connection event, this is the effective direction of the packet being decided. In a connection-end event, it is the connection direction stored when that connection was registered.

`payload_layer`:

| Value | Layer | Contents of `captured_bytes` |
|---:|---|---|
| `3` | Network | Bytes beginning with the IP header |
| `4` | Transport/ALE | Transport-layer bytes; the initial outbound TCP connect normally has no captured payload |

A connection event is a decision request, not a guarantee of one event per logical connection. While a decision is temporary or the connection remains `Undecided`, multiple packets with the same five-tuple can receive distinct IDs. A WFP indication containing multiple `NET_BUFFER` objects is split into one event and one request ID per packet. Every nonzero ID should receive exactly one `Verdict`, even when a UI or display filter hides the event.

For the narrow loopback UDP multicast, IGMP, and ICMPv6 notification exceptions, the event still has a normal nonzero ID, but no packet is waiting for a verdict. Sending a verdict is safe: the driver recognizes the issued ID and ignores the reply. The wire format has no notification-only flag; clients should keep answering all connection events uniformly. See [the client notes](kext_client/README.md#loopback-multicast-and-control-notifications).

`tid` is included directly in every version 3 connection event. For connection-associated requests, publication snapshots the TID from the exact live cache generation. For outbound TCP/UDP ALE attribution, a TID is captured only when the PID is neither unknown/System (`0` or `4`) nor the controller owning the driver handle; existing outbound execution-context and ICMP echo attribution also apply. An unavailable TID is `0`. The value is attributed to the observed request or connection and is not necessarily the thread that sent each subsequent packet. It is not the monitor's reader thread. No IOCTL query is required, and consuming or retiring the request does not invalidate metadata already carried by its event.

`condition_flags` is the complete, unmodified 32-bit `FWP_CONDITION_FLAG_*` mask from the current classification layer's `Flags` field (ALE authorization or inbound/outbound IP packet). Bits are not synthesized from addresses or copied from an earlier connection event. For example, `FWP_CONDITION_FLAG_IS_LOOPBACK` is `0x00000001` and `FWP_CONDITION_FLAG_IS_REAUTHORIZE` is `0x00000004`; applicable bits depend on the layer. Unknown bits are preserved. A missing or non-`FWP_UINT32` field is encoded as `0`, which is indistinguishable from a native zero mask.

`compartment_id`, `interface_index`, and `sub_interface_index` describe the current WFP indication, not an immutable route for the connection. They are copied from ALE classification data or the packet-layer routing snapshot. Unavailable values are encoded as `0`; interface and subinterface indices may legitimately be zero at ALE layers. The format has no presence mask, so a native zero and unavailable metadata cannot be distinguished.

The C++ client exposes these fields as `Connection::tid`, `Connection::compartment_id`, `Connection::condition_flags`, `Connection::interface_index`, and `Connection::sub_interface_index`. `kext_monitor` prints `tid` in the `CONN` header and routing metadata with `condition_flags=0x%08x` on a separate line. Metadata is carried by the event regardless of display filters, delayed verdicts, or `--no-verdicts`. Connection-end records do not include these five fields and retain their existing format.

A successful `WriteFile` for a verdict means that the driver accepted the command; it does not confirm delivery of the reinjected packet. WFP injection completes asynchronously, and a final injection failure is written to the driver's log ring. Independent UDP reinjections do not form a FIFO contract, so this API does not guarantee the delivery order of accepted UDP datagrams.

### `ConnectionEndEventV4` (`info_type = 3`)

The payload is 22 bytes:

| Offset | Size | Field |
|---:|---:|---|
| `0` | 8 | `process_id` |
| `8` | 1 | `direction` |
| `9` | 1 | `protocol` |
| `10` | 4 | `local_ip` |
| `14` | 4 | `remote_ip` |
| `18` | 2 | `local_port` |
| `20` | 2 | `remote_port` |

### `ConnectionEndEventV6` (`info_type = 4`)

The payload is 46 bytes:

| Offset | Size | Field |
|---:|---:|---|
| `0` | 8 | `process_id` |
| `8` | 1 | `direction` |
| `9` | 1 | `protocol` |
| `10` | 16 | `local_ip` |
| `26` | 16 | `remote_ip` |
| `42` | 2 | `local_port` |
| `44` | 2 | `remote_port` |

An end event has no request ID. It reports that a particular observed connection instance ended, identifying it by tuple, PID, and direction. The event can be generated by a native WFP endpoint/flow lifecycle signal or by periodic expiration of fallback state that has no native identity.

### `LogLine` (`info_type = 0`)

```text
Offset  Size  Field
0       1     severity
1       N     UTF-8 message without a terminating NUL
```

| `severity` | Name |
|---:|---|
| `1` | `Trace` |
| `2` | `Debug` |
| `3` | `Info` |
| `4` | `Warning` |
| `5` | `Error` |
| `6` | `Critical` |
| `7` | `Disabled` |

The current release configuration records messages at `Warning` severity and above. The ring holds 1,024 messages and overwrites the oldest message when full. `LogLine` records enter the output stream only after a `GetLogs` command drains the accumulated messages from the ring.

### `BandwidthStatsV4` (`info_type = 5`)

```text
Offset  Size  Field
0       1     protocol
1       4     entry_count (u32 LE)
5       ...   entry[entry_count]
```

Each IPv4 entry is 28 bytes:

| Offset within entry | Size | Field |
|---:|---:|---|
| `0` | 4 | `local_ip` |
| `4` | 2 | `local_port` |
| `6` | 4 | `remote_ip` |
| `10` | 2 | `remote_port` |
| `12` | 8 | `transmitted_bytes` |
| `20` | 8 | `received_bytes` |

The total payload length is `5 + entry_count * 28`.

### `BandwidthStatsV6` (`info_type = 6`)

The payload header is identical. Each IPv6 entry is 52 bytes:

| Offset within entry | Size | Field |
|---:|---:|---|
| `0` | 16 | `local_ip` |
| `16` | 2 | `local_port` |
| `18` | 16 | `remote_ip` |
| `34` | 2 | `remote_port` |
| `36` | 8 | `transmitted_bytes` |
| `44` | 8 | `received_bytes` |

The total payload length is `5 + entry_count * 52`.

One `GetBandwidthStats` command can enqueue up to four records: TCPv4, TCPv6, UDPv4, and UDPv6. Empty sets are not emitted. Each request atomically takes the current maps, so values represent bytes accumulated since the previous request:

- TCP counters contain stream-data lengths;
- UDP counters contain datagram payload lengths excluding the UDP header;
- `transmitted_bytes` is outbound traffic;
- `received_bytes` is inbound traffic.

Bandwidth records do not contain a PID.

### `ProcessCreated` (`info_type = 9`) and `ProcessTerminated` (`info_type = 10`)

Process collection is opt-in: loading the driver and opening the device do **not** start it. Send `StartProcessMonitoring` (command `9` or IOCTL `0x9C40E00C`) after opening the device. The driver publishes a full process inventory and then live creation/exit events on the same `ReadFile` stream.

| Event | Entry fields, in wire order | Entry size | Entry count |
|---|---|---:|---|
| `ProcessCreated` | `pid: u64 LE`, `parent_pid: u64 LE` | 16 | `payload_size / 16` |
| `ProcessTerminated` | `pid: u64 LE` | 8 | `payload_size / 8` |

There is no count field, path/name, timestamp, snapshot marker, or subtype. Payload sizes must be multiples of the entry size; an empty payload is a valid empty batch. Initial snapshot entries and live creates have the same upsert-shaped format. A parent PID may refer to an already exited process; parent exit does not remove or reparent its live children. These records do not require verdicts.

Each start request, including a repeated one, unregisters and drains the old callback, clears the internal inventory, and starts a fresh snapshot. Creation/exit notifications racing snapshot construction are journaled and replayed after the baseline. **Unread old frames, including partially read frames, remain queued in order**; there is no restart delimiter. Live events are queued immediately, independently of polling. Handle cleanup or shutdown stops and drains collection; the next device session is idle until it explicitly requests collection.

## Writing commands with `WriteFile`

Every command begins with a one-byte `command_type`. There is no common length field. Most commands have fixed payload sizes; the application-policy commands `10`, `15`, and `16` carry their own `app_id_size` and therefore have variable lengths.

One `WriteFile` call may contain several complete commands concatenated in order. A command cannot be split across separate `WriteFile` calls: an incomplete payload is invalid. An empty write, an unknown type, or a truncated command completes with `STATUS_INVALID_PARAMETER`.

Commands are applied in buffer order. If a later command in the same buffer is invalid, every preceding command has already taken effect, and `IoStatus.Information` contains the byte offset of the invalid command. On complete success, the consumed length equals the complete input-buffer length.

| `command_type` | Name | Payload | Total size |
|---:|---|---:|---:|
| `0` | `Shutdown` | None | 1 |
| `1` | `Verdict` | 9 bytes | 10 |
| `2` | `UpdateV4` | 14 bytes | 15 |
| `3` | `UpdateV6` | 38 bytes | 39 |
| `4` | `ClearCache` | None | 1 |
| `5` | `GetLogs` | None | 1 |
| `6` | `GetBandwidthStats` | None | 1 |
| `7` | `PrintMemoryStats` | None | 1 |
| `8` | `CleanEndedConnections` | None | 1 |
| `9` | `StartProcessMonitoring` | None | 1 |
| `10` | `SetAppInterface` | `12 + N` bytes | `13 + N` |
| `11` | `SetAuthorizeOutboundUdpAtAle` | 1 byte (`0`/`1`) | 2 |
| `12` | `SetInboundUdpPidFallback` | 1 byte (`0`/`1`) | 2 |
| `13` | `AbortUdpFlowV4` | 12 bytes | 13 |
| `14` | `AbortUdpFlowV6` | 36 bytes | 37 |
| `15` | `SetAppSourceV4` | `8 + N` bytes | `9 + N` |
| `16` | `SetAppSourceV6` | `20 + N` bytes | `21 + N` |

`N = app_id_size`, the canonical UTF-16LE native application path length in bytes, including its terminating NUL.

### `Shutdown` (`command_type = 0`)

This command has no payload and performs the same shutdown operation as `IOCTL_SHUTDOWN_REQUEST`:

- closes admission for new WFP classifications;
- releases a waiting read;
- resolves every packet still waiting for a verdict as fail-closed;
- clears endpoint state required for an orderly unload.

This is the final command for the current driver instance. It does not unload the service itself. After it completes, the client must wait for read completion, close the device handle, and only then stop the service. Reusing the session after `Shutdown` is unsupported.

### `Verdict` (`command_type = 1`)

Payload:

| Offset | Size | Field |
|---:|---:|---|
| `0` | 8 | `id` (`u64 LE`) |
| `8` | 1 | `verdict` |

`id` must identify a still-pending `ConnectionIpv4` or `ConnectionIpv6` event to affect a packet. An ID already issued and completed, including a notification-only ID, is ignored successfully. An ID never issued does not fail `WriteFile`, but the driver logs `Verdict invalid id`. An invalid numeric `verdict` completes with `STATUS_INVALID_PARAMETER` and does not consume a pending packet.

| Value | Name | Semantics |
|---:|---|---|
| `0` | `Undecided` | Internal initial state; as a response it does not admit the current packet and leaves the connection requiring later decisions |
| `1` | `Undeterminable` | Fail closed without new requests while the cache instance remains alive |
| `2` | `Accept` | Admit only the current retained packet; later packets require another decision |
| `3` | `PermanentAccept` | Admit the current and later packets for this cache instance |
| `4` | `Block` | Reject eligible packets with TCP RST or ICMP Port Unreachable; cached decisions deny later indications without new packet verdict requests |
| `5` | `PermanentBlock` | Hard-block the current and later packets for this cache instance |
| `6` | `Drop` | Silently absorb the current packet; the decision is temporary |
| `7` | `PermanentDrop` | Silently absorb later packets for this cache instance |
| `10` | `Failed` | Fail closed, representing a persistent policy-decision failure |

`Block` (`4`) is distinct from silent `Drop` and hard `PermanentBlock`. At the IP packet layer and eligible inbound ALE receive/accept paths, it discards the original and attempts a TCP reset or an ICMPv4/ICMPv6 Port Unreachable response to its sender. An outbound rejection is injected locally inbound; an inbound rejection is sent back to the peer. Responses are best-effort and subject to packet validation/suppression; their delivery is not guaranteed. Outbound ALE uses native denied-authorization semantics rather than synthesizing a response. Cached `Block` applies the same rejection policy without another userspace packet request. `PermanentBlock` does not enter this driver-generated response path; `Drop`/`PermanentDrop` remain silent.

Denying an initial inbound ALE receive/accept with `Block`, `PermanentBlock`, `Drop`, or `PermanentDrop` retires that refused connection generation instead of leaving it waiting for a lifecycle callback. A denied tracked outbound UDP packet also triggers best-effort abort of that exact generation's WFP UDP flow; it never aborts a replacement socket merely because its tuple matches. Outbound UDP still defaults to packet-layer authorization unless command `11` enables experimental ALE mode.

Values `8`, `9`, and `11` are reserved and rejected with `STATUS_INVALID_PARAMETER`
by `Verdict`, `UpdateV4`, and `UpdateV6`. Remaining verdict values are unchanged,
including `Failed = 10`. The driver does not support traffic redirection.

For a stateless packet with no connection instance, such as some ICMP traffic or externally injected traffic observed after the original endpoint closed, the verdict applies only to the specified request ID. Even `PermanentAccept` does not create a persistent entry for later stateless packets.

### `UpdateV4` (`command_type = 2`)

Changes the verdict of an existing live IPv4 connection selected by its exact five-tuple:

| Offset | Size | Field |
|---:|---:|---|
| `0` | 1 | `protocol` |
| `1` | 4 | `local_address` |
| `5` | 2 | `local_port` |
| `7` | 4 | `remote_address` |
| `11` | 2 | `remote_port` |
| `13` | 1 | `verdict` |

### `UpdateV6` (`command_type = 3`)

| Offset | Size | Field |
|---:|---:|---|
| `0` | 1 | `protocol` |
| `1` | 16 | `local_address` |
| `17` | 2 | `local_port` |
| `19` | 16 | `remote_address` |
| `35` | 2 | `remote_port` |
| `37` | 1 | `verdict` |

Both update commands:

- accept the same verdict values as `Verdict`;
- update only the current live entry and never mutate retained ended history;
- are successful no-ops when no matching tuple exists;
- do not answer a pending request ID;
- reset the resettable ALE filters after the update so that an existing flow is reauthorized against the new policy.

There is no response event or separate indication that the tuple was found.

### `ClearCache` (`command_type = 4`)

Resets stored verdicts of **live** IPv4/IPv6 connection generations to `Undecided` and resets the resettable ALE filters to request reauthorization. It is a policy reset, not deletion of the connection or endpoint caches. Ended history, PID/TID attribution, connection-instance IDs, TCP/UDP endpoints, UDP flows, and native lifecycle associations remain intact. No `ConnectionEnd` events are emitted solely because of this command.

Pending request IDs and retained packets, bandwidth maps, the ICMP echo cache, the log ring, process collection, and application interface/source policies are not cleared. A late verdict can still decide its original live generation, but cannot be applied to a replacement connection that reused the tuple.

### `GetLogs` (`command_type = 5`)

Takes all currently accumulated messages from the log ring and enqueues their `LogLine` records. Delivery is asynchronous through `ReadFile`, with no end-of-list marker. Messages written after the snapshot remain in the ring until the next `GetLogs` request.

### `GetBandwidthStats` (`command_type = 6`)

Takes the accumulated TCP/UDP maps and enqueues nonempty `BandwidthStatsV4` and `BandwidthStatsV6` records. There is no end-of-response marker, and bandwidth records can be interleaved with connection and log events.

### `PrintMemoryStats` (`command_type = 7`)

First performs bounded maintenance of unestablished TCP state, then writes diagnostic sizes to the log ring for:

- the pending-packet cache;
- the IPv4 and IPv6 connection caches;
- untracked connection-cache entries;
- all four bandwidth maps;
- the TCP endpoint cache and pending closures;
- UDP endpoints and peers;
- UDP flow registrations and callbacks;
- the ICMP echo cache.

The statistics are generated as log lines and do not enter the output stream by themselves. Send `GetLogs` afterward to receive them. Both commands can be sent in one write as the bytes `[7, 5]`.

### `CleanEndedConnections` (`command_type = 8`)

Performs periodic state maintenance:

- removes ended UDP history after 15 seconds and other ended history after 60 seconds;
- ends untracked packet-layer fallback connections, including heuristic inbound UDP entries created by `EnableInboundUdpCacheMissPidFallback`, after 60 seconds of inactivity and emits their end events;
- ends local TCP authorizations that have not reached `FLOW_ESTABLISHED` within 10 seconds;
- reconciles stale UDP endpoint and flow registrations;
- removes expired ICMP echo mappings.

The user-mode client is responsible for sending this command periodically. The driver does not run this periodic sweep autonomously.

### `StartProcessMonitoring` (`command_type = 9`)

No payload. Starts a full process snapshot followed by live process notifications, or restarts an existing collection. It is equivalent to IOCTL `0x9C40E00C`; completion reports setup success/failure, not the end of snapshot delivery. See the `ProcessCreated`/`ProcessTerminated` layouts and restart semantics above.

### `SetAppInterface` (`command_type = 10`)

Selects a preferred interface for new IPv4 and IPv6 connections from **every instance of the executable at the specified path**, not a PID. The payload is:

| Offset | Size | Field |
|---:|---:|---|
| `0` | 8 | `luid: u64 LE` — native `NET_LUID::Value`, not an interface index |
| `8` | 4 | `app_id_size: u32 LE` (`N`) |
| `12` | N | `app_id` — canonical NUL-terminated UTF-16LE native path |

`luid = 0` removes all route assignments for that app. **Every** interface command, including zero, removes both source-address assignments. A nonzero LUID installs `FWP_NETWORK_CONNECTION_POLICY_NEXT_HOP_INTERFACE` for both families; Windows selects the concrete local source address.

### `SetAuthorizeOutboundUdpAtAle` (`command_type = 11`) and `SetInboundUdpPidFallback` (`command_type = 12`)

Both payloads are exactly one byte: `0` disables, `1` enables. Other values or lengths fail with `STATUS_INVALID_PARAMETER`.

- Command `11` changes the driver-wide `AUTHORIZE_OUTBOUND_UDP_AT_ALE` flag. The default is `false`: outbound UDP obtains its first packet verdict at the IP layer. Enabling experimental ALE authorization changes that path; **Registered I/O (RIO) is not supported in this mode**.
- Command `12` changes `INBOUND_UDP_PID_FALLBACK_ENABLED`. Its initial value comes from the registry setting above.

These atomic runtime settings affect subsequent classifications, not work already in progress. They do not write the registry, clear cached verdicts, or force existing connections to reauthorize. They last until another setter or driver unload. Their IOCTL equivalents are `0x9C40E014` and `0x9C40E018`.

### `AbortUdpFlowV4` (`command_type = 13`) and `AbortUdpFlowV6` (`command_type = 14`)

Best-effort abort of the active WFP UDP flow for an exact local/remote tuple. Payloads contain no protocol byte (UDP is implicit):

| Field | IPv4 offset / size | IPv6 offset / size |
|---|---|---|
| `local_address` | `0 / 4` | `0 / 16` |
| `local_port: u16 LE` | `4 / 2` | `16 / 2` |
| `remote_address` | `6 / 4` | `18 / 16` |
| `remote_port: u16 LE` | `10 / 2` | `34 / 2` |

Payload sizes are 12/36 bytes; address bytes are network order. A valid request completes successfully even if no active flow exists, WFP has already ended it, or the abort cannot take effect. There is no result payload or flow ID. This is not a firewall rule, a tuple-wide permanent block, or a guarantee that the application socket closes; later traffic can establish another flow. IOCTL equivalents: `0x9C40E01C` and `0x9C40E020`.

### `SetAppSourceV4` (`command_type = 15`)

| Offset | Size | Field |
|---:|---:|---|
| `0` | 4 | `source_address` — raw IPv4 bytes in network order |
| `4` | 4 | `app_id_size: u32 LE` (`N`) |
| `8` | N | `app_id` — canonical NUL-terminated UTF-16LE native path |

Selects a local IPv4 source with `FWP_NETWORK_CONNECTION_POLICY_SOURCE_ADDRESS`. `0.0.0.0` removes only the IPv4 source assignment. The IOCTL is `0x9C40E024`.

### `SetAppSourceV6` (`command_type = 16`)

| Offset | Size | Field |
|---:|---:|---|
| `0` | 16 | `source_address` — raw IPv6 bytes in network order |
| `16` | 4 | `app_id_size: u32 LE` (`N`) |
| `20` | N | `app_id` — canonical NUL-terminated UTF-16LE native path |

Selects a local IPv6 source with `FWP_NETWORK_CONNECTION_POLICY_SOURCE_ADDRESS`. `::` removes only the IPv6 source assignment. The IOCTL is `0x9C40E028`.

<a id="application-route-policies"></a>

#### Shared application-route policy contract

- `app_id` must come from `FwpmGetAppIdFromFileName0`, not a plain DOS path or PID. The driver applies native Unicode lowercase mapping for identity matching. `N` includes the UTF-16 NUL terminator and must be even, from 4 through 65,534 bytes. Malformed UTF-16, missing/embedded NULs, and truncated or incorrectly sized payloads are rejected.
- IPv4 and IPv6 source assignments coexist for one app. Any source command, **including an all-zero removal**, removes the app's interface assignment while preserving the other source family. Any interface command removes both source assignments. Removing an absent assignment succeeds.
- Source addresses are local addresses, not destinations or gateways. Nonzero addresses must be assigned locally and usable for the intended route. IPv4 multicast/limited broadcast and IPv6 multicast/IPv4-mapped source addresses are rejected. The monitor validates local unicast membership before loading the driver; the raw protocol and library do not guarantee reachability.
- Copy source address bytes unchanged, for example from `IN_ADDR`/`IN6_ADDR`. Do **not** convert an IPv4 source through `ntohl()`/`htonl()` before serializing the four bytes. Internally WFP's IPv4 source setting uses the raw `IN_ADDR` representation, unlike its host-order IPv4 remote-address conditions.
- Interface and source policies exclude **destination** `127.0.0.0/8`, `::1`, and every individual locally assigned IPv4/IPv6 unicast address on all interfaces. Those connections retain normal routing/source selection. Local addresses are excluded as single addresses, not entire subnets; there is no blanket exclusion for private, link-local, multicast, or broadcast ranges. An IPv6 local-address exclusion cannot distinguish scope IDs.
- WFP matches `FWPM_CONDITION_ALE_APP_ID` plus disjoint permitted `FWPM_CONDITION_IP_REMOTE_ADDRESS` ranges. Local-address changes rebuild affected policies in one WFP transaction. Each policy command is transactional: a failed WFP update preserves the prior assignments. Two separate IPv4/IPv6 commands are **not** an atomic pair.
- Assignments affect new connections only; they do not migrate established flows. Policies belong to the device owner's dynamic WFP session and end on handle cleanup or shutdown, **not** process exit. `ClearCache` does not remove them. Policies do not cover other executable paths or DNS requests issued by a separate DNS service.
- These are routing preferences, not a socket `bind()` or a fail-closed firewall guarantee. Successful command completion proves policy installation, not successful egress. The target Windows 11 must export the newer kernel connection-policy APIs.

Windows route-policy evaluation must be enabled separately for both IP stacks; WFP can accept policies while evaluation is disabled. For the current boot, run as Administrator:

```powershell
netsh interface ipv4 set global routepolicies=enabled store=active
```

```powershell
netsh interface ipv6 set global routepolicies=enabled store=active
```

`kext_monitor` checks both settings and enables unconfirmed families through system `netsh` before loading the driver. The driver/library do not enable them automatically or modify metrics/routes; monitor activation remains enabled until changed or rebooted. The monitor supports `--app`, `--interface`/`--interface-luid`, `--source-ipv4`, `--source-ipv6`, and `--app-policy-write`. Source selectors can be combined but cannot be mixed with an interface selector. Always use `--duration` for tests. See [client usage and policy details](kext_client/README.md#application-source-address-policies).

## IOCTL API

All control codes use:

```text
CTL_CODE(40000, function, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
```

The device handle must therefore have both read and write access.

| Code | Numeric value | Input | Output | Description |
|---|---:|---:|---:|---|
| `IOCTL_VERSION` | `0x9C40E000` | None | Exactly 4 bytes | Wire-interface version |
| `IOCTL_SHUTDOWN_REQUEST` | `0x9C40E004` | None | None | Final driver shutdown |
| `IOCTL_START_PROCESS_MONITORING` | `0x9C40E00C` | None | None | Start/restart process snapshot and live collection (command `9`) |
| `IOCTL_SET_APP_INTERFACE` | `0x9C40E010` | `12 + N` bytes | None | Interface assignment (command `10`) |
| `IOCTL_SET_AUTHORIZE_OUTBOUND_UDP_AT_ALE` | `0x9C40E014` | 1 byte (`0`/`1`) | None | Runtime UDP ALE mode (command `11`) |
| `IOCTL_SET_INBOUND_UDP_PID_FALLBACK` | `0x9C40E018` | 1 byte (`0`/`1`) | None | Runtime UDP PID fallback (command `12`) |
| `IOCTL_ABORT_UDP_FLOW_V4` | `0x9C40E01C` | 12 bytes | None | Best-effort IPv4 UDP flow abort (command `13`) |
| `IOCTL_ABORT_UDP_FLOW_V6` | `0x9C40E020` | 36 bytes | None | Best-effort IPv6 UDP flow abort (command `14`) |
| `IOCTL_SET_APP_SOURCE_V4` | `0x9C40E024` | `8 + N` bytes | None | IPv4 source assignment (command `15`) |
| `IOCTL_SET_APP_SOURCE_V6` | `0x9C40E028` | `20 + N` bytes | None | IPv6 source assignment (command `16`) |

`N = app_id_size`. Each IOCTL takes **only** its command's payload, without the leading `command_type` byte used by `WriteFile`. No IOCTL except `IOCTL_VERSION` returns a payload. Application-policy management failures are returned as errors; UDP abort is intentionally best-effort.

### `IOCTL_VERSION`

Returns the four raw bytes stored in [windows_kext/kextinterface/version.txt](windows_kext/kextinterface/version.txt). The current version is `[3, 0, 0, 13]`, conventionally displayed as **3.0.0.13**; the returned bytes are `03 00 00 0D`. This version requires the connection-event IDs and layouts documented above and is not compatible with the original Portmaster Windows Kernel Extension. If the output buffer is shorter than four bytes, the request completes with `STATUS_BUFFER_TOO_SMALL` and returns no partial result.

### `IOCTL_SHUTDOWN_REQUEST`

Performs the same operation as the `Shutdown` command. The IOCTL provides a convenient out-of-band final request while an overlapped read is waiting. It has no output.

The former `IOCTL_GET_THREAD_ID` (`0x9C40E008`, function `0x802`) is not supported in version 3. Its per-request lookup has been removed; use the `tid` field in the connection event instead. Calling this removed IOCTL, like any other unknown IOCTL, completes with `STATUS_NOT_IMPLEMENTED`.

## Recommended client lifecycle

1. Configure any [registry settings](#registry-settings) before starting the kernel-driver service, or use an already installed release driver.
2. Open `\\.\PortmasterKext` with `GENERIC_READ | GENERIC_WRITE`, share mode `0`, and `FILE_FLAG_OVERLAPPED`.
3. Check `IOCTL_VERSION` and verify that the client supports the returned version before beginning protocol communication; the current release is `3.0.0.13`, with connection event IDs `7`/`8`, process event IDs `9`/`10`, and commands `0–16`.
4. Start one persistent overlapped read and assemble records independently of read boundaries.
5. If needed, explicitly start process monitoring and configure application policies. Enable both Windows route-policy stacks before relying on interface/source assignments; opening the device alone does neither.
6. Read TID and routing metadata directly from each connection event. Respond to every nonzero connection request ID with a verdict; no metadata IOCTL is needed. Display filters must not suppress verdicts.
7. Send `CleanEndedConnections` periodically and request logs or bandwidth statistics as needed.
8. To terminate, issue `IOCTL_SHUTDOWN_REQUEST` or the `Shutdown` command; this also stops process collection and removes application route policies.
9. Wait for and reap the pending read, then close the device handle.
10. Stop the service only after closing the handle. A non-PnP driver cannot finish unloading while its control device remains open.

Do not forcibly terminate a controller with an open handle and then expect `sc stop` to complete: the service can remain in `STOP_PENDING`.

## C++ API (`kext_client`)

The [kext_client/include/PortmasterKext.h](kext_client/include/PortmasterKext.h) header provides the `pmkext` namespace and decoded `Connection`, `ConnectionEnd`, `LogLine`, `BandwidthEntry`, `BandwidthStats`, `ProcessCreated`, and `ProcessTerminated` structures.

In addition to `process_id`, every decoded `Connection` exposes the version 3 metadata:

| Field | C++ type | Meaning |
|---|---|---|
| `tid` | `uint64_t` | Captured Windows thread ID, or `0` when unavailable |
| `compartment_id` | `uint32_t` | WFP network compartment ID, or `0` when unavailable |
| `condition_flags` | `uint32_t` | Raw `FWP_CONDITION_FLAG_*` mask from this indication |
| `interface_index` | `uint32_t` | Interface index for the current WFP indication |
| `sub_interface_index` | `uint32_t` | Subinterface index for the current WFP indication |

Read these members in `on_connection`; there is no `Driver::GetThreadId` method in this API. The decoder accepts connection events with types `7`/`8` and warns on the legacy types `1`/`2`. These are decoded C++ objects, not packed wire structs; use the wire layouts above rather than copying `sizeof(Connection)` bytes to or from the device. See [kext_client/README.md](kext_client/README.md#connection-metadata) for monitor output and client usage.

### `pmkext::Driver`

| Method | Purpose |
|---|---|
| `Driver(service_name)` | Constructs a controller; the default name is `PortmasterKext` |
| `Install(sys_path, error, inbound_udp_pid_fallback = true)` | Creates and starts a demand-start kernel service using an absolute path; writes `EnableInboundUdpCacheMissPidFallback` from the optional argument; an existing service is treated as a conflict |
| `Open(error)` | Opens the direct overlapped device handle; no named-pipe/RPC server and no automatic process collection |
| `Run(handlers, poll_interval_ms)` | Reads and dispatches events until `Stop`; calls `on_poll` at the requested interval |
| `Stop()` | Signals `Run` and submits the shutdown IOCTL once |
| `GetVersion(out, error)` | Calls `IOCTL_VERSION` |
| `RequestShutdown(error)` | Calls `IOCTL_SHUTDOWN_REQUEST` |
| `StartProcessMonitoring(error, via_write = false)` | Explicitly starts/restarts the snapshot and live process events |
| `SetAppInterface(path, luid, error, via_write = false)` | Assigns an interface for both families; removes both source assignments; zero removes all |
| `SetAppSourceV4(path, source_ip[4], error, via_write = false)` | Assigns/removes an IPv4 source; preserves IPv6 source and removes any interface assignment |
| `SetAppSourceV6(path, source_ip[16], error, via_write = false)` | Assigns/removes an IPv6 source; preserves IPv4 source and removes any interface assignment |
| `SetAuthorizeOutboundUdpAtAle(enabled, error, via_write = false)` | Sets experimental runtime UDP ALE authorization |
| `SetInboundUdpPidFallback(enabled, error, via_write = false)` | Sets the in-memory inbound UDP PID fallback |
| `AbortUdpFlowV4(local_ip, local_port, remote_ip, remote_port, error, via_write = false)` | Best-effort IPv4 UDP flow abort |
| `AbortUdpFlowV6(local_ip, local_port, remote_ip, remote_port, error, via_write = false)` | Best-effort IPv6 UDP flow abort |
| `SendVerdict(id, verdict, error)` | Encodes and sends a `Verdict` command |
| `RequestLogs(error)` | Sends `GetLogs` |
| `RequestBandwidthStats(error)` | Sends `GetBandwidthStats` |
| `RequestMemoryStats(error)` | Sends `PrintMemoryStats` |
| `RequestCleanEndedConnections(error)` | Sends the periodic maintenance command |
| `RequestClearCache(error)` | Sends `ClearCache` |
| `Cleanup()` | Closes the handle, stops only a service started by this object, and deletes only a service created by this object |

`Driver` is non-copyable, and its destructor calls `Cleanup()`. Methods with `via_write` use IOCTL by default and the corresponding `WriteFile` command when it is `true`. Source/tuple addresses are raw network-order byte arrays; UDP API ports are host-order `uint16_t` values serialized as little-endian. A null source-address pointer is rejected. Application policy `path` is a fully qualified Unicode EXE filename; the library resolves its canonical WFP app ID.

`Handlers` contains optional callbacks:

- `on_connection(const Connection&)`;
- `on_connection_end(const ConnectionEnd&)`;
- `on_log(const LogLine&)`;
- `on_bandwidth(const BandwidthStats&)`;
- `on_process_created(const std::vector<ProcessCreated>&)`;
- `on_process_terminated(const std::vector<ProcessTerminated>&)`;
- `on_warning(const std::string&)` for decoding and protocol warnings;
- `on_poll()` for periodic commands.

Event callbacks run on the reader thread, while `on_poll` runs on the thread that called `Run`. Process callbacks receive exactly the batch in one complete wire frame, including empty batches, without waiting for polling. All events go directly to local handlers; the client no longer starts a named-pipe bridge or forwards verdict responsibility to another client.

The C++ class does not currently expose methods for `UpdateV4` or `UpdateV6`; these commands remain available through the raw driver protocol. The bundled Go reference still uses legacy connection-event IDs and layouts and must be migrated before it can serve as a version 3 controller.

The `ToString`, `PayloadLayerToString`, `ProtocolToString`, `DirectionToString`, `FormatIpv4`, and `FormatIpv6` helpers only format already decoded values.

## Building and testing

### Supported configuration and precautions

This build-and-run procedure is documented **only for Windows 11 Enterprise 26H2, x64**, with **UEFI Secure Boot enabled** and the **`CodeIntegrity-AllowConfigurablePolicy-CustomKernelSigners`** policy manually activated. It uses a custom UEFI Platform Key (PK), a signed Code Integrity policy, and a locally issued kernel-mode signing certificate. It is not a Microsoft/WHQL signing procedure, and it does not establish compatibility with other Windows releases or editions.

The driver supports **release builds only**. A debug build intentionally fails with a compile-time error. The target is fixed to `x86_64-pc-windows-msvc` with `panic=abort`.

> **Before changing the system:** use a development/test machine you administer, with local console access and a tested recovery USB. Back up Windows, the existing EFI policy, and the firmware's Secure Boot keys/databases (PK, KEK, db, and dbx), or establish a vendor-supported way to restore them. Save the BitLocker/device-encryption recovery key outside the machine and suspend protection for the planned firmware/boot changes according to your recovery procedure. An incorrect enforced policy or missing bootloader certificate can prevent Windows from starting. A signed policy is protected against tampering; removing its file is not a general rollback procedure. Review Microsoft's [signed-policy precautions](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/deployment/use-signed-policies-to-protect-appcontrol-against-tampering) before deployment.

**Check OS support before deploying anything:** the existing `REG_DWORD` value `CustomKernelSignerLockedEnabled` must be present under `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Protected`. If it is absent, install the current Windows updates for Windows 11 Enterprise 26H2, reboot, and check again **before copying an enforced policy to EFI**. Do not create the value manually to substitute for missing OS support. If it remains absent, stop this procedure.

Install the [build prerequisites](#build-prerequisites) before starting: `signtool.exe` from the Windows SDK is already needed in step 2. The examples assume the checkout is `C:\portmaster_v3` and Windows is installed in `C:\Windows`.

Use **64-bit Windows PowerShell 5.1 as Administrator** for the certificate, ConfigCI, EFI, and verification commands below. The Windows PowerShell/ConfigCI commands are not Git Bash commands; do not substitute PowerShell 7 for this procedure. Stop at any error rather than continuing with incomplete output.

### Build prerequisites

Install the following software before configuring the policy or building the driver:

| Software | Required components and purpose |
|---|---|
| [Visual Studio or Visual Studio Build Tools](https://visualstudio.microsoft.com/downloads/) | **Desktop development with C++**, including the MSVC x64/x86 compiler/linker and Windows C++ libraries. The scripts currently use the **Visual Studio 18 Enterprise** installation path shown below. Other editions/Build Tools require adjusting that path. |
| [Windows SDK and Windows Driver Kit (WDK)](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) | The current linker script selects **10.0.28000.0**. Install the matching SDK/WDK kernel libraries, the SDK tools **`rc.exe`** and **`signtool.exe`**, and ensure the **KMDF 1.15 x64** libraries are available. Merely installing the user-mode SDK is insufficient. |
| [Rust via rustup](https://rustup.rs/) | Install the **stable MSVC** toolchain on the `x86_64-pc-windows-msvc` host, including Cargo and the `x86_64-pc-windows-msvc` target. The driver's `rust-toolchain` selects `stable`; nightly is not required. Make `%USERPROFILE%\.cargo\bin` available on `PATH`. |
| Windows PowerShell 5.1 | Included with Windows. Used for certificate creation, the built-in **ConfigCI** module, version-resource generation, and `link-dev.ps1`. |
| [Git for Windows](https://gitforwindows.org/) | For obtaining the checkout and for **Git Bash** if using the unit-test command below. |
| CMake **3.15 or newer** and Ninja — **client only** | Needed for the C++ monitor, not for `build-signed.bat`. They can be installed through Visual Studio's **C++ CMake tools for Windows** component. The client requires a C++20-capable compiler. |

After installing Rust, ensure the selected toolchain and target are available:

```powershell
rustup toolchain install stable
rustup target add x86_64-pc-windows-msvc --toolchain stable
```

Open a new shell after installing tools so that `cargo` is on `PATH`. Initial builds need access to crates.io and the pinned `windows-rs` GitHub dependency; driver timestamping also needs access to `http://timestamp.digicert.com`.

**Match the scripts' paths to the installed tools.** The current defaults are:

- `windows_kext\build-signed.bat`: `VCVARS` points to `C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvarsall.bat`.
- `windows_kext\link-dev.ps1`: `$SDK_Version = "10.0.28000.0"`; kernel libraries are under `C:\Program Files (x86)\Windows Kits\10\lib\10.0.28000.0\km\x64`, and KMDF libraries are under `C:\Program Files (x86)\Windows Kits\10\lib\wdf\kmdf\x64\1.15` (`WdfLdr.lib` and `WdfDriverEntry.lib`).
- `kext_client\build.bat`, if building the monitor: its own `VCVARS` points to `C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvars64.bat`.

If the installed edition/version differs, adjust the corresponding paths before building; `build-signed.bat` does not discover arbitrary Visual Studio or WDK installations. Use the matching SDK version in the full SignTool path in step 2 as well. The normal driver build uses the checked-in `windows_kext\c_helper\x64\c_helper.lib`; it does not rebuild the C helper. Go, Python, Perl, and LLVM/Clang are not required for this build path.

### Download the source

After installing [Git for Windows](https://gitforwindows.org/), open a new PowerShell window and clone the complete [windows_kext_mod repository](https://github.com/GerardoKermitToy/windows_kext_mod) into the directory used by the examples:

```powershell
git clone https://github.com/GerardoKermitToy/windows_kext_mod.git 'C:\portmaster_v3'
```

The destination must not already exist or must be empty. If `C:\portmaster_v3` already contains the desired checkout, skip cloning; do not delete or overwrite it. To use a different location, clone into a new directory and replace `C:\portmaster_v3` in all subsequent commands with that path.

Change to the repository root:

```powershell
Set-Location 'C:\portmaster_v3'
```

Keep the repository layout: `windows_kext` contains the driver and signing scripts, while `kext_client` contains the C++ monitor and communicates directly with the driver. Continue with certificate creation below before building and signing the driver.

### 1. Create the local certificates

Change to `windows_kext`; all relative output paths in steps 1 and 2 refer to this directory:

```powershell
Set-Location 'C:\portmaster_v3\windows_kext'
```

Run the following certificate-generation script. It creates a self-signed root CA and two certificates issued by that CA, with exportable private keys in `Cert:\LocalMachine\My`, then exports them to the current directory:

```powershell
$pwd = ConvertTo-SecureString -String "1" -Force -AsPlainText

$cert_params = @{
    Type = 'Custom'
    Subject = 'CN=Localhost Root Certification Authority'
    FriendlyName = 'Localhost Root Certification Authority'
    TextExtension = '2.5.29.19={text}CA=1'
    HashAlgorithm = 'sha512'
    KeyLength = 4096
    KeyAlgorithm = 'RSA'
    KeyUsage = 'CertSign','CRLSign'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(100)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$root_cert = New-SelfSignedCertificate @cert_params

Export-PfxCertificate -Cert $root_cert -FilePath ./localhost-root-ca.pfx -Password $pwd
Export-Certificate -Cert $root_cert -FilePath ./localhost-root-ca.der


$cert_params = @{
    Type = 'Custom'
    Subject = 'CN=Localhost UEFI Platform Key Certificate'
    FriendlyName = 'Localhost UEFI Platform Key Certificate'
    TextExtension = '2.5.29.19={text}CA=0'
    Signer = $root_cert
    HashAlgorithm = 'sha256'
    KeyLength = 2048
    KeyAlgorithm = 'RSA'
    KeyUsage = 'DigitalSignature'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(10)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$pk_cert = New-SelfSignedCertificate @cert_params

Export-PfxCertificate -Cert $pk_cert -FilePath ./localhost-pk.pfx -Password $pwd
Export-Certificate -Cert $pk_cert -FilePath ./localhost-pk.der


$cert_params = @{
    Type = 'CodeSigningCert'
    Subject = 'CN=Localhost Kernel Mode Driver Certificate'
    FriendlyName = 'Localhost Kernel Mode Driver Certificate'
    TextExtension = '2.5.29.19={text}CA=0'
    Signer = $root_cert
    HashAlgorithm = 'sha256'
    KeyLength = 2048
    KeyAlgorithm = 'RSA'
    KeyUsage = 'DigitalSignature'
    KeyExportPolicy = 'Exportable'
    NotAfter = (Get-Date).AddYears(10)
    CertStoreLocation = 'Cert:\LocalMachine\My'
}

$km_cert = New-SelfSignedCertificate @cert_params

Export-PfxCertificate -Cert $km_cert -FilePath ./localhost-km.pfx -Password $pwd
Export-Certificate -Cert $km_cert -FilePath ./localhost-km.der
```

| File pair (`.pfx` / `.der`) | Purpose |
|---|---|
| `localhost-root-ca` | Root CA issuing the PK and KM certificates; its public certificate supplies the driver signing chain |
| `localhost-pk` | Signs `SiPolicy.bin`; its public certificate is enrolled as the UEFI **PK** |
| `localhost-km` | Signs the driver; its public certificate is authorized by the Code Integrity policy for **kernel-mode** code |

The `.der` files contain public certificates; the `.pfx` files also contain **private keys**. Do not commit PFX files or publish them with build artifacts. Keep secure backups, particularly of the root and PK private keys: they control certificate issuance and future policy updates. Do not regenerate the certificates after enrolling the PK/deploying the policy unless you also plan the corresponding trust-policy migration.

> The supplied script uses the example PFX password **`1`**, matching the signing examples below. This is not a secure password for real key storage. If you change it, update the policy-signing command and the PFX password used by `windows_kext\link-dev.ps1` as well.

### 2. Create and sign `SiPolicy.p7b`

Continue in the same elevated Windows PowerShell session and `windows_kext` directory. Generate a single-policy-format Code Integrity policy from the installed system's signing roots, authorize PK-signed policy updates, and add the KM certificate as a kernel-mode signer:

```powershell
New-CIPolicy -FilePath .\SiPolicy.xml -Level RootCertificate -ScanPath C:\Windows\System32\
Set-RuleOption -FilePath .\SiPolicy.xml -Option 3 -Delete
Set-RuleOption -FilePath .\SiPolicy.xml -Option 6 -Delete
Add-SignerRule -FilePath .\SiPolicy.xml -CertificatePath .\localhost-pk.der -Update
Add-SignerRule -FilePath .\SiPolicy.xml -CertificatePath .\localhost-km.der -Kernel
ConvertFrom-CIPolicy -XmlFilePath .\SiPolicy.xml -BinaryFilePath .\SiPolicy.bin
```

- Removing option **3** (`Enabled:Audit Mode`) makes the policy **enforced**, not audit-only.
- Removing option **6** (`Enabled:Unsigned System Integrity Policy`) requires signed policy updates.
- `-Update` authorizes the PK certificate to sign policy updates; it does not authorize that certificate to sign drivers. `-Kernel` authorizes the KM certificate for kernel-mode code.
- `RootCertificate` rules trust signing roots, not just individual scanned files. Conversely, a scan of `System32` may miss required third-party drivers stored elsewhere. Review scan warnings and policy coverage, including boot/storage drivers, before enforcing it. Do not deploy an incomplete policy.

Sign the binary policy using the PK's private key. The full SDK path below assumes Windows SDK **10.0.28000.0**; if a different version is installed, use its actual `x64\signtool.exe` path:

```powershell
& 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.28000.0\x64\signtool.exe' sign /fd sha256 /p7co 1.3.6.1.4.1.311.79.1 /p7 . /f .\localhost-pk.pfx /p 1 /n "Localhost UEFI Platform Key Certificate" .\SiPolicy.bin
```

Only after SignTool succeeds and produces `SiPolicy.bin.p7`, rename that **signed output**, not the unsigned `.bin` file:

```powershell
Move-Item -LiteralPath .\SiPolicy.bin.p7 -Destination .\SiPolicy.p7b
```

Keep `SiPolicy.xml`, the certificates, and the signed policy for recovery and future updates. These steps describe initial deployment: do not overwrite an existing signed policy without a planned update signed by an authorized update signer.

### 3. Copy the signed policy to the EFI System Partition

Use a free drive letter (`X:` in this example) and mount the EFI System Partition of the Windows installation being configured:

```powershell
mountvol.exe X: /S
```

If `X:\EFI\Microsoft\Boot\SiPolicy.p7b` already exists, **stop and back it up** before planning a replacement. On a multi-boot/multi-disk machine, verify that this is the correct EFI partition. For a new deployment, copy the signed file:

```powershell
Copy-Item -LiteralPath .\SiPolicy.p7b -Destination 'X:\EFI\Microsoft\Boot\SiPolicy.p7b'
```

Remove the temporary drive-letter mount:

```powershell
mountvol.exe X: /D
```

Complete the offline registry and firmware changes below **before the next startup of the target Windows installation**.

### 4. Enable `CustomKernelSigners` in the offline SYSTEM hive

The required value in the target Windows installation is:

```text
Key:   HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\CI\Protected
Value: CustomKernelSignerLockedEnabled
Type:  REG_DWORD
Data:  1
```

The value must already exist, as checked before policy deployment. Do not create it manually if it is missing; the required Windows updates must be installed before starting this procedure.

This protected value cannot be changed from the running target system. Do not change ownership/permissions of the live `CI\Protected` key. Instead, load the target system's registry hive from another Windows installation or a trusted Windows PE/live USB:

1. Fully shut down the target Windows installation; do not leave it hibernated or use a Fast Startup shutdown. Boot the other Windows/Windows PE environment. Verify beforehand that the recovery media can boot with the intended Secure Boot configuration.
2. Locate the target Windows volume. Its drive letter may differ from normal; the example below uses **`D:\Windows`**. If BitLocker is enabled, unlock that volume with its recovery key. Back up `D:\Windows\System32\Config\SYSTEM` and its associated transaction logs before editing.
3. Start **Registry Editor (`regedit.exe`) as Administrator** in the recovery environment. Select **`HKEY_LOCAL_MACHINE`**, then **File → Load Hive**. Open **`D:\Windows\System32\Config\SYSTEM`** and give it the temporary name **`OfflineSYSTEM`**. Do not edit the recovery environment's own SYSTEM hive.
4. Open **`HKEY_LOCAL_MACHINE\OfflineSYSTEM\Select`** and inspect the DWORD values **`Current`** and **`Default`**. `Current` identifies the last active control set; `Default` selects the control set for the next normal startup. Usually both are `1`, meaning **`ControlSet001`**. For `Default = 2`, use `ControlSet002`, and so on. Do not assume `ControlSet001` without checking. An offline hive has no live `CurrentControlSet` alias.
5. In the control set selected for the next normal startup, open **`Control\CI\Protected`**. For `Default = 1`, the complete offline path is:

   ```text
   HKEY_LOCAL_MACHINE\OfflineSYSTEM\ControlSet001\Control\CI\Protected
   ```

   Double-click the existing **`CustomKernelSignerLockedEnabled`** value, confirm it is **`REG_DWORD`**, and set **Value data** to **`1`**. Decimal or hexadecimal is equivalent for this value. If the value is missing, do not create it; return to the Windows-update/support check above.
6. Select **`HKEY_LOCAL_MACHINE\OfflineSYSTEM`**, then **File → Unload Hive**, and confirm. This saves the changes and releases the hive. Close Registry Editor and shut down the recovery environment.

### 5. Enroll the custom PK and verify Secure Boot

Copy the public **`localhost-pk.der`** certificate to a firmware-readable USB drive (typically FAT32). Do not put the PFX/private keys on that drive. Enter the machine's UEFI/BIOS settings:

1. Switch Secure Boot key management from **Standard Mode** to **Custom Mode**. The exact menu names and enrollment procedure depend on the firmware vendor.
2. In **Platform Key (PK)** management, replace/enroll the PK using **`localhost-pk.der`**, the same certificate whose private key signed `SiPolicy.p7b`. Enrolling this custom PK is **required for the driver-signing procedure described here**, regardless of firmware version. This certificate belongs in **PK**, not in db or KEK. The KM driver certificate is authorized by the CI policy and does not need to be enrolled as the firmware PK.
3. Preserve the existing **KEK, db, and dbx** entries needed to boot Windows and maintain revocations. Do not use a blanket **Clear all Secure Boot keys** operation. Ensure db trusts the certificate chain of the installed Windows boot manager.
4. Before booting Windows, check the Microsoft certificates in KEK and db and, if needed, add the certificates described below.
5. Leave **Secure Boot enabled and active**, save the firmware settings, and boot the configured Windows installation. **Custom Mode is not the same as disabling Secure Boot**; the machine must not remain in Setup Mode without an enrolled PK.

**Microsoft KEK and db certificate updates.** Manually adding these certificates is particularly relevant on some systems with **AMI BIOS/UEFI**. On newer firmware the necessary certificates may already be present, so adding them again may not be necessary. Check the actual firmware entries rather than relying on the firmware manufacturer or age alone. Microsoft's [Secure Boot certificate-expiration and CA-update guidance](https://support.microsoft.com/en-us/servicing/os/secure-boot/2025/06/windows-secure-boot-certificate-expiration-and-ca-updates) explains the transition.

When an update is needed, download the public DER certificates from the Microsoft repository, copy them to the firmware-readable USB drive, and use the firmware's Secure Boot key-management menus to **append** them to the indicated stores:

- **KEK** — [`microsoft corporation kek 2k ca 2023.der`](https://github.com/microsoft/secureboot_objects/tree/main/PreSignedObjects/KEK/Certificates). This is a Key Exchange Key certificate for authorizing Secure Boot database updates.
- **db** — from the [Microsoft db certificates directory](https://github.com/microsoft/secureboot_objects/tree/main/PreSignedObjects/DB/Certificates):
  - `windows uefi ca 2023.der` — Windows bootloaders;
  - `microsoft option rom uefi ca 2023.der` — third-party option ROMs;
  - `microsoft uefi ca 2023.der` — third-party bootloaders and EFI applications.

In practice, adding **only `windows uefi ca 2023.der` to db** is sufficient for a Windows boot manager signed by that CA to boot, provided the rest of its boot chain is trusted and not revoked. The other db certificates cover third-party bootloaders, EFI applications, and option ROMs; the KEK certificate is for database updates. A Windows-only boot test does not establish that those other components or future certificate updates will work.

Append only certificates appropriate for the machine. Do not replace the entire KEK or db, remove dbx revocations, or put Microsoft KEK/db certificates in the PK slot. Firmware menus and accepted file formats vary; follow the manufacturer's instructions if direct DER import is not supported.

After Windows starts, verify from an elevated Windows PowerShell session:

```powershell
Confirm-SecureBootUEFI
```

The result must be **`True`**. Then verify the live registry value:

```powershell
Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Protected' -Name 'CustomKernelSignerLockedEnabled'
```

The result must be **`1`**. If either check fails, resolve the system/firmware configuration before trying to load the driver. These checks are prerequisites, not proof that a particular `.sys` file will be admitted by kernel Code Integrity.

### 6. Build and sign the driver

Build and sign the `.sys` file with:

```powershell
& 'C:\portmaster_v3\windows_kext\build-signed.bat'
```

The batch file changes to its own directory, builds `driver\target\x86_64-pc-windows-msvc\release\driver.lib` with `cargo build --release`, initializes the x64 Visual Studio environment, generates/compiles the version resource, and invokes `link-dev.ps1` to link and sign **`C:\portmaster_v3\windows_kext\portmaster-kext.sys`**.

The current signing command in `link-dev.ps1` uses:

- **`localhost-km.pfx`**, subject **`Localhost Kernel Mode Driver Certificate`**, to sign the driver;
- **`localhost-root-ca.der`** as the additional chain certificate;
- PFX password **`1`**, SHA-256, and the DigiCert timestamp service.

Keep those files in `windows_kext`, or deliberately update the signing command if using different locations/passwords. `localhost-pk.pfx` signs the policy in step 2, **not** the driver. The batch file builds/signs the driver; it does not enroll firmware keys, activate `CustomKernelSigners`, deploy the policy, or load the driver.

A successful build/signature operation, or even a successful `signtool verify /pa` Authenticode check, is not proof that Windows kernel Code Integrity will admit the driver. Use the bounded monitor run below to check actual loading under the configured policy. Authenticode chain validation also depends on certificate-store trust; the custom kernel-admission setup is defined by the signed policy and enrolled PK, not just the ordinary certificate store.

### Unit tests and C++ client

Run the driver unit tests from Git Bash with:

```bash
cd /c/portmaster_v3/windows_kext/driver && RUSTFLAGS="" cargo test --release
```

Build the C++ client/monitor from PowerShell with:

```powershell
& 'C:\portmaster_v3\kext_client\build.bat'
```

With the default Ninja build, the monitor is `C:\portmaster_v3\kext_client\build\kext_monitor.exe`. If CMake falls back to a multi-configuration generator, the executable may be under `build\Release` instead. Run it **as Administrator**, always with **`--duration`** for a bounded test and with the explicit driver path:

```powershell
& 'C:\portmaster_v3\kext_client\build\kext_monitor.exe' --duration 10 'C:\portmaster_v3\windows_kext\portmaster-kext.sys'
```

The monitor creates/starts the driver service itself, opens the device, and on normal completion closes the device, stops/unloads the driver, and removes its service. **Do not create the service manually.** The default verdict is `PermanentAccept`; avoid global blocking/drop verdicts for an initial smoke test. Wait for the timed run to finish and clean up; do not forcibly kill the process or stop its service while the device handle is open. Do not run the monitor without a duration limit for unattended tests.

## License

This project is distributed under the [GNU General Public License v3](LICENSE).
