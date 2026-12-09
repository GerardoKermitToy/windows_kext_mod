use alloc::{format, string::String, vec::Vec};
use core::{
    ffi::c_void,
    sync::atomic::{AtomicPtr, AtomicU32, Ordering},
};
use likely_stable::unlikely;
use num_traits::FromPrimitive;
use protocol::{
    command::{CommandParseError, CommandType},
    info::Info,
};
use smoltcp::wire::{IpAddress, IpProtocol, Ipv4Address, Ipv6Address};
use wdk::{
    driver::Driver,
    filter_engine::{
        app_interface::AppInterfacePolicies,
        callout_data::{CalloutData, ClassifyDefer},
        net_buffer::{NetBufferList, NetworkAllocator},
        packet::{InjectInfo, InjectionPath, Injector},
        FilterEngine, UnregisterCalloutsResult,
    },
    ioqueue,
    irp_helpers::{ReadRequest, WriteRequest},
    passive_mutex::PassiveMutex,
    rw_spin_lock::RwSpinLock,
};

use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_INVALID_DEVICE_STATE, STATUS_INVALID_PARAMETER,
};

use crate::{
    address_monitor::{self, AddressMonitor},
    array_holder::ArrayHolder,
    bandwidth::Bandwidth,
    callouts,
    connection_cache::ConnectionCache,
    connection_map::Key,
    dbg, err,
    event_queue::EventQueue,
    icmp_echo_cache::IcmpEchoCache,
    id_cache::{ConnectionMetadata, IdCache, PendingPacket},
    logger,
    process_monitor::ProcessMonitor,
    tcp_closure_cache::{PendingTcpClosure, TcpClosureCache},
    tcp_endpoint_cache::{TcpEndpointCache, TcpEndpointConnection},
    udp_endpoint_cache::UdpEndpointCache,
    udp_flow_cache::{UdpFlowCache, UdpFlowRegistration},
};

pub enum Packet {
    /// One independently decided network-layer packet.
    Network(NetBufferList, InjectInfo),
    /// Temporary owner used only while a WFP NBL batch is being cloned
    /// or split into independent pending requests.
    NetworkBatch(Vec<NetBufferList>, InjectInfo),
    AleLayer(ClassifyDefer),
}

impl Packet {
    /// Returns whether applying a verdict requires a passive-level WFP
    /// management transaction before the saved packet can be reinjected.
    fn requires_reauthorization(&self) -> bool {
        matches!(
            self,
            Self::AleLayer(defer) if defer.is_reauthorization()
        )
    }

    /// Returns whether this packet remains independently deliverable after its
    /// socket connection has ended.
    ///
    /// Outbound UDP network/ALE clones contain the complete IP datagram and
    /// can be injected after their socket closes. Other ALE and inbound packets
    /// still depend on their live connection lifecycle.
    pub(crate) fn survives_connection_end(&self, key: &Key) -> bool {
        key.protocol == IpProtocol::Udp
            && match self {
                Self::Network(_, info) | Self::NetworkBatch(_, info) => !info.inbound,
                Self::AleLayer(defer) => defer
                    .packet_list()
                    .is_some_and(|packet| packet.is_endpoint_independent()),
            }
    }
}

/// Keeps an ID visible as in-progress until its userspace verdict has been fully
/// applied. Endpoint closure snapshots include these claimed requests as well as
/// IDs still waiting in the packet cache.
struct PendingRequestGuard<'a> {
    device: &'a Device,
    id: u64,
}

impl Drop for PendingRequestGuard<'_> {
    fn drop(&mut self) {
        self.device.finish_pending_request(self.id);
    }
}

pub(crate) struct CommandWriteError {
    pub(crate) status: NTSTATUS,
    pub(crate) bytes_processed: usize,
}

impl CommandWriteError {
    fn new(status: NTSTATUS, bytes_processed: usize) -> Self {
        Self {
            status,
            bytes_processed,
        }
    }
}

// Device Context
pub struct Device {
    pub(crate) address_monitor: AddressMonitor,
    pub(crate) filter_engine: PassiveMutex<FilterEngine>,
    app_interfaces: PassiveMutex<AppInterfacePolicies>,
    /// Serializes the complete event-stream read transaction: consuming a saved
    /// fragment, waiting for/dequeuing records, and publishing the next fragment.
    /// A spin lock cannot protect this state because an empty stream may wait.
    read_stream: PassiveMutex<ArrayHolder>,
    pub(crate) event_queue: EventQueue, // Queue for events to user-space
    pub(crate) process_monitor: ProcessMonitor,
    pub(crate) packet_cache: RwSpinLock<IdCache>, // Cache of pending packets waiting for verdict
    pub(crate) connection_cache: ConnectionCache, // Cache of connections and their verdicts
    /// Exact TCP connection generations keyed by WFP transport endpoint handle.
    /// Endpoint closure consumes this identity instead of resolving a reused tuple.
    pub(crate) tcp_endpoint_cache: RwSpinLock<TcpEndpointCache>,
    /// TCP endpoint-closure classifications delayed until the packet requests
    /// already queued for that flow have finished.
    tcp_closure_cache: RwSpinLock<TcpClosureCache>,
    /// UDP remote tuples grouped by WFP transport endpoint handle. A UDP socket
    /// receives one endpoint-closure indication regardless of its remote peers.
    pub(crate) udp_endpoint_cache: RwSpinLock<UdpEndpointCache>,
    /// Contexts currently owned by WFP for per-peer UDP ALE flows.
    pub(crate) udp_flow_cache: UdpFlowCache,
    /// (remote address, echo identifier, sequence) -> identity of the request.
    /// An inbound echo reply has no process of its own to read, so it is matched
    /// against the outbound request that caused it.
    pub(crate) icmp_echo_cache: RwSpinLock<IcmpEchoCache>,
    pub(crate) injector: Injector,
    pub(crate) network_allocator: NetworkAllocator,
    /// Each protocol/address-family map owns its own spin lock, so unrelated
    /// packet callbacks do not serialize on one global bandwidth lock.
    pub(crate) bandwidth_stats: Bandwidth,
    /// File object for the one accepted user-mode device open. The pointer is an
    /// opaque identity token; it is never dereferenced. A rejected CREATE gets a
    /// different file object, so its CLEANUP cannot release the active owner.
    pub(crate) owner_file_object: AtomicPtr<c_void>,
    /// PID belonging to `owner_file_object`, used by callouts to recognize the
    /// current Portmaster process. Zero means that no device open is accepted.
    pub(crate) owner_pid: AtomicU32,
}

// Every mutable field is owned by its synchronization primitive. The resource
// wrappers in wdk expose their cross-thread contracts individually, so Device's
// auto-traits are checked field by field rather than bypassed with a blanket impl.

/// Sends a final asynchronous WFP injection failure through the driver's existing
/// log ring. WFP can invoke this callback at `DISPATCH_LEVEL`; `err!` allocates its
/// bounded record from nonpaged pool and publishes it under `RwSpinLock`, without
/// a pageable or waitable operation or any reference to `Device` state. The
/// injection-handle destroy path drains every completion before the image unloads.
///
/// # Safety
///
/// `Injector` calls this only while the driver image and its static log ring remain
/// live, at an IRQL no higher than `DISPATCH_LEVEL`.
unsafe fn report_injection_failure(path: InjectionPath, status: NTSTATUS, packet: Option<&[u8]>) {
    if let Some(header) = packet.filter(|data| data.len() >= 20 && data[0] >> 4 == 4) {
        let source =
            smoltcp::wire::Ipv4Address::new(header[12], header[13], header[14], header[15]);
        let destination =
            smoltcp::wire::Ipv4Address::new(header[16], header[17], header[18], header[19]);
        let id = u16::from_be_bytes([header[4], header[5]]);
        err!(
            "asynchronous WFP {} injection failed: NTSTATUS({:#010x}) IPv4 id={} proto={} {} -> {}",
            path.as_str(),
            status as u32,
            id,
            header[9],
            source,
            destination
        );
    } else if let Some(header) = packet.filter(|data| data.len() >= 40 && data[0] >> 4 == 6) {
        let ipv6 = smoltcp::wire::Ipv6Packet::new_unchecked(header);
        let headers = crate::ipv6_packet::walk_ipv6_headers(header, false);
        // This bounded fingerprint correlates controlled tests with their event
        // payloads; it is not a globally unique or security-sensitive packet ID.
        let fingerprint = header
            .iter()
            .take(128)
            .fold(0xcbf29ce484222325_u64, |hash, byte| {
                (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
            });
        let icmp_type = if headers.resolved && headers.protocol == smoltcp::wire::IpProtocol::Icmpv6
        {
            header.get(headers.transport_offset).copied()
        } else {
            None
        };
        err!(
            "asynchronous WFP {} injection failed: NTSTATUS({:#010x}) IPv6 proto={} type={:?} {} -> {} len={} fingerprint={:016x}",
            path.as_str(),
            status as u32,
            u8::from(headers.protocol),
            icmp_type,
            ipv6.src_addr(),
            ipv6.dst_addr(),
            header.len(),
            fingerprint
        );
    } else {
        err!(
            "asynchronous WFP {} injection failed: NTSTATUS({:#010x})",
            path.as_str(),
            status as u32
        );
    }
}

impl Device {
    /// Builds the Device-owned resources without registering WFP callouts or filters.
    /// Filtering is activated separately after the complete Device is published.
    pub fn new(driver: &Driver) -> Result<Self, String> {
        // Complete standalone allocations before creating the FilterEngine. If any
        // resource is unavailable, DriverEntry fails before WFP registration.
        let injector = Injector::new_with_failure_callback(Some(report_injection_failure))
            .map_err(|err| format!("injector error: {}", err))?;
        let network_allocator =
            NetworkAllocator::new().map_err(|err| format!("network allocator error: {}", err))?;
        let read_stream = PassiveMutex::new(ArrayHolder::default())
            .map_err(|err| format!("read stream lock error: {}", err))?;
        let process_monitor = ProcessMonitor::new()?;
        let address_monitor = AddressMonitor::new()?;
        let app_interfaces = PassiveMutex::new(AppInterfacePolicies::new())
            .map_err(|err| format!("app interface lock error: {}", err))?;

        let filter_engine = FilterEngine::new(driver, 0x7dab1057_8e2b_40c4_9b85_693e381d7896)
            .map_err(|err| alloc::format!("filter engine error: {}", err))?;
        // Initialize the passive-level lock before publishing the Device. WFP
        // filters are committed separately, after the complete Device has been
        // stored in the global pointer.
        let filter_engine = PassiveMutex::new(filter_engine)
            .map_err(|err| format!("filter engine lock error: {}", err))?;

        Ok(Self {
            address_monitor,
            filter_engine,
            app_interfaces,
            read_stream,
            event_queue: EventQueue::new(), // Queue for events to user-space
            process_monitor,
            packet_cache: RwSpinLock::new(IdCache::new()), // Cache of pending packets waiting for verdict
            connection_cache: ConnectionCache::new(),
            tcp_endpoint_cache: RwSpinLock::new(TcpEndpointCache::new()),
            tcp_closure_cache: RwSpinLock::new(TcpClosureCache::new()),
            udp_endpoint_cache: RwSpinLock::new(UdpEndpointCache::new()),
            udp_flow_cache: UdpFlowCache::new(),
            icmp_echo_cache: RwSpinLock::new(IcmpEchoCache::new()),
            injector,
            network_allocator,
            bandwidth_stats: Bandwidth::new(),
            owner_file_object: AtomicPtr::new(core::ptr::null_mut()),
            owner_pid: AtomicU32::new(0),
        })
    }

    /// Registers and activates all WFP state after the complete Device has been
    /// published. Runtime callbacks can begin as soon as the FWPM transaction is
    /// committed, so publication must precede this call.
    pub fn start_filtering(&self) -> Result<(), String> {
        let mut filter_engine = self
            .filter_engine
            .lock()
            .map_err(|err| format!("failed to acquire filter engine: {}", err))?;
        filter_engine.commit(callouts::get_callout_vec())
    }

    pub(crate) fn refresh_local_addresses(&self) -> Result<(), NTSTATUS> {
        let addresses = address_monitor::local_address_ranges()?;
        self.app_interfaces
            .lock()
            .map_err(|_| STATUS_INVALID_DEVICE_STATE)?
            .update_addresses(addresses)
    }

    pub(crate) fn set_app_policy(&self, command: CommandType, payload: &[u8]) -> Result<(), NTSTATUS> {
        let mut policies = self.app_interfaces.lock().map_err(|_| STATUS_INVALID_DEVICE_STATE)?;
        match command {
            CommandType::SetAppInterface => {
                let command = protocol::command::parse_set_app_interface(payload).ok_or(STATUS_INVALID_PARAMETER)?;
                policies.set(command.app_id, command.luid)
            }
            CommandType::SetAppSourceV4 => {
                let command = protocol::command::parse_set_app_source_v4(payload).ok_or(STATUS_INVALID_PARAMETER)?;
                policies.set_source_v4(command.app_id, command.source_address)
            }
            CommandType::SetAppSourceV6 => {
                let command = protocol::command::parse_set_app_source_v6(payload).ok_or(STATUS_INVALID_PARAMETER)?;
                policies.set_source_v6(command.app_id, command.source_address)
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    pub(crate) fn stop_app_interface_policies(&self) {
        loop {
            let result = self
                .app_interfaces
                .lock()
                .map_err(|_| STATUS_INVALID_DEVICE_STATE)
                .and_then(|mut policies| policies.close());
            match result {
                Ok(()) => return,
                Err(status) => err!(
                    "failed to close app interface policies: NTSTATUS({:#010x})",
                    status as u32
                ),
            }
            wdk::utils::sleep_ms(1);
        }
    }

    /// Returns whether the nonzero PID belongs to the current device-handle owner.
    pub fn is_owner_pid(&self, pid: u32) -> bool {
        let p = self.owner_pid.load(Ordering::Acquire);
        p != 0 && p == pid
    }

    /// Removal waits for all process callbacks before their Device state can be
    /// cleared or reclaimed. Never continue teardown with a registered callback.
    pub(crate) fn stop_process_monitor(&self, shutdown: bool) {
        while let Err(status) = self.process_monitor.stop(&self.event_queue, shutdown) {
            err!(
                "failed to stop process monitor: NTSTATUS({:#010x})",
                status as u32
            );
            wdk::utils::sleep_ms(1);
        }
    }

    /// Marks reads waiting for an event so the owning handle's cleanup can
    /// finish. Signaling the cancellation event wakes blocked reads immediately.
    pub fn cancel_read_waiters(&self) {
        self.event_queue.cancel_waiters();
    }

    /// Clears the read cancellation state after all reads from the previous
    /// owner have returned and a new owner has been installed.
    pub fn reset_read_cancellation(&self) {
        self.event_queue.reset_cancellation();
    }

    /// Reauthorizes existing ALE flows after a cache policy change.
    ///
    /// WFP management APIs require PASSIVE_LEVEL. Keep this operation behind a
    /// passive-level mutex rather than the spin lock used by packet-path state;
    /// the caller must be a PASSIVE_LEVEL dispatch path (normally a user write).
    fn reset_filters(&self) -> Result<(), String> {
        let mut filter_engine = self
            .filter_engine
            .lock()
            .map_err(|err| format!("failed to acquire filter engine: {}", err))?;
        filter_engine.reset_all_filters()
    }

    /// Reauthorization is already covered when another passive worker owns the
    /// WFP transaction. Preserve the old behavior for a deferred ALE verdict:
    /// the cached verdict is visible to the next classification even when this
    /// particular reset loses the transaction race.
    fn reset_filters_for_defer(&self) -> Result<(), String> {
        match self.reset_filters() {
            Err(err) if err.contains("STATUS_FWP_TXN_IN_PROGRESS") => Ok(()),
            result => result,
        }
    }

    /// Aborts the one active WFP UDP flow tracked for an exact five-tuple.
    ///
    /// The cache lock is released before entering WFP. `FwpsFlowAbort0` may
    /// synchronously invoke our flow-delete callback, which needs that same lock.
    /// The native status and a missing/raced flow are deliberately ignored: this
    /// is a best-effort control command whose public operation always succeeds.
    fn abort_udp_flow(&self, key: Key, instance_id: Option<u64>) {
        if key.protocol != IpProtocol::Udp {
            return;
        }
        let Some(flow_id) = self.udp_flow_cache.find_active_flow_id(&key, instance_id) else {
            return;
        };
        wdk::filter_engine::flow::abort(flow_id);
    }

    pub(crate) fn abort_udp_flow_v4(&self, command: protocol::command::AbortUdpFlowV4) {
        self.abort_udp_flow(Key {
            protocol: IpProtocol::Udp,
            local_address: IpAddress::Ipv4(Ipv4Address::from_octets(command.local_address)),
            local_port: command.local_port,
            remote_address: IpAddress::Ipv4(Ipv4Address::from_octets(command.remote_address)),
            remote_port: command.remote_port,
        }, None);
    }

    pub(crate) fn abort_udp_flow_v6(&self, command: protocol::command::AbortUdpFlowV6) {
        self.abort_udp_flow(Key {
            protocol: IpProtocol::Udp,
            local_address: IpAddress::Ipv6(Ipv6Address::from_octets(command.local_address)),
            local_port: command.local_port,
            remote_address: IpAddress::Ipv6(Ipv6Address::from_octets(command.remote_address)),
            remote_port: command.remote_port,
        }, None);
    }

    /// Applies a user-space verdict to a saved packet.
    ///
    /// A reauthorization marker is created only for an ALE indication that could
    /// not be pended. Reset the filters before consuming that marker so an IRQL
    /// failure cannot strand its packet after ownership has left the cache.
    fn inject_verdict_packet(&self, packet: Packet, blocked: bool) -> Result<(), String> {
        #[cfg(feature = "perf-etw")]
        let mut perf_span = wdk::perf::Span::new(wdk::perf::Operation::Inject, blocked as u64);
        #[cfg(feature = "perf-etw")]
        perf_span.set_result(1, 0);
        if packet.requires_reauthorization() {
            self.reset_filters_for_defer()?;
        }
        let result = self.inject_packet(packet, blocked);
        #[cfg(feature = "perf-etw")]
        perf_span.set_result(result.is_err() as u64, 0);
        result
    }

    fn write_buffer(read_request: &mut ReadRequest, info: Info, read_stream: &mut ArrayHolder) {
        let bytes = info.as_bytes();
        let count = read_request.write(bytes);

        // Check if the full buffer was written.
        if count < bytes.len() {
            // Save the leftovers for later while the same stream transaction is
            // still exclusively owned by this read.
            read_stream.save(&bytes[count..]);
        }
    }

    /// Discards a partial record after every read admitted for the old owner has
    /// returned. A replacement handle must always begin at a record boundary.
    pub(crate) fn clear_read_leftover(&self) -> Result<(), String> {
        let mut read_stream = self
            .read_stream
            .lock()
            .map_err(|err| format!("failed to lock read stream: {}", err))?;
        read_stream.clear();
        Ok(())
    }

    /// Called when handle. Read is called from user-space.
    pub fn read(&self, read_request: &mut ReadRequest) -> NTSTATUS {
        #[cfg(feature = "perf-etw")]
        let _perf_span =
            wdk::perf::Span::new(wdk::perf::Operation::Read, read_request.free_space() as u64);
        // Keep one exclusive owner across the entire operation. Locking only the
        // individual load/save calls permits two overlapped reads to consume the
        // same logical stream concurrently and overwrite each other's fragment.
        let mut read_stream = match self.read_stream.lock() {
            Ok(read_stream) => read_stream,
            Err(err) => {
                err!("failed to lock read stream: {}", err);
                return read_request.fail(STATUS_INVALID_DEVICE_STATE);
            }
        };

        if let Some(data) = read_stream.load() {
            // There are leftovers from previous request.
            let count = read_request.write(&data);

            // Check if full command was written.
            if count < data.len() {
                // Save the leftovers for later.
                read_stream.save(&data[count..]);
            }
        } else {
            // Nothing left from before. Wait for the next record.
            match self.event_queue.wait_and_pop_cancellable() {
                Ok(info) => {
                    Self::write_buffer(read_request, info, &mut read_stream);
                }
                Err(ioqueue::Status::Timeout) => {
                    // Timeout. This will only trigger if pop function is called with timeout.
                    return read_request.timeout();
                }
                Err(ioqueue::Status::Cancelled) => {
                    // The owning file object was cleaned up while this
                    // synchronous wait was blocked.
                    return read_request.cancelled();
                }
                Err(err) => {
                    // Queue failed. Send EOF, to notify user-space. Usually happens on rundown.
                    err!("failed to pop value: {}", err);
                    return read_request.end_of_file();
                }
            }
        }

        // Check if we have more space. InfoType + data_size == 5 bytes
        while read_request.free_space() > 5 {
            match self.event_queue.pop() {
                Ok(info) => {
                    Self::write_buffer(read_request, info, &mut read_stream);
                }
                Err(_) => {
                    break;
                }
            }
        }
        read_request.complete()
    }

    /// Applies commands in buffer order until the write is exhausted or one is invalid.
    /// Commands completed before an error remain applied.
    pub(crate) fn write(&self, write_request: &WriteRequest) -> Result<(), CommandWriteError> {
        let mut remaining = write_request.get_buffer();
        if unlikely(remaining.is_empty()) {
            err!("Rejecting empty command write");
            return Err(CommandWriteError::new(STATUS_INVALID_PARAMETER, 0));
        }

        let mut offset = 0;
        while !remaining.is_empty() {
            let (command, payload, next) = match protocol::command::split_first_command(remaining) {
                Ok(command) => command,
                Err(CommandParseError::Empty) => {
                    err!("Missing command at byte {}", offset);
                    return Err(CommandWriteError::new(STATUS_INVALID_PARAMETER, offset));
                }
                Err(CommandParseError::UnknownType(command)) => {
                    err!("Unknown command number {} at byte {}", command, offset);
                    return Err(CommandWriteError::new(STATUS_INVALID_PARAMETER, offset));
                }
                Err(CommandParseError::InvalidPayloadLength { command }) => {
                    err!("Invalid {:?} payload length at byte {}", command, offset);
                    return Err(CommandWriteError::new(STATUS_INVALID_PARAMETER, offset));
                }
                Err(CommandParseError::TruncatedPayload {
                    command,
                    expected,
                    actual,
                }) => {
                    err!(
                        "Truncated {:?} command at byte {}: expected {} payload bytes, received {}",
                        command,
                        offset,
                        expected,
                        actual
                    );
                    return Err(CommandWriteError::new(STATUS_INVALID_PARAMETER, offset));
                }
            };

            if let Err(status) =
                self.apply_command(command, payload, write_request.get_file_object())
            {
                return Err(CommandWriteError::new(status, offset));
            }
            offset += 1 + payload.len();
            remaining = next;
        }

        Ok(())
    }

    fn apply_command(
        &self,
        command: CommandType,
        payload: &[u8],
        file_object: *mut c_void,
    ) -> Result<(), NTSTATUS> {
        match command {
            CommandType::SetAppInterface | CommandType::SetAppSourceV4 | CommandType::SetAppSourceV6 => {
                crate::entry::set_app_policy(self, file_object, command, payload)?
            }
            CommandType::SetAuthorizeOutboundUdpAtAle => {
                let enabled = protocol::command::parse_boolean(payload)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                crate::ale_callouts::set_authorize_outbound_udp_at_ale(enabled);
            }
            CommandType::SetInboundUdpPidFallback => {
                let enabled = protocol::command::parse_boolean(payload)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                crate::registry_settings::set_inbound_udp_pid_fallback_enabled(enabled);
            }
            CommandType::AbortUdpFlowV4 => {
                let command = protocol::command::parse_abort_udp_flow_v4(payload)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                self.abort_udp_flow_v4(command);
            }
            CommandType::AbortUdpFlowV6 => {
                let command = protocol::command::parse_abort_udp_flow_v6(payload)
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                self.abort_udp_flow_v6(command);
            }
            CommandType::Shutdown => {
                wdk::dbg!("Shutdown command");
                self.shutdown();
            }
            CommandType::StartProcessMonitoring => {
                crate::entry::restart_process_monitor(self)?;
            }
            CommandType::Verdict => {
                let Some(verdict) = protocol::command::parse_verdict(payload) else {
                    // The length was checked above; keep this guard in case the
                    // parser and command table ever diverge.
                    err!("Failed to decode Verdict command");
                    return Err(STATUS_INVALID_PARAMETER);
                };
                #[cfg(feature = "perf-etw")]
                let mut perf_span = wdk::perf::Span::new(wdk::perf::Operation::Verdict, verdict.id);
                #[cfg(feature = "perf-etw")]
                perf_span.set_result(verdict.verdict as u64, 3);
                let Some(action): Option<crate::connection::Verdict> =
                    FromPrimitive::from_u8(verdict.verdict)
                else {
                    // Validate the action before consuming this command's pending
                    // packet. Earlier commands from the same write remain applied.
                    err!("invalid verdict value: {}", verdict.verdict);
                    return Err(STATUS_INVALID_PARAMETER);
                };

                #[cfg(feature = "perf-etw")]
                perf_span.set_result(verdict.verdict as u64, 0);
                wdk::dbg!("Verdict command");
                // Received verdict decision for a specific connection.
                let (packet, issued_id) = {
                    let mut packet_cache = self.packet_cache.write_lock();
                    let packet = packet_cache.pop_id(verdict.id);
                    let issued_id = packet.is_none() && packet_cache.was_issued_id(verdict.id);
                    (packet, issued_id)
                };
                if let Some(PendingPacket {
                    key,
                    packet,
                    connection_instance_id,
                    #[cfg(feature = "perf-etw")]
                    perf_stamp,
                }) = packet
                {
                    #[cfg(feature = "perf-etw")]
                    wdk::perf::request_received(
                        verdict.id,
                        perf_stamp,
                        u8::from(key.protocol),
                        if matches!(key.local_address, IpAddress::Ipv4(_)) {
                            4
                        } else {
                            6
                        },
                        verdict.verdict,
                    );
                    let _request_guard = PendingRequestGuard {
                        device: self,
                        id: verdict.id,
                    };
                    dbg!("Verdict received {}: {}", key, action);
                    // A connection verdict belongs to the exact cache instance that
                    // queued this packet. If endpoint/flow cleanup already ended it,
                    // never apply the decision to a tuple replacement. Packets that
                    // depend on the endpoint are completed as blocked; an outbound
                    // UDP IP clone remains independently deliverable and is
                    // handled below as a packet-only decision.
                    let packet_survives_connection_end = packet.survives_connection_end(&key);
                    if let Some(instance_id) = connection_instance_id {
                        match self.connection_cache.update_connection_instance(
                            key,
                            instance_id,
                            action,
                        ) {
                            Some(()) => {}
                            None if packet_survives_connection_end => {
                                // Endpoint closure does not revoke a captured outbound
                                // UDP datagram. Apply the verdict to this clone only,
                                // without caching it against a tuple that may already
                                // belong to a replacement socket.
                                dbg!(
                                    "completing outbound UDP packet after connection instance {} ended: {}",
                                    instance_id,
                                    key
                                );
                            }
                            None => {
                                #[cfg(feature = "perf-etw")]
                                perf_span.set_result(verdict.verdict as u64, 4);
                                dbg!(
                                    "discarding stale verdict for ended connection instance {}: {}",
                                    instance_id,
                                    key
                                );
                                if let Err(err) = self.inject_packet(packet, true) {
                                    err!("failed to complete stale packet: {}", err);
                                }
                                return Ok(());
                            }
                        }
                    }

                    // Only a refused initial receive/accept has no native lifetime
                    // left to close it. Reauthorization and packet verdicts keep theirs.
                    let rollback_endpoint = match &packet {
                        Packet::AleLayer(defer)
                            if !defer.is_reauthorization()
                                && matches!(action, crate::connection::Verdict::Drop
                                    | crate::connection::Verdict::PermanentDrop
                                    | crate::connection::Verdict::Block
                                    | crate::connection::Verdict::PermanentBlock) =>
                        {
                            defer.packet_list().and_then(|packet| packet.inbound_endpoint())
                        }
                        _ => None,
                    };
                    let abort_udp_instance = connection_instance_id.filter(|_| {
                        key.protocol == IpProtocol::Udp
                            && matches!(action, crate::connection::Verdict::Drop
                                | crate::connection::Verdict::PermanentDrop
                                | crate::connection::Verdict::Block
                                | crate::connection::Verdict::PermanentBlock)
                            && matches!(&packet,
                                Packet::Network(_, info) | Packet::NetworkBatch(_, info) if !info.inbound)
                    });
                    match action {
                        crate::connection::Verdict::Accept
                        | crate::connection::Verdict::PermanentAccept => {
                            if let Err(err) = self.inject_verdict_packet(packet, false) {
                                err!("failed to inject packet: {}", err);
                            } else {
                                dbg!("packet injected: {}", key);
                            }
                        }
                        crate::connection::Verdict::Block => {
                            if let Err(err) = self.reject_packet(packet) {
                                err!("failed to reject packet: {}", err);
                            }
                        }
                        _ => {
                            // Complete ALE operations without injecting their
                            // packet clone. Packet-layer clones are discarded.
                            if let Err(err) = self.inject_verdict_packet(packet, true) {
                                err!("failed to inject packet: {}", err);
                            }
                        }
                    }
                    if let Some(instance_id) = abort_udp_instance {
                        // WFP's flow-delete callback owns endpoint cleanup and END.
                        self.abort_udp_flow(key, Some(instance_id));
                    }
                    if let (Some(endpoint_handle), Some(instance_id)) =
                        (rollback_endpoint, connection_instance_id)
                    {
                        match key.protocol {
                            IpProtocol::Tcp => self.tcp_endpoint_cache.write_lock()
                                .dissociate(endpoint_handle, key, instance_id),
                            IpProtocol::Udp => {
                                self.udp_endpoint_cache.write_lock()
                                    .dissociate(endpoint_handle, key, instance_id);
                            }
                            _ => {}
                        }
                        crate::ale_callouts::end_connection(self, key, instance_id, 0);
                    }
                } else if issued_id {
                    #[cfg(feature = "perf-etw")]
                    perf_span.set_result(verdict.verdict as u64, 1);
                    // A socket can close before userspace reads CONN or sends its
                    // verdict. Resource release already completed the pending ALE
                    // operation; do not retain it or treat the late reply as an error.
                    dbg!("ignoring verdict for completed request id: {}", verdict.id);
                } else {
                    #[cfg(feature = "perf-etw")]
                    perf_span.set_result(verdict.verdict as u64, 2);
                    let id = verdict.id;
                    err!("Verdict invalid id: {}", id);
                }
            }
            CommandType::UpdateV4 => {
                let Some(update) = protocol::command::parse_update_v4(payload) else {
                    err!("Failed to decode UpdateV4 command");
                    return Err(STATUS_INVALID_PARAMETER);
                };
                // Build the new action.
                if let Some(verdict) = FromPrimitive::from_u8(update.verdict) {
                    // Update with new action.
                    dbg!("Verdict update received {:?}: {}", update, verdict);
                    self.connection_cache.update_connection(
                        Key {
                            protocol: IpProtocol::from(update.protocol),
                            local_address: IpAddress::Ipv4(Ipv4Address::from_octets(
                                update.local_address,
                            )),
                            local_port: update.local_port,
                            remote_address: IpAddress::Ipv4(Ipv4Address::from_octets(
                                update.remote_address,
                            )),
                            remote_port: update.remote_port,
                        },
                        verdict,
                    );
                    // Packet-layer lookups observe cache updates on the next packet.
                    // ALE-authorized flows need an explicit policy reauthorization.
                    if let Err(err) = self.reset_filters() {
                        err!("failed to reauthorize connections: {}", err);
                    }
                } else {
                    err!("invalid verdict value: {}", update.verdict);
                    return Err(STATUS_INVALID_PARAMETER);
                }
            }
            CommandType::UpdateV6 => {
                let Some(update) = protocol::command::parse_update_v6(payload) else {
                    err!("Failed to decode UpdateV6 command");
                    return Err(STATUS_INVALID_PARAMETER);
                };
                // Build the new action.
                if let Some(verdict) = FromPrimitive::from_u8(update.verdict) {
                    // Update with new action.
                    dbg!("Verdict update received {:?}: {}", update, verdict);
                    self.connection_cache.update_connection(
                        Key {
                            protocol: IpProtocol::from(update.protocol),
                            local_address: IpAddress::Ipv6(Ipv6Address::from_octets(
                                update.local_address,
                            )),
                            local_port: update.local_port,
                            remote_address: IpAddress::Ipv6(Ipv6Address::from_octets(
                                update.remote_address,
                            )),
                            remote_port: update.remote_port,
                        },
                        verdict,
                    );
                    // Packet-layer lookups observe cache updates on the next packet.
                    // ALE-authorized flows need an explicit policy reauthorization.
                    if let Err(err) = self.reset_filters() {
                        err!("failed to reauthorize connections: {}", err);
                    }
                } else {
                    err!("invalid verdict value: {}", update.verdict);
                    return Err(STATUS_INVALID_PARAMETER);
                }
            }
            CommandType::ClearCache => {
                wdk::dbg!("ClearCache command");
                // Invalidate policy only. Pending requests and native endpoint/flow
                // identities still belong to these same connection generations.
                self.connection_cache.reset_verdicts();
                if let Err(err) = self.reset_filters() {
                    err!("failed to reset filters: {}", err);
                }
            }
            CommandType::GetLogs => {
                wdk::dbg!("GetLogs command");
                let lines_vec = logger::flush();
                for line in lines_vec {
                    let _ = self.event_queue.push(line);
                }
            }
            CommandType::GetBandwidthStats => {
                wdk::dbg!("GetBandwidthStats command");
                let stats = self.bandwidth_stats.get_all_updates_tcp_v4();
                if let Some(stats) = stats {
                    _ = self.event_queue.push(stats);
                }

                let stats = self.bandwidth_stats.get_all_updates_tcp_v6();
                if let Some(stats) = stats {
                    _ = self.event_queue.push(stats);
                }

                let stats = self.bandwidth_stats.get_all_updates_udp_v4();
                if let Some(stats) = stats {
                    _ = self.event_queue.push(stats);
                }

                let stats = self.bandwidth_stats.get_all_updates_udp_v6();
                if let Some(stats) = stats {
                    _ = self.event_queue.push(stats);
                }
            }
            CommandType::PrintMemoryStats => {
                // Run the bounded TCP maintenance before taking the snapshot so
                // memory statistics also reveal the post-timeout state. This is
                // intentionally limited to local unestablished generations.
                crate::ale_callouts::expire_unestablished_tcp_connections(self);
                // Snapshot each cache independently. All spin-lock guards must be
                // released before crate::err! allocates the userspace log records.
                let packet_cache_entries = {
                    let packet_cache = self.packet_cache.write_lock();
                    packet_cache.get_entries_count()
                };
                let (connection_v4_entries, connection_v6_entries) =
                    self.connection_cache.get_entries_counts();
                let (untracked_connection_v4_entries, untracked_connection_v6_entries) =
                    self.connection_cache.get_untracked_entries_counts();
                let (bandwidth_tcp_v4, bandwidth_tcp_v6, bandwidth_udp_v4, bandwidth_udp_v6) =
                    self.bandwidth_stats.get_entries_counts();
                let tcp_endpoint_entries = {
                    let endpoint_cache = self.tcp_endpoint_cache.read_lock();
                    endpoint_cache.get_entries_count()
                };
                let tcp_pending_closures = {
                    let closure_cache = self.tcp_closure_cache.read_lock();
                    closure_cache.get_entries_count()
                };
                let (udp_endpoint_entries, udp_endpoint_peers) = {
                    let endpoint_cache = self.udp_endpoint_cache.write_lock();
                    endpoint_cache.get_entries_counts()
                };
                let (udp_flow_entries, udp_flow_callbacks) =
                    self.udp_flow_cache.get_entries_counts();
                let icmp_echo_entries = {
                    let icmp_echo_cache = self.icmp_echo_cache.write_lock();
                    icmp_echo_cache.get_entries_count()
                };

                crate::err!("Packet cache: {} entries", packet_cache_entries);
                crate::err!(
                    "Connection cache: IPv4 {} entries, IPv6 {} entries",
                    connection_v4_entries,
                    connection_v6_entries
                );
                crate::err!(
                    "Untracked connection cache: IPv4 {} entries, IPv6 {} entries",
                    untracked_connection_v4_entries,
                    untracked_connection_v6_entries
                );
                crate::err!(
                    "BandwidthStats cache: TCPv4 {}, TCPv6 {}, UDPv4 {}, UDPv6 {} entries",
                    bandwidth_tcp_v4,
                    bandwidth_tcp_v6,
                    bandwidth_udp_v4,
                    bandwidth_udp_v6
                );
                crate::err!(
                    "TCP endpoint cache: {} entries, {} pending closures",
                    tcp_endpoint_entries,
                    tcp_pending_closures
                );
                crate::err!(
                    "UDP endpoint cache: {} endpoints, {} peers",
                    udp_endpoint_entries,
                    udp_endpoint_peers
                );
                crate::err!(
                    "UDP flow cache: {} entries, {} callbacks in progress",
                    udp_flow_entries,
                    udp_flow_callbacks
                );
                crate::err!("ICMP echo cache: {} entries", icmp_echo_entries);
            }
            CommandType::CleanEndedConnections => {
                #[cfg(feature = "perf-etw")]
                let _perf_span = wdk::perf::Span::new(wdk::perf::Operation::Cleanup, 0);
                wdk::dbg!("CleanEndedConnections command");
                self.connection_cache.clean_ended_connections();
                // Expire idle untracked fallbacks and multicast peers in one sweep.
                // Ordinary tracked unicast remains tied to native WFP lifecycle.
                crate::ale_callouts::expire_inactive_connections(self);
                crate::ale_callouts::expire_unestablished_tcp_connections(self);
                // Reconcile endpoint and flow bookkeeping for connection instances
                // that native lifecycle callbacks have already ended. Removing a WFP
                // callout context does not close the UDP socket or flow; it merely asks
                // WFP to return our allocation through flowDeleteFn.
                self.clean_udp_lifecycle_state();
                // Same intent for the ICMP echo table: an unanswered request is
                // state that is no longer needed. Expired entries only, so that
                // requests still in flight keep their process attribution.
                //
                // Doing it here also keeps the sweep off the packet path - the
                // only other one runs inside a callout at DISPATCH_LEVEL.
                let mut icmp_echo_cache = self.icmp_echo_cache.write_lock();
                icmp_echo_cache.clean_expired_entries();
            }
        }

        Ok(())
    }

    /// Removes one associated WFP flow context without terminating the socket or
    /// its network flow. WFP reclaims only the callout-owned bookkeeping and invokes
    /// `udp_flow_delete`, which frees the allocation and consumes the exact cache
    /// instance if it is still live.
    fn remove_udp_flow_context(&self, registration: UdpFlowRegistration) {
        match wdk::filter_engine::flow::remove_context(
            registration.flow_id,
            registration.layer_id,
            registration.callout_id,
        ) {
            Ok(wdk::filter_engine::flow::RemoveContextResult::Removed)
            | Ok(wdk::filter_engine::flow::RemoveContextResult::Pending) => {}
            Ok(wdk::filter_engine::flow::RemoveContextResult::AlreadyGone) => {
                // WFP has no association left and therefore cannot call
                // flowDeleteFn; reclaim the driver-owned allocation here.
                crate::ale_callouts::reclaim_udp_flow_context(
                    self,
                    registration.flow_context,
                    registration.connection_instance_id,
                );
            }
            Err(err) => {
                self.udp_flow_cache.retry_removal(
                    registration.flow_context,
                    registration.connection_instance_id,
                );
                crate::err!(
                    "failed to remove UDP flow context {}: {}",
                    registration.flow_id,
                    err
                );
            }
        }
    }

    /// Reconciles endpoint/flow bookkeeping with the live connection cache.
    ///
    /// Snapshot order is intentional: endpoint and flow state are captured before
    /// live connections. Any association created concurrently is therefore visible
    /// in the later live snapshot or remains untouched until the next pass.
    fn clean_udp_lifecycle_state(&self) {
        let now = wdk::utils::get_monotonic_timestamp_ms();
        let endpoint_instances = self.udp_endpoint_cache.write_lock().instance_ids();
        let flow_candidates = self.udp_flow_cache.removal_candidates();
        let live_instances = self.connection_cache.live_udp_instance_ids();

        let stale_endpoint_instances = endpoint_instances
            .into_iter()
            .filter(|instance_id| live_instances.binary_search(instance_id).is_err())
            .collect();
        {
            let mut endpoint_cache = self.udp_endpoint_cache.write_lock();
            let _ = endpoint_cache.remove_instances(stale_endpoint_instances, now);
        }

        for (flow_context, connection_instance_id) in flow_candidates {
            if live_instances
                .binary_search(&connection_instance_id)
                .is_ok()
            {
                continue;
            }
            if let Some(registration) = self
                .udp_flow_cache
                .claim_removal(flow_context, connection_instance_id)
            {
                self.remove_udp_flow_context(registration);
            }
        }
    }

    /// Stops new flow-context associations before the remaining asynchronous ALE
    /// operations are completed. Classify admission must already be closed and
    /// drained by the caller.
    pub fn begin_unload(&self) {
        self.udp_flow_cache.start_shutdown();
    }

    /// Drains every context still owned by WFP, unregisters all runtime callouts,
    /// and destroys injection handles before the Device or its Callout allocations
    /// can be released.
    ///
    /// `FwpsCalloutUnregisterById0` returns STATUS_DEVICE_BUSY while any context
    /// remains associated. Keep the global Device pointer valid until the resulting
    /// flowDeleteFn callbacks have drained this cache and WFP confirms that every
    /// runtime registration is gone. Injection-handle destruction is last because
    /// WFP waits for all pending injections before each handle is destroyed.
    pub fn prepare_unload(&self) {
        self.address_monitor.stop();
        self.drain_udp_flow_contexts();
        self.unregister_wfp_state();
        self.destroy_injection_handles();
    }

    fn destroy_injection_handles(&self) {
        loop {
            match self.injector.destroy() {
                Ok(()) => return,
                Err(err) => {
                    // Keep the Injector alive and retry. A failed destroy leaves
                    // its handle published so unload cannot accidentally release
                    // the Device while WFP may still reference it.
                    crate::err!("failed to destroy WFP injection handles: {}", err);
                }
            }
            wdk::utils::sleep_ms(1);
        }
    }

    fn drain_udp_flow_contexts(&self) {
        while !self.udp_flow_cache.is_drained() {
            for registration in self.udp_flow_cache.pending_removals() {
                self.remove_udp_flow_context(registration);
            }

            if !self.udp_flow_cache.is_drained() {
                // STATUS_PENDING completes through flowDeleteFn after any active
                // classification returns. Each association is requested once unless
                // the WFP removal call itself failed.
                wdk::utils::sleep_ms(1);
            }
        }
    }

    fn unregister_wfp_state(&self) {
        loop {
            let result = match self.filter_engine.lock() {
                Ok(mut filter_engine) => filter_engine.unregister_all(),
                Err(err) => Err(format!("failed to acquire filter engine: {}", err)),
            };

            match result {
                Ok(UnregisterCalloutsResult::Complete) => return,
                Ok(UnregisterCalloutsResult::Busy) => {
                    self.drain_udp_flow_contexts();
                    crate::err!(
                        "WFP callout unregister is busy; retrying after flow-context removal"
                    );
                }
                Err(err) => {
                    crate::err!("failed to tear down WFP state: {}", err);
                }
            }
            wdk::utils::sleep_ms(1);
        }
    }

    /// Permanently stops classification for this driver instance and resolves all
    /// pending user-space decisions. This runs from PASSIVE_LEVEL dispatch or
    /// DriverUnload and is idempotent.
    pub fn shutdown(&self) {
        crate::entry::stop_session_for_shutdown(self);
        // A user-mode shutdown command can arrive before service-driven unload.
        // Close callback admission here as well as in DriverUnload so no classify
        // can enqueue a new packet after the cache and event queue are drained.
        wdk::callback_barrier::CALLBACK_BARRIER.close_classify_and_wait();
        self.begin_unload();

        // Close read admission, signal cancellation, and drain dispatch guards
        // before reclaiming queued entries. The queue itself is reclaimed by
        // Device::drop after DriverUnload has closed all dispatch admission. Do
        // not run it down here: a user-issued shutdown can race CLEANUP followed
        // by a new CREATE, and that new session may reopen read admission while
        // this dispatch is still finishing.
        crate::entry::close_and_wait_for_reads(self);

        // Resolve all pending packets. This is important for proper driver unload.
        let pending_packets = {
            let mut packet_cache = self.packet_cache.write_lock();
            packet_cache.pop_all()
        };
        for el in pending_packets {
            let id = el.id();
            let pending = el.value;
            // Block the exact connection generation while resolving its pending
            // packet. A user-issued shutdown does not itself unload the driver.
            if let Some(instance_id) = pending.connection_instance_id {
                _ = self.connection_cache.update_connection_instance(
                    pending.key,
                    instance_id,
                    crate::connection::Verdict::PermanentBlock,
                );
            }
            _ = self.inject_packet(pending.packet, true); // Complete ALE pends and discard all packet clones.
            self.finish_pending_request(id);
        }
        self.drain_tcp_endpoint_closures();

        {
            let mut endpoint_cache = self.tcp_endpoint_cache.write_lock();
            endpoint_cache.clear();
        }
        let mut endpoint_cache = self.udp_endpoint_cache.write_lock();
        endpoint_cache.clear();
    }

    /// Publishes a packet decision request, checking liveness when it is associated
    /// with an exact connection generation. Unassociated packets are enqueued directly.
    ///
    /// `with_live_connection_instance_matching` holds the connection-map read guard
    /// through both pending-cache insertion and event-queue insertion. Every native
    /// lifecycle end needs the corresponding map write guard, so publication is
    /// ordered wholly before END or rejected wholly after the connection was ended.
    /// The rejected packet is returned for fail-closed completion outside all locks.
    pub(crate) fn publish_pending_packet(
        &self,
        value: (Key, Packet),
        connection_instance_id: Option<u64>,
        process_id: u64,
        mut metadata: ConnectionMetadata,
        direction: crate::connection::Direction,
        ale_layer: bool,
    ) -> Option<PendingPacket> {
        let (key, mut packet) = value;
        if unlikely(
            key.protocol == IpProtocol::Udp
                && key.local_address.is_multicast()
                && matches!(direction, crate::connection::Direction::Inbound),
        ) {
            if let (Some(instance_id), Packet::AleLayer(defer)) =
                (connection_instance_id, &mut packet)
            {
                defer.set_multicast_instance_id(instance_id);
            }
        }
        let pending = PendingPacket {
            key,
            packet,
            connection_instance_id,
            // The sampled timestamp is assigned after the verdict ID is allocated.
            #[cfg(feature = "perf-etw")]
            perf_stamp: wdk::perf::RequestStamp::default(),
        };

        if let Some(instance_id) = connection_instance_id {
            let key = pending.key;
            return self
                .connection_cache
                .with_live_connection_instance_matching(
                    &key,
                    instance_id,
                    pending,
                    |_, pending, thread_id| {
                        metadata.thread_id = thread_id;
                        self.enqueue_pending_packet(
                            pending, process_id, metadata, direction, ale_layer,
                        );
                    },
                )
                .err();
        }

        self.enqueue_pending_packet(pending, process_id, metadata, direction, ale_layer);
        None
    }

    fn enqueue_pending_packet(
        &self,
        pending: PendingPacket,
        mut process_id: u64,
        mut metadata: ConnectionMetadata,
        direction: crate::connection::Direction,
        ale_layer: bool,
    ) {
        let key = pending.key;
        let connection_instance_id = pending.connection_instance_id;
        // Last-resort execution-context attribution for outbound UDP packet events.
        if !ale_layer
            && key.protocol == IpProtocol::Udp
            && matches!(direction, crate::connection::Direction::Outbound)
        {
            if process_id == 0 {
                process_id = wdk::utils::current_process_id();
            }
            if metadata.thread_id == 0
                && !matches!(process_id, 0 | 4)
                && !self.is_owner_pid(process_id as u32)
            {
                metadata.thread_id = wdk::utils::current_thread_id();
            }
        }
        let infos = {
            // Connection-associated publication already holds the family map's read guard.
            // Take closure state before the packet cache, matching endpoint-close
            // and verdict-completion lock order, so a new request cannot escape an
            // existing closure waiter. `IdCache::push` expands a multi-NET_BUFFER
            // packet-layer indication into one independently decided request per
            // packet while both locks remain held.
            let mut closure_cache = self.tcp_closure_cache.write_lock();
            let queued = {
                let mut packet_cache = self.packet_cache.write_lock();
                packet_cache.push(
                    (pending.key, pending.packet),
                    connection_instance_id,
                    process_id,
                    metadata,
                    direction,
                    ale_layer,
                )
            };
            for (id, _) in &queued {
                closure_cache.add_request(*id, &key, connection_instance_id);
            }
            queued
        };
        for (_, info) in infos {
            let _ = self.event_queue.push(info);
        }
    }

    /// Pends one native TCP endpoint closure when packet decisions for this flow
    /// were already published. The closure lock is held while the packet-cache
    /// snapshot is taken and the native classification is pended, so a concurrently
    /// finishing verdict either disappears before the snapshot or observes the
    /// inserted waiter afterwards. If there is nothing to wait for, the exact
    /// connection generation is ended under the same family-map write guard.
    pub(crate) fn defer_tcp_endpoint_closure(
        &self,
        endpoint: TcpEndpointConnection,
        process_id: u64,
        data: &mut CalloutData,
    ) -> Result<(), String> {
        let defer_end = || {
            let mut closure_cache = self.tcp_closure_cache.write_lock();
            let request_ids = {
                let packet_cache = self.packet_cache.write_lock();
                packet_cache.tcp_endpoint_request_ids(&endpoint.key, endpoint.instance_id)
            };
            if request_ids.is_empty() {
                return Ok(false);
            }

            let classify = data.pend_classify()?;
            let closure = PendingTcpClosure::new(endpoint, process_id, classify, request_ids);
            let inserted = closure_cache.insert(closure);
            drop(closure_cache);
            match inserted {
                None => Ok(true),
                Some(duplicate) => {
                    duplicate.classify.complete();
                    Err(alloc::format!(
                        "duplicate TCP endpoint closure for connection instance {}",
                        endpoint.instance_id
                    ))
                }
            }
        };

        if unlikely(endpoint.key.is_ipv6()) {
            if let Some(connection) = self.connection_cache.end_connection_instance_v6_unless(
                endpoint.key,
                endpoint.instance_id,
                defer_end,
            )? {
                self.retire_pending_connection_instances(&[endpoint.instance_id]);
                crate::ale_callouts::emit_connection_end_v6(self, connection, process_id);
            }
        } else if let Some(connection) = self.connection_cache.end_connection_instance_v4_unless(
            endpoint.key,
            endpoint.instance_id,
            defer_end,
        )? {
            self.retire_pending_connection_instances(&[endpoint.instance_id]);
            crate::ale_callouts::emit_connection_end_v4(self, connection, process_id);
        }
        Ok(())
    }

    /// Marks one claimed verdict as complete and releases every endpoint closure
    /// whose current request set is now empty.
    fn finish_pending_request(&self, id: u64) {
        let ready = {
            let mut closure_cache = self.tcp_closure_cache.write_lock();
            {
                let mut packet_cache = self.packet_cache.write_lock();
                packet_cache.finish_id(id);
            }
            closure_cache.finish_request(id)
        };

        for endpoint in ready {
            self.complete_ready_tcp_endpoint_closure(endpoint);
        }
    }

    /// Claims a ready closure and ends its exact connection generation while the
    /// family map is write-locked. Packet publication holds the corresponding read
    /// lock through closure-cache insertion, so it cannot add an untracked request
    /// between the final empty check and the lifecycle end.
    fn complete_ready_tcp_endpoint_closure(&self, endpoint: TcpEndpointConnection) {
        if unlikely(endpoint.key.is_ipv6()) {
            let completed = self.connection_cache.end_connection_instance_v6_after(
                endpoint.key,
                endpoint.instance_id,
                || {
                    let mut closure_cache = self.tcp_closure_cache.write_lock();
                    closure_cache.take_ready(endpoint.instance_id)
                },
            );
            if let Some((connection, closure)) = completed {
                if let Some(connection) = connection {
                    self.retire_pending_connection_instances(&[endpoint.instance_id]);
                    crate::ale_callouts::emit_connection_end_v6(
                        self,
                        connection,
                        closure.process_id,
                    );
                }
                closure.classify.complete();
            }
            return;
        }

        let completed = self.connection_cache.end_connection_instance_v4_after(
            endpoint.key,
            endpoint.instance_id,
            || {
                let mut closure_cache = self.tcp_closure_cache.write_lock();
                closure_cache.take_ready(endpoint.instance_id)
            },
        );
        if let Some((connection, closure)) = completed {
            if let Some(connection) = connection {
                self.retire_pending_connection_instances(&[endpoint.instance_id]);
                crate::ale_callouts::emit_connection_end_v4(self, connection, closure.process_id);
            }
            closure.classify.complete();
        }
    }

    fn complete_tcp_endpoint_closure(&self, closure: PendingTcpClosure) {
        crate::ale_callouts::end_connection(self, closure.endpoint.key, closure.endpoint.instance_id, closure.process_id);
        closure.classify.complete();
    }

    fn drain_tcp_endpoint_closures(&self) {
        let closures = {
            let mut closure_cache = self.tcp_closure_cache.write_lock();
            closure_cache.drain()
        };
        for closure in closures {
            self.complete_tcp_endpoint_closure(closure);
        }
    }

    /// Retires queued decisions for connection instances whose native lifetime
    /// has ended. Self-contained outbound UDP packets remain pending as packet-only
    /// requests; every other packet is removed under the cache lock and any ALE
    /// operation is completed as blocked after the lock has been released.
    pub(crate) fn retire_pending_connection_instances(&self, instance_ids: &[u64]) {
        if instance_ids.len() <= 1 {
            if instance_ids.first().copied().unwrap_or(0) != 0 {
                self.retire_sorted_pending_connection_instances(instance_ids);
            }
            return;
        }

        self.retire_pending_connection_instances_owned(instance_ids.to_vec());
    }

    /// Owned-input variant used by lifecycle paths that already collected IDs.
    /// Sorting in place avoids cloning their temporary vector a second time.
    pub(crate) fn retire_pending_connection_instances_owned(&self, mut instance_ids: Vec<u64>) {
        instance_ids.retain(|instance_id| *instance_id != 0);
        instance_ids.sort_unstable();
        instance_ids.dedup();
        if instance_ids.is_empty() {
            return;
        }

        self.retire_sorted_pending_connection_instances(&instance_ids);
    }

    fn retire_sorted_pending_connection_instances(&self, instance_ids: &[u64]) {
        let pending_packets = {
            let mut packet_cache = self.packet_cache.write_lock();
            packet_cache.retire_connection_instances(instance_ids)
        };
        for entry in pending_packets {
            let id = entry.id();
            let pending = entry.value;
            if let Err(err) = self.inject_packet(pending.packet, true) {
                crate::err!(
                    "failed to discard pending packet for ended connection {}: {}",
                    pending.key,
                    err
                );
            }
            self.finish_pending_request(id);
        }
    }

    /// Rejects packet-layer and inbound ALE Block decisions. Outbound ALE keeps
    /// native authorization semantics; drops and lifecycle cleanup never enter
    /// this path and therefore cannot accidentally emit a response.
    pub(crate) fn reject_packet(&self, packet: Packet) -> Result<(), String> {
        match packet {
            Packet::Network(nbl, info) => self.reject_network_packet(nbl, info),
            Packet::NetworkBatch(nbls, info) => {
                for nbl in nbls {
                    self.reject_network_packet(nbl, info)?;
                }
                Ok(())
            }
            Packet::AleLayer(defer) => {
                let Some(info) = defer
                    .packet_list()
                    .and_then(|packet| packet.inbound_network_info())
                else {
                    return self.inject_verdict_packet(Packet::AleLayer(defer), true);
                };
                // Complete the denied operation with a null NBL before sending
                // a response. Never replay the blocked original into TCP/IP or
                // reset filters: this reply needs no new ALE authorization.
                if let Some(packet) = defer.complete(false)? {
                    self.reject_network_packet(packet.net_buffer_list, info)?;
                }
                Ok(())
            }
        }
    }

    fn reject_network_packet(&self, nbl: NetBufferList, mut info: InjectInfo) -> Result<(), String> {
        let original = nbl
            .get_data()
            .ok_or_else(|| String::from("missing rejected packet data"))?;
        let Some(response) = crate::packet_reject::build_block_response(original, info.ipv6) else {
            return Ok(());
        };
        let response = NetBufferList::from_packet(response, &self.network_allocator)?;
        // Reply to the sender: an outbound rejected packet receives a local
        // inbound error; an inbound rejected packet sends the error to the peer.
        // Preserve the original compartment/interface and loopback routing.
        info.inbound = !info.inbound;
        self.injector.inject_net_buffer_list(response, info)
    }

    pub fn inject_packet(&self, packet: Packet, blocked: bool) -> Result<(), String> {
        match packet {
            Packet::Network(nbl, inject_info) => {
                if !blocked {
                    self.injector.inject_net_buffer_list(nbl, inject_info)?;
                }
                Ok(())
            }
            Packet::NetworkBatch(nbls, inject_info) => {
                if !blocked {
                    for nbl in nbls {
                        self.injector.inject_net_buffer_list(nbl, inject_info)?;
                    }
                }
                Ok(())
            }
            Packet::AleLayer(defer) => {
                // Initial ALE pends can be completed at the callback's IRQL and
                // do not need the FilterEngine. Reauthorization is performed by
                // the PASSIVE_LEVEL verdict path before this packet reaches here.
                // FwpsInjectTransportReceiveAsync requires the pended ALE
                // operation to be completed first, with this same cloned NBL.
                // Keep completion before Injector's TCP DPC handoff.
                let packet_list = defer.complete(!blocked)?;
                if !blocked {
                    if let Some(packet_list) = packet_list {
                        self.injector.inject_ale_packet(packet_list)?;
                    }
                }

                Ok(())
            }
        }
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.address_monitor.stop();
        self.stop_process_monitor(true);
        // Normal unload closes this barrier before reaching Drop.  Keep the
        // guard here as a last line of defense for an initialization/error path
        // that destroys Device through a different route.
        wdk::callback_barrier::CALLBACK_BARRIER.close_all_and_wait();
        _ = logger::flush();
        // dbg!("Device Context drop called.");
    }
}
