use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
};
use core::{
    cell::UnsafeCell,
    ffi::c_void,
    marker::PhantomPinned,
    mem::MaybeUninit,
    pin::Pin,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};
use likely_stable::{likely, unlikely};
use windows_sys::{
    Wdk::{
        Foundation::KDPC,
        System::SystemServices::{
            ExInitializeRundownProtection, ExReleaseRundownProtection,
            ExRundownCompleted, ExWaitForRundownProtectionRelease, EX_RUNDOWN_REF,
            EX_RUNDOWN_REF_0,
        },
    },
    Win32::{
        Foundation::{INVALID_HANDLE_VALUE, NTSTATUS, STATUS_PROTOCOL_UNREACHABLE, STATUS_SUCCESS},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SCOPE_ID, SCOPE_ID_0},
        System::Kernel::{COMPARTMENT_ID, UNSPECIFIED_COMPARTMENT_ID},
    },
};

use crate::{
    ffi::{
        ExAcquireRundownProtection, FwpsInjectNetworkReceiveAsync0, FwpsInjectNetworkSendAsync0,
        FwpsInjectTransportReceiveAsync0, FwpsInjectTransportSendAsync1,
        FwpsInjectionHandleCreate0, FwpsInjectionHandleDestroy0, FwpsQueryPacketInjectionState0,
        FWPS_INJECTION_TYPE_NETWORK, FWPS_INJECTION_TYPE_TRANSPORT, FWPS_PACKET_INJECTION_STATE,
        FWPS_TRANSPORT_SEND_PARAMS1, NET_BUFFER_LIST, BOOLEAN,
    },
    utils::check_ntstatus,
};

use super::{callout_data::CalloutData, net_buffer::NetBufferList};

type TransportInjectDeferredRoutine = unsafe extern "system" fn(
    dpc: *mut KDPC,
    deferred_context: *mut c_void,
    system_argument_1: *mut c_void,
    system_argument_2: *mut c_void,
);

extern "system" {
    fn KeInitializeDpc(
        dpc: *mut KDPC,
        deferred_routine: TransportInjectDeferredRoutine,
        deferred_context: *mut c_void,
    );
    fn KeInsertQueueDpc(
        dpc: *mut KDPC,
        system_argument_1: *mut c_void,
        system_argument_2: *mut c_void,
    ) -> BOOLEAN;
}

// The generated KDPC is allocated in nonpaged pool and initialized in place.
// An accidental binding-layout change would otherwise let KeInitializeDpc
// overwrite the neighboring work-item fields.
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(core::mem::size_of::<KDPC>() == 64);
    assert!(core::mem::align_of::<KDPC>() == 8);
};

/// Origin reported by WFP for a packet queried with one of this driver's
/// injection handles.
///
/// `InjectedBySelf` also covers packets previously injected by the same handle:
/// both must bypass the owning callout to prevent a reinjection loop. `Unknown`
/// keeps future native enum values distinct from packets that WFP explicitly says
/// were not injected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketInjectionOrigin {
    NotInjected,
    InjectedBySelf,
    InjectedByOther,
    Unknown,
}

impl PacketInjectionOrigin {
    pub fn is_self_injected(self) -> bool {
        matches!(self, Self::InjectedBySelf)
    }

    pub fn is_injected_by_other(self) -> bool {
        matches!(self, Self::InjectedByOther)
    }

    pub fn is_injected(self) -> bool {
        matches!(self, Self::InjectedBySelf | Self::InjectedByOther)
    }
}

fn packet_injection_origin(state: FWPS_PACKET_INJECTION_STATE) -> PacketInjectionOrigin {
    match state {
        FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_NOT_INJECTED => PacketInjectionOrigin::NotInjected,
        FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_SELF
        | FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF => {
            PacketInjectionOrigin::InjectedBySelf
        }
        FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_OTHER => {
            PacketInjectionOrigin::InjectedByOther
        }
        FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTION_STATE_MAX => {
            PacketInjectionOrigin::Unknown
        }
        _ => PacketInjectionOrigin::Unknown,
    }
}

/// Upper-layer protocol carried by an ALE transport packet clone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    fn requires_dpc(self) -> bool {
        matches!(self, Self::Tcp)
    }

    /// Both outbound UDP and inbound unicast loopback carry a captured IP header.
    fn uses_network_send_for_ale(
        self,
        inbound: bool,
        loopback: bool,
        multicast_replay: bool,
    ) -> bool {
        (self == Self::Udp && !inbound) || (inbound && loopback && !multicast_replay)
    }
}

/// Asynchronous WFP injection API whose final completion failed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InjectionPath {
    NetworkReceive,
    NetworkSend,
    TransportReceive,
    TransportSend,
}

impl InjectionPath {
    fn for_network(inbound: bool, loopback: bool) -> Self {
        if inbound && !loopback {
            Self::NetworkReceive
        } else {
            Self::NetworkSend
        }
    }

    fn for_transport(inbound: bool) -> Self {
        if inbound {
            Self::TransportReceive
        } else {
            Self::TransportSend
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NetworkReceive => "network-receive",
            Self::NetworkSend => "network-send",
            Self::TransportReceive => "transport-receive",
            Self::TransportSend => "transport-send",
        }
    }
}

/// Reports a negative final `NET_BUFFER_LIST::Status` from WFP.
///
/// WFP may invoke this function at any IRQL up to `DISPATCH_LEVEL`. The callback
/// must use only nonpaged code/data, must not block, and must remain callable until
/// [`Injector::destroy`] has returned after draining all injection completions.
/// Packet bytes, when present, are borrowed from the owned network clone and
/// are valid only for the duration of the callback. Transport completions do not
/// necessarily contain an IP header and pass `None`.
pub type InjectionFailureCallback = unsafe fn(InjectionPath, NTSTATUS, Option<&[u8]>);

#[derive(Clone, Copy)]
struct InjectionCompletion {
    path: InjectionPath,
    failure_callback: Option<InjectionFailureCallback>,
}

impl InjectionCompletion {
    fn report_if_failed(self, status: NTSTATUS, packet: Option<&[u8]>) {
        // Match NT_SUCCESS: zero and positive informational statuses are not
        // failures. Immediate negative statuses never reach this completion path.
        if likely(status >= 0) {
            return;
        }
        if let Some(callback) = self.failure_callback {
            // SAFETY: InjectionFailureCallback's contract requires the function to
            // remain callable through handle destruction and support DISPATCH_LEVEL.
            unsafe { callback(self.path, status, packet) };
        }
    }
}

pub struct TransportPacketList {
    protocol: TransportProtocol,
    ipv6: bool,
    pub net_buffer_list: NetBufferList,
    event_data_offset: usize,
    remote_ip: [u8; 16],
    endpoint_handle: u64,
    /// Opaque generation ID, set only for a saved inbound multicast datagram.
    multicast_instance_id: u64,
    remote_scope_id: SCOPE_ID,
    // Owned copy of the WFP control data. The original WFP pointer is only
    // valid during the ALE classify callback; the bytes are copied here so they outlive it.
    control_data: Option<Box<[u8]>>,
    inbound: bool,
    loopback: bool,
    completion: InjectionCompletion,
    compartment_id: Option<u32>,
    interface_index: u32,
    sub_interface_index: u32,
    // send_params and remote_ip must outlive inject_ale_packet
    // because FwpsInjectTransportSendAsync1 may read them after the function returns.
    // Storing send_params here ensures it lives on the heap inside Box<TransportPacketList>
    // until the WFP completion callback (free_transport_packet) drops it.
    send_params: FWPS_TRANSPORT_SEND_PARAMS1,
}

impl TransportPacketList {
    /// Inbound ALE clones already include their IP header and can be rejected
    /// through the network injector. Outbound ALE keeps native block semantics.
    pub fn inbound_network_info(&self) -> Option<InjectInfo> {
        if !self.inbound {
            return None;
        }
        Some(InjectInfo {
            ipv6: self.ipv6,
            inbound: true,
            loopback: self.loopback,
            compartment_id: self.compartment_id,
            interface_index: self.interface_index,
            sub_interface_index: self.sub_interface_index,
        })
    }

    /// Receiving endpoint already saved with an inbound ALE packet; zero means absent.
    pub fn inbound_endpoint(&self) -> Option<u64> {
        self.inbound.then_some(self.endpoint_handle)
    }

    /// Outbound UDP clones already contain their IP header and need no live socket.
    pub fn is_endpoint_independent(&self) -> bool {
        self.protocol == TransportProtocol::Udp && !self.inbound
    }

    /// Targets a deferred multicast replay at the original connection generation.
    pub fn set_multicast_instance_id(&mut self, instance_id: u64) {
        self.multicast_instance_id = instance_id;
    }
}

// The list is moved from classify to the verdict path and then reclaimed by a
// potentially different CPU in the WFP injection completion callback. After
// boxing, raw pointers target fields in that stable Box, its separately owned
// control-data allocation, or native NBL state whose ownership moves with it.
unsafe impl Send for TransportPacketList {}

/// Ownership passed to a network-injection completion callback.
struct NetworkInjectionContext {
    net_buffer_list: NetBufferList,
    completion: InjectionCompletion,
    /// Our ALE callout saved another copy and intentionally absorbed this NBL.
    recaptured: AtomicBool,
}

fn has_live_network_injection_context(
    state: FWPS_PACKET_INJECTION_STATE,
    context: *mut c_void,
) -> bool {
    state == FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_SELF && !context.is_null()
}

fn is_recaptured_network_completion(
    path: InjectionPath,
    status: NTSTATUS,
    recaptured: bool,
) -> bool {
    path == InjectionPath::NetworkSend && status == STATUS_PROTOCOL_UNREACHABLE && recaptured
}

/// One admission reference held from transport-injection submission until the
/// native injection API has either accepted the NBL or rejected it synchronously.
///
/// The referenced rundown object is pinned in `TransportInjectionState` and
/// cannot be released by `Injector::destroy` until every such guard is dropped.
struct TransportSubmission {
    rundown: *mut EX_RUNDOWN_REF,
}

// The guard is transferred through a nonpaged DPC allocation. The kernel rundown
// API provides the cross-CPU synchronization; the raw pointer remains pinned and
// live until teardown has waited for this reference.
unsafe impl Send for TransportSubmission {}

impl Drop for TransportSubmission {
    fn drop(&mut self) {
        unsafe {
            ExReleaseRundownProtection(self.rundown);
        }
    }
}

/// A fresh DPC object and all ownership needed to submit one TCP injection.
///
/// `packet_list` remains `Some` while the DPC is queued. The DPC routine takes
/// it immediately before calling WFP. If queuing fails, dropping this allocation
/// reclaims both the packet clone and its transport-submission admission.
struct TcpTransportInjection {
    dpc: KDPC,
    injection_handle: *mut c_void,
    packet_list: Option<TransportPacketList>,
    _submission: TransportSubmission,
}

// The allocation is published only to the kernel DPC queue and consumed exactly
// once by `inject_tcp_transport_dpc`.
unsafe impl Send for TcpTransportInjection {}

struct TransportInjectionState {
    handle: AtomicPtr<c_void>,
    submissions: UnsafeCell<EX_RUNDOWN_REF>,
    closing: AtomicBool,
    drained: AtomicBool,
    _pin: PhantomPinned,
}

// The handle is atomic, the rundown reference is accessed only through kernel
// interlocked APIs, and the remaining fields are atomic lifecycle state.
unsafe impl Send for TransportInjectionState {}
unsafe impl Sync for TransportInjectionState {}

impl TransportInjectionState {
    fn new() -> Pin<Box<Self>> {
        let state = Box::pin(Self {
            handle: AtomicPtr::new(INVALID_HANDLE_VALUE),
            submissions: UnsafeCell::new(EX_RUNDOWN_REF {
                Anonymous: EX_RUNDOWN_REF_0 { Count: 0 },
            }),
            closing: AtomicBool::new(false),
            drained: AtomicBool::new(false),
            _pin: PhantomPinned,
        });
        unsafe {
            ExInitializeRundownProtection(state.as_ref().get_ref().submissions.get());
        }
        state
    }

    fn acquire_submission(&self) -> Option<TransportSubmission> {
        if unlikely(self.closing.load(Ordering::Acquire)) {
            return None;
        }

        let rundown = self.submissions.get();
        if unlikely(unsafe { ExAcquireRundownProtection(rundown) } == 0) {
            return None;
        }
        let submission = TransportSubmission { rundown };

        // A closer can publish its state between the first check and the native
        // acquisition. The reference is included in its wait either way; reject
        // the new operation so teardown does not submit additional packet work.
        if unlikely(self.closing.load(Ordering::Acquire)) {
            return None;
        }

        Some(submission)
    }

    /// Closes submission admission and waits until every queued DPC has called
    /// WFP (or reclaimed an immediately rejected packet). This must run at
    /// PASSIVE_LEVEL before the transport injection handle is destroyed.
    fn close_and_wait(&self) {
        if self.drained.load(Ordering::Acquire) {
            return;
        }

        if self
            .closing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            unsafe {
                ExWaitForRundownProtectionRelease(self.submissions.get());
                ExRundownCompleted(self.submissions.get());
            }
            self.drained.store(true, Ordering::Release);
            return;
        }

        // Concurrent destroy callers are unusual, but `destroy` takes `&self`.
        // Do not let one caller destroy the handle while the other is still
        // waiting for the DPC submissions that use it.
        while !self.drained.load(Ordering::Acquire) {
            crate::utils::sleep_ms(1);
        }
    }
}

#[derive(Clone, Copy)]
pub struct InjectInfo {
    pub ipv6: bool,
    pub inbound: bool,
    pub loopback: bool,
    /// Routing compartment supplied with the original WFP indication. `None`
    /// means WFP omitted the metadata and injection must use the unspecified
    /// compartment rather than inventing a default compartment identity.
    pub compartment_id: Option<u32>,
    pub interface_index: u32,
    pub sub_interface_index: u32,
}

fn resolve_compartment_id(compartment_id: Option<u32>) -> COMPARTMENT_ID {
    compartment_id
        .map(|id| id as COMPARTMENT_ID)
        .unwrap_or(UNSPECIFIED_COMPARTMENT_ID)
}

#[inline]
fn capture_ale_control_data<'a>(
    inbound: bool,
    get_control_data: impl FnOnce() -> Option<&'a [u8]>,
) -> Option<Box<[u8]>> {
    // Only outbound transport-send injection consumes control data.
    if inbound {
        return None;
    }
    get_control_data().map(|cd| cd.to_vec().into_boxed_slice())
}

impl TransportPacketList {
    /// Packet bytes exposed to user space. Inbound ALE clones start at the IP
    /// header for reinjection, but connection events are transport-layer records.
    pub fn get_event_data(&self) -> Option<&[u8]> {
        self.net_buffer_list
            .get_data()?
            .get(self.event_data_offset..)
    }
}

pub struct Injector {
    transport_injection: Pin<Box<TransportInjectionState>>,
    packet_inject_handle_v4: AtomicPtr<c_void>,
    packet_inject_handle_v6: AtomicPtr<c_void>,
    injection_failure_callback: Option<InjectionFailureCallback>,
}

// Injection handles are atomically published and are destroyed only after both
// callback and dispatch admission have drained. The atomics make the handle
// storage safe to access through `&Device` during the final teardown phase.

// TODO: Implement custom allocator for the packet buffers for reusing memory and reducing allocations. This should improve latency.
impl Injector {
    /// Creates WFP injection handles without a final-status reporter.
    pub fn new() -> Result<Self, String> {
        Self::new_with_failure_callback(None)
    }

    /// Creates WFP injection handles and registers an optional final-status
    /// reporter. The reporter is copied into each accepted injection's owned
    /// completion context, so it never dereferences this `Injector` asynchronously.
    pub fn new_with_failure_callback(
        injection_failure_callback: Option<InjectionFailureCallback>,
    ) -> Result<Self, String> {
        // Commit each output only after WFP reports success and returns a usable
        // handle. A failed native call owns the contents of its output parameter;
        // leaving that value in `self` would make Drop attempt to destroy an
        // uninitialized or otherwise invalid handle.
        let injector = Self {
            transport_injection: TransportInjectionState::new(),
            packet_inject_handle_v4: AtomicPtr::new(INVALID_HANDLE_VALUE),
            packet_inject_handle_v6: AtomicPtr::new(INVALID_HANDLE_VALUE),
            injection_failure_callback,
        };

        unsafe {
            let mut handle = INVALID_HANDLE_VALUE;
            let status =
                FwpsInjectionHandleCreate0(AF_UNSPEC, FWPS_INJECTION_TYPE_TRANSPORT, &mut handle);
            check_ntstatus(status)
                .map_err(|err| format!("failed to create transport injection handle: {}", err))?;
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("WFP returned an invalid transport injection handle".to_string());
            }
            injector
                .transport_injection
                .handle
                .store(handle, Ordering::Release);

            handle = INVALID_HANDLE_VALUE;
            let status =
                FwpsInjectionHandleCreate0(AF_INET, FWPS_INJECTION_TYPE_NETWORK, &mut handle);
            check_ntstatus(status)
                .map_err(|err| format!("failed to create IPv4 injection handle: {}", err))?;
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("WFP returned an invalid IPv4 injection handle".to_string());
            }
            injector
                .packet_inject_handle_v4
                .store(handle, Ordering::Release);

            handle = INVALID_HANDLE_VALUE;
            let status =
                FwpsInjectionHandleCreate0(AF_INET6, FWPS_INJECTION_TYPE_NETWORK, &mut handle);
            check_ntstatus(status)
                .map_err(|err| format!("failed to create IPv6 injection handle: {}", err))?;
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err("WFP returned an invalid IPv6 injection handle".to_string());
            }
            injector
                .packet_inject_handle_v6
                .store(handle, Ordering::Release);
        }

        Ok(injector)
    }

    /// Destroys every injection handle owned by this object.
    ///
    /// WFP waits for pending injections before returning from each destroy call.
    /// A handle is cleared only after the API reports `STATUS_SUCCESS`, so a
    /// caller can retry a failed teardown without losing track of a possibly
    /// live handle. This method must run at PASSIVE_LEVEL.
    pub fn destroy(&self) -> Result<(), String> {
        if !crate::utils::is_passive_level() {
            return Err("WFP injection handles must be destroyed at PASSIVE_LEVEL".to_string());
        }

        // A queued TCP DPC is not yet visible to WFP, so handle destruction cannot
        // wait for it. Close DPC admission and wait until every queued routine has
        // either submitted its injection or reclaimed an immediate failure first.
        // Once submitted, FwpsInjectionHandleDestroy0 supplies the second half of
        // the lifetime protocol by waiting for WFP completion callbacks.
        self.transport_injection.close_and_wait();

        fn destroy_one(handle: &AtomicPtr<c_void>, name: &str) -> Result<(), String> {
            let value = handle.load(Ordering::Acquire);
            if value == INVALID_HANDLE_VALUE || value.is_null() {
                return Ok(());
            }

            let status = unsafe { FwpsInjectionHandleDestroy0(value) };
            if status == STATUS_SUCCESS {
                handle.store(INVALID_HANDLE_VALUE, Ordering::Release);
                return Ok(());
            }

            Err(format!(
                "failed to destroy {} injection handle: NTSTATUS({:#010x})",
                name, status as u32
            ))
        }

        let mut first_error = None;
        for (handle, name) in [
            (&self.transport_injection.handle, "transport"),
            (&self.packet_inject_handle_v4, "IPv4 network"),
            (&self.packet_inject_handle_v6, "IPv6 network"),
        ] {
            if let Err(err) = destroy_one(handle, name) {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }

        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Creates the packet list used to replay an ALE indication.
    pub fn from_ale_callout(
        &self,
        protocol: TransportProtocol,
        ipv6: bool,
        callout_data: &CalloutData,
        net_buffer_list: NetBufferList,
        event_data_offset: usize,
        remote_ip_slice: &[u8],
        inbound: bool,
        loopback: bool,
        interface_index: u32,
        sub_interface_index: u32,
    ) -> Result<TransportPacketList, String> {
        let control_data = capture_ale_control_data(inbound, || callout_data.get_control_data());

        let address_length = if unlikely(ipv6) { 16 } else { 4 };
        if remote_ip_slice.len() != address_length {
            return Err("invalid remote address length".to_string());
        }
        let mut remote_ip = [0; 16];
        remote_ip[..address_length].copy_from_slice(remote_ip_slice);

        let remote_scope_id = callout_data.get_remote_scope_id().unwrap_or(SCOPE_ID {
            Anonymous: SCOPE_ID_0 { Value: 0 },
        });
        let send_params = FWPS_TRANSPORT_SEND_PARAMS1 {
            remote_address: core::ptr::null(),
            remote_scope_id,
            control_data: core::ptr::null_mut(),
            control_data_length: 0,
            header_include_header: core::ptr::null_mut(),
            header_include_header_length: 0,
        };

        Ok(TransportPacketList {
            protocol,
            ipv6,
            net_buffer_list,
            event_data_offset,
            remote_ip,
            endpoint_handle: callout_data.get_transport_endpoint_handle().unwrap_or(0),
            multicast_instance_id: 0,
            remote_scope_id,
            control_data,
            inbound,
            loopback,
            completion: InjectionCompletion {
                path: InjectionPath::for_transport(inbound),
                failure_callback: self.injection_failure_callback,
            },
            compartment_id: callout_data.get_compartment_id(),
            interface_index,
            sub_interface_index,
            // Pointers are populated after this object has a stable Box address.
            send_params,
        })
    }

    /// Injects a saved ALE packet after its pended operation is complete.
    ///
    /// Ordinary inbound TCP/UDP loopback packets use network-send injection:
    /// transport-receive injection of unicast loopback can complete with
    /// STATUS_DATA_NOT_ACCEPTED. Outbound UDP clones have a captured IP header
    /// and also use network-send, so closing their original socket is harmless.
    /// Multicast UDP replays instead use transport
    /// receive even for loopback: on the tested Windows system this delivers to
    /// the selected receivers without transmitting each replay on the network.
    /// Non-loopback TCP is transferred to a DPC for transport injection.
    pub fn inject_ale_packet(&self, packet_list: TransportPacketList) -> Result<(), String> {
        if packet_list.protocol.uses_network_send_for_ale(
            packet_list.inbound,
            packet_list.loopback,
            packet_list.multicast_instance_id != 0,
        ) {
            let inject_info = InjectInfo {
                ipv6: packet_list.ipv6,
                inbound: packet_list.inbound,
                loopback: packet_list.loopback,
                compartment_id: packet_list.compartment_id,
                interface_index: packet_list.interface_index,
                sub_interface_index: packet_list.sub_interface_index,
            };
            return self.inject_net_buffer_list(packet_list.net_buffer_list, inject_info);
        }

        let Some(submission) = self.transport_injection.acquire_submission() else {
            return Err("failed to inject packet: transport injector is closing".to_string());
        };
        let transport_inject_handle = self.transport_injection.handle.load(Ordering::Acquire);
        if unlikely(
            transport_inject_handle == INVALID_HANDLE_VALUE || transport_inject_handle.is_null(),
        ) {
            return Err("failed to inject packet: invalid handle value".to_string());
        }

        if packet_list.protocol.requires_dpc() {
            return Self::queue_tcp_transport_injection(
                transport_inject_handle,
                packet_list,
                submission,
            );
        }

        let result = Self::inject_transport_packet_now(transport_inject_handle, packet_list);
        // Keep teardown from destroying the handle until the native call has
        // either accepted ownership or returned an immediate error.
        drop(submission);
        result
    }

    fn queue_tcp_transport_injection(
        transport_inject_handle: *mut c_void,
        packet_list: TransportPacketList,
        submission: TransportSubmission,
    ) -> Result<(), String> {
        // The global driver allocator uses nonpaged pool, as required for KDPC
        // storage. Initialize the DPC only after the Box has its final address.
        let work = Box::new(TcpTransportInjection {
            dpc: unsafe { MaybeUninit::zeroed().assume_init() },
            injection_handle: transport_inject_handle,
            packet_list: Some(packet_list),
            _submission: submission,
        });
        let work = Box::into_raw(work);

        let queued = unsafe {
            KeInitializeDpc(
                core::ptr::addr_of_mut!((*work).dpc),
                inject_tcp_transport_dpc,
                work.cast(),
            );
            KeInsertQueueDpc(
                core::ptr::addr_of_mut!((*work).dpc),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if unlikely(queued == 0) {
            // This is a fresh KDPC, so it cannot legitimately already be queued.
            // Ownership was not transferred; reclaim the packet and rundown guard.
            unsafe {
                drop(Box::from_raw(work));
            }
            return Err("failed to queue TCP transport injection DPC".to_string());
        }

        Ok(())
    }

    fn inject_transport_packet_now(
        transport_inject_handle: *mut c_void,
        packet_list: TransportPacketList,
    ) -> Result<(), String> {
        if unlikely(
            transport_inject_handle == INVALID_HANDLE_VALUE || transport_inject_handle.is_null(),
        ) {
            return Err("failed to inject packet: invalid handle value".to_string());
        }

        // The WFP context is an opaque integer token, not a dereferenceable
        // pointer. Fail closed rather than truncating a generation on 32-bit.
        let multicast_context = usize::try_from(packet_list.multicast_instance_id)
            .map_err(|_| "multicast generation does not fit injection context".to_string())?
            as *mut c_void;

        // Box the entire packet_list so that remote_ip and send_params are
        // heap-allocated. Their addresses remain stable until
        // free_transport_packet drops the Box after WFP calls the completion.
        let mut boxed = Box::new(packet_list);
        let raw_nbl = boxed.net_buffer_list.nbl;

        unsafe {
            // Populate send_params with pointers into the boxed struct and its
            // owned control-data allocation. Both remain stable until completion.
            let mut control_data_length = 0;
            let control_data: *mut c_void = match &boxed.control_data {
                Some(cd) => {
                    control_data_length = cd.len();
                    cd.as_ptr() as *mut c_void
                }
                None => core::ptr::null_mut(),
            };
            boxed.send_params = FWPS_TRANSPORT_SEND_PARAMS1 {
                remote_address: boxed.remote_ip.as_ptr(),
                remote_scope_id: boxed.remote_scope_id,
                control_data,
                control_data_length: control_data_length as u32,
                header_include_header: core::ptr::null_mut(),
                header_include_header_length: 0,
            };

            let address_family = if unlikely(boxed.ipv6) {
                AF_INET6
            } else {
                AF_INET
            };
            let compartment_id = resolve_compartment_id(boxed.compartment_id);
            let raw_ptr = Box::into_raw(boxed);

            // On success WFP owns this Box until free_transport_packet. On an
            // immediate failure the completion callback is not called, so reclaim
            // the exact same allocation below.
            let status = if (*raw_ptr).inbound {
                FwpsInjectTransportReceiveAsync0(
                    transport_inject_handle,
                    multicast_context,
                    core::ptr::null_mut(),
                    0,
                    address_family,
                    compartment_id,
                    (*raw_ptr).interface_index,
                    (*raw_ptr).sub_interface_index,
                    raw_nbl,
                    free_transport_packet,
                    raw_ptr as _,
                )
            } else {
                FwpsInjectTransportSendAsync1(
                    transport_inject_handle,
                    core::ptr::null_mut(),
                    (*raw_ptr).endpoint_handle,
                    0,
                    &mut (*raw_ptr).send_params,
                    address_family,
                    compartment_id,
                    raw_nbl,
                    free_transport_packet,
                    raw_ptr as _,
                )
            };
            reclaim_immediate_injection_failure(raw_ptr, status)?;
        }

        Ok(())
    }

    pub fn inject_net_buffer_list(
        &self,
        net_buffer_list: NetBufferList,
        inject_info: InjectInfo,
    ) -> Result<(), String> {
        let inject_handle = if unlikely(inject_info.ipv6) {
            self.packet_inject_handle_v6.load(Ordering::Acquire)
        } else {
            self.packet_inject_handle_v4.load(Ordering::Acquire)
        };
        if unlikely(inject_handle == INVALID_HANDLE_VALUE || inject_handle.is_null()) {
            return Err("failed to inject packet: invalid handle value".to_string());
        }

        let path = InjectionPath::for_network(inject_info.inbound, inject_info.loopback);
        // Escape the stack, so both packet ownership and completion-reporting
        // metadata remain valid until WFP invokes free_packet.
        let packet_boxed = Box::new(NetworkInjectionContext {
            recaptured: AtomicBool::new(false),
            net_buffer_list,
            completion: InjectionCompletion {
                path,
                failure_callback: self.injection_failure_callback,
            },
        });
        let nbl = packet_boxed.net_buffer_list.nbl;
        let packet_pointer = Box::into_raw(packet_boxed);

        let compartment_id = resolve_compartment_id(inject_info.compartment_id);

        let status = if path == InjectionPath::NetworkReceive {
            // Inject inbound.
            unsafe {
                FwpsInjectNetworkReceiveAsync0(
                    inject_handle,
                    packet_pointer.cast(),
                    0,
                    compartment_id,
                    inject_info.interface_index,
                    inject_info.sub_interface_index,
                    nbl,
                    free_packet,
                    packet_pointer.cast(),
                )
            }
        } else {
            // Inject outbound.
            unsafe {
                FwpsInjectNetworkSendAsync0(
                    inject_handle,
                    packet_pointer.cast(),
                    0,
                    compartment_id,
                    nbl,
                    free_packet,
                    packet_pointer.cast(),
                )
            }
        };

        // Check for error.
        if let Err(err) = check_ntstatus(status) {
            unsafe {
                // Get back ownership for data.
                _ = Box::from_raw(packet_pointer);
            }
            return Err(err);
        }

        return Ok(());
    }

    /// Marks an active network injection whose packet was saved again at ALE.
    ///
    /// Additional inbound loopback UDP packets are cloned and absorbed while
    /// receive authorization is pending. WFP completes the original network-send
    /// injection with STATUS_PROTOCOL_UNREACHABLE, but the saved copy still owns
    /// delivery. Only that completion status is expected after this handoff.
    ///
    /// # Safety
    ///
    /// `nbl` must be a live WFP NBL in the current classify callback. A current
    /// self-injection keeps the context supplied by `inject_net_buffer_list` live
    /// until classification returns. A previously injected NBL does not provide
    /// that lifetime guarantee and must never be used to dereference its context.
    pub unsafe fn mark_network_packet_recaptured(&self, nbl: *const NET_BUFFER_LIST, ipv6: bool) {
        let handle = if unlikely(ipv6) {
            self.packet_inject_handle_v6.load(Ordering::Acquire)
        } else {
            self.packet_inject_handle_v4.load(Ordering::Acquire)
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE || nbl.is_null() {
            return;
        }

        let mut context = core::ptr::null_mut();
        let state = unsafe { FwpsQueryPacketInjectionState0(handle, nbl, &mut context) };
        if !has_live_network_injection_context(state, context) {
            return;
        }

        // SAFETY: This handle injects only NetworkInjectionContext values, and
        // the current self-injection cannot complete until this classify returns.
        let context = unsafe { &*(context as *const NetworkInjectionContext) };
        context.recaptured.store(true, Ordering::Release);
    }

    /// Returns the origin WFP reports for a network-layer NBL.
    ///
    /// # Safety
    ///
    /// `nbl` may be null. Otherwise it must point to a live `NET_BUFFER_LIST`
    /// supplied by WFP and remain valid and readable for the duration of the
    /// synchronous query. The caller must obey WFP's IRQL and synchronization
    /// requirements for `FwpsQueryPacketInjectionState0`.
    pub unsafe fn network_packet_injection_origin(
        &self,
        nbl: *const NET_BUFFER_LIST,
        ipv6: bool,
    ) -> PacketInjectionOrigin {
        let inject_handle = if unlikely(ipv6) {
            self.packet_inject_handle_v6.load(Ordering::Acquire)
        } else {
            self.packet_inject_handle_v4.load(Ordering::Acquire)
        };
        if unlikely(
            inject_handle == INVALID_HANDLE_VALUE || inject_handle.is_null() || nbl.is_null(),
        ) {
            return PacketInjectionOrigin::Unknown;
        }

        let state =
            unsafe { FwpsQueryPacketInjectionState0(inject_handle, nbl, core::ptr::null_mut()) };
        packet_injection_origin(state)
    }

    /// Returns whether WFP identifies this network-layer NBL as self-injected.
    ///
    /// # Safety
    ///
    /// The safety requirements are the same as for
    /// [`Self::network_packet_injection_origin`].
    pub unsafe fn was_network_packet_injected_by_self(
        &self,
        nbl: *const NET_BUFFER_LIST,
        ipv6: bool,
    ) -> bool {
        unsafe { self.network_packet_injection_origin(nbl, ipv6) }.is_self_injected()
    }

    /// Returns the origin WFP reports for a transport-layer NBL.
    ///
    /// # Safety
    ///
    /// `nbl` may be null. Otherwise it must point to a live `NET_BUFFER_LIST`
    /// supplied by WFP and remain valid and readable for the duration of the
    /// synchronous query. The caller must obey WFP's IRQL and synchronization
    /// requirements for `FwpsQueryPacketInjectionState0`.
    pub unsafe fn transport_packet_injection_origin(
        &self,
        nbl: *const NET_BUFFER_LIST,
    ) -> PacketInjectionOrigin {
        let transport_inject_handle = self.transport_injection.handle.load(Ordering::Acquire);
        if unlikely(
            transport_inject_handle == INVALID_HANDLE_VALUE
                || transport_inject_handle.is_null()
                || nbl.is_null(),
        ) {
            return PacketInjectionOrigin::Unknown;
        }

        let state = unsafe {
            FwpsQueryPacketInjectionState0(transport_inject_handle, nbl, core::ptr::null_mut())
        };
        packet_injection_origin(state)
    }

    /// Returns the opaque generation ID of a self-injected multicast replay.
    /// The context is an integer token, never a pointer to dereference, so it
    /// remains safe even for WFP's PREVIOUSLY_INJECTED_BY_SELF state.
    ///
    /// # Safety
    /// `nbl` must be null or a live WFP NBL for this synchronous query.
    pub unsafe fn transport_multicast_target(&self, nbl: *const NET_BUFFER_LIST) -> Option<u64> {
        let handle = self.transport_injection.handle.load(Ordering::Acquire);
        if handle.is_null() || handle == INVALID_HANDLE_VALUE || nbl.is_null() {
            return None;
        }
        let mut context = core::ptr::null_mut();
        let state = unsafe { FwpsQueryPacketInjectionState0(handle, nbl, &mut context) };
        if packet_injection_origin(state).is_self_injected() && !context.is_null() {
            Some(context as usize as u64)
        } else {
            None
        }
    }

    /// Returns whether WFP identifies this transport-layer NBL as self-injected.
    ///
    /// # Safety
    ///
    /// The safety requirements are the same as for
    /// [`Self::transport_packet_injection_origin`].
    pub unsafe fn was_transport_packet_injected_by_self(
        &self,
        nbl: *const NET_BUFFER_LIST,
    ) -> bool {
        unsafe { self.transport_packet_injection_origin(nbl) }.is_self_injected()
    }
}

/// Finalizes the ownership transfer attempted by an asynchronous WFP injection.
///
/// # Safety
///
/// `packet` must be a non-null pointer returned by `Box::into_raw`. On native
/// success the registered completion callback must own and eventually reconstruct
/// that Box. On native failure WFP must not retain or complete the pointer.
unsafe fn reclaim_immediate_injection_failure<T>(
    packet: *mut T,
    status: i32,
) -> Result<(), String> {
    match check_ntstatus(status) {
        Ok(()) => Ok(()),
        Err(err) => {
            unsafe {
                drop(Box::from_raw(packet));
            }
            Err(err)
        }
    }
}

/// Runs one TCP transport injection at DISPATCH_LEVEL.
///
/// The callback barrier keeps this driver code resident through return. The work
/// allocation owns the queued packet and one transport-rundown reference; both are
/// released on every exit path. A successful WFP call moves only the packet Box to
/// `free_transport_packet`, while an immediate failure reclaims it in the call.
unsafe extern "system" fn inject_tcp_transport_dpc(
    _dpc: *mut KDPC,
    deferred_context: *mut c_void,
    _system_argument_1: *mut c_void,
    _system_argument_2: *mut c_void,
) {
    // Acquire code-lifetime admission before interpreting driver-owned context.
    // This remains available after classify admission closes and is drained only
    // after Injector::destroy has waited for this work item.
    let callback_admission = crate::callback_barrier::CALLBACK_BARRIER.enter_callback();

    if deferred_context.is_null() {
        crate::err!("TCP transport injection DPC received a null context");
        return;
    }
    let mut work = unsafe { Box::from_raw(deferred_context as *mut TcpTransportInjection) };

    if callback_admission.is_none() {
        crate::err!("TCP transport injection DPC ran after callback admission closed");
        return;
    }

    let Some(packet_list) = work.packet_list.take() else {
        crate::err!("TCP transport injection DPC had no packet");
        return;
    };
    if let Err(err) = Injector::inject_transport_packet_now(work.injection_handle, packet_list) {
        crate::err!("failed to inject TCP packet from DPC: {}", err);
    }
}

impl Drop for Injector {
    fn drop(&mut self) {
        if !crate::utils::is_passive_level() {
            // The WFP API is PASSIVE_LEVEL-only. Do not call it from an
            // arbitrary destructor context; normal Device teardown invokes
            // destroy before this object is dropped and at PASSIVE_LEVEL.
            crate::err!("cannot destroy injection handles outside PASSIVE_LEVEL");
            return;
        }

        // A live injection handle must never survive the end of DriverUnload.
        // Retry here as a final guard for construction/error paths; normal
        // teardown has already cleared all handles, so this loop is normally
        // entered only once and returns immediately.
        loop {
            match self.destroy() {
                Ok(()) => return,
                Err(err) => {
                    crate::err!("failed to destroy injection handles during drop: {}", err);
                    crate::utils::sleep_ms(1);
                }
            }
        }
    }
}

unsafe extern "system" fn free_packet(
    context: *mut c_void,
    net_buffer_list: *mut NET_BUFFER_LIST,
    _dispatch_level: BOOLEAN,
) {
    // Copy the final status and reporter while WFP and the completion context keep
    // both objects live. Reporting never takes ownership of either packet object.
    let status = unsafe { net_buffer_list.as_ref() }.map(|nbl| nbl.Status);
    let completion = if context.is_null() {
        None
    } else {
        // SAFETY: an accepted network injection supplied exactly one live
        // `NetworkInjectionContext` as this callback context.
        Some(unsafe { (*(context as *mut NetworkInjectionContext)).completion })
    };
    if let (Some(completion), Some(status)) = (completion, status) {
        // Most completions succeed and need no atomic read. Do not hide errors
        // from other filters, or even this status unless our ALE clone owns it.
        let recaptured = unlikely(status == STATUS_PROTOCOL_UNREACHABLE)
            && unsafe {
                (*(context as *const NetworkInjectionContext))
                    .recaptured
                    .load(Ordering::Acquire)
            };
        if unlikely(
            status < 0 && !is_recaptured_network_completion(completion.path, status, recaptured),
        ) {
            // The context still owns the cloned bytes. Borrow them only during the
            // callback so a failure can be correlated with its original IP header.
            let packet = unsafe {
                (*(context as *const NetworkInjectionContext))
                    .net_buffer_list
                    .get_data()
            };
            completion.report_if_failed(status, packet);
        }
    }

    if !context.is_null() {
        // SAFETY: WFP invokes this callback once for the accepted injection, so
        // this is the matching and only reconstruction of the owned context.
        unsafe { drop(Box::from_raw(context as *mut NetworkInjectionContext)) };
    }
}

/// Completion callback for transport inject paths (both inbound and outbound).
/// The context is a `Box<TransportPacketList>` cast to `*mut c_void`.
/// Dropping it also correctly drops the inner `NetBufferList`.
unsafe extern "system" fn free_transport_packet(
    context: *mut c_void,
    net_buffer_list: *mut NET_BUFFER_LIST,
    _dispatch_level: BOOLEAN,
) {
    // WFP keeps the NBL and context live through this callback. Copy only the
    // status and small reporter value before returning packet ownership.
    let status = unsafe { net_buffer_list.as_ref() }.map(|nbl| nbl.Status);
    let completion = if context.is_null() {
        None
    } else {
        // SAFETY: an accepted transport injection supplied exactly one live
        // `TransportPacketList` as this callback context.
        Some(unsafe { (*(context as *mut TransportPacketList)).completion })
    };
    if let (Some(completion), Some(status)) = (completion, status) {
        completion.report_if_failed(status, None);
    }

    if !context.is_null() {
        // SAFETY: the accepted transport injection transferred exactly one
        // `Box<TransportPacketList>` to WFP as this context. The completion is the
        // matching one-shot ownership return.
        unsafe { drop(Box::from_raw(context as *mut TransportPacketList)) };
    }
}

#[cfg(test)]
mod tests {
    use super::{
        capture_ale_control_data, has_live_network_injection_context,
        is_recaptured_network_completion, packet_injection_origin,
        reclaim_immediate_injection_failure, resolve_compartment_id, InjectionCompletion,
        InjectionPath, PacketInjectionOrigin, TransportProtocol, UNSPECIFIED_COMPARTMENT_ID,
    };
    use crate::ffi::FWPS_PACKET_INJECTION_STATE;
    use alloc::{boxed::Box, sync::Arc};
    use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, AtomicUsize, Ordering};

    struct DropProbe(Arc<AtomicBool>);

    impl Drop for DropProbe {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    static FAILURE_CALLBACK_COUNT: AtomicUsize = AtomicUsize::new(0);
    static FAILURE_CALLBACK_PATH: AtomicU8 = AtomicU8::new(0);
    static FAILURE_CALLBACK_STATUS: AtomicI32 = AtomicI32::new(0);
    static FAILURE_CALLBACK_PACKET: AtomicUsize = AtomicUsize::new(0);

    unsafe fn capture_injection_failure(path: InjectionPath, status: i32, packet: Option<&[u8]>) {
        FAILURE_CALLBACK_PATH.store(path as u8, Ordering::Release);
        FAILURE_CALLBACK_STATUS.store(status, Ordering::Release);
        FAILURE_CALLBACK_PACKET.store(packet.map_or(0, |bytes| bytes.len()), Ordering::Release);
        FAILURE_CALLBACK_COUNT.fetch_add(1, Ordering::AcqRel);
    }

    #[test]
    fn completion_reports_only_negative_status_with_original_context() {
        const STATUS_DATA_NOT_ACCEPTED: i32 = 0xc000_021bu32 as i32;

        FAILURE_CALLBACK_COUNT.store(0, Ordering::Release);
        FAILURE_CALLBACK_PATH.store(0, Ordering::Release);
        FAILURE_CALLBACK_STATUS.store(0, Ordering::Release);
        FAILURE_CALLBACK_PACKET.store(0, Ordering::Release);
        let completion = InjectionCompletion {
            path: InjectionPath::TransportReceive,
            failure_callback: Some(capture_injection_failure),
        };

        completion.report_if_failed(0, Some(&[1, 2, 3]));
        completion.report_if_failed(1, None);
        assert_eq!(FAILURE_CALLBACK_COUNT.load(Ordering::Acquire), 0);

        completion.report_if_failed(STATUS_DATA_NOT_ACCEPTED, Some(&[1, 2, 3]));
        assert_eq!(FAILURE_CALLBACK_COUNT.load(Ordering::Acquire), 1);
        assert_eq!(FAILURE_CALLBACK_PACKET.load(Ordering::Acquire), 3);
        assert_eq!(
            FAILURE_CALLBACK_PATH.load(Ordering::Acquire),
            InjectionPath::TransportReceive as u8
        );
        assert_eq!(
            FAILURE_CALLBACK_STATUS.load(Ordering::Acquire),
            STATUS_DATA_NOT_ACCEPTED
        );
    }

    #[test]
    fn only_current_self_injection_can_expose_a_live_context() {
        let context = core::ptr::NonNull::<u64>::dangling().as_ptr().cast();
        for state in [
            FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_NOT_INJECTED,
            FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_SELF,
            FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF,
            FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_OTHER,
            FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTION_STATE_MAX,
        ] {
            assert!(!has_live_network_injection_context(
                state,
                core::ptr::null_mut()
            ));
            assert_eq!(
                has_live_network_injection_context(state, context),
                state == FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_SELF,
            );
        }
    }

    #[test]
    fn only_recaptured_network_send_has_an_expected_protocol_completion() {
        for path in [
            InjectionPath::NetworkReceive,
            InjectionPath::NetworkSend,
            InjectionPath::TransportReceive,
            InjectionPath::TransportSend,
        ] {
            for recaptured in [false, true] {
                assert_eq!(
                    is_recaptured_network_completion(
                        path,
                        super::STATUS_PROTOCOL_UNREACHABLE,
                        recaptured,
                    ),
                    path == InjectionPath::NetworkSend && recaptured,
                );
                for status in [0, 1, 0xc000_021bu32 as i32, 0xc000_009au32 as i32] {
                    assert!(!is_recaptured_network_completion(path, status, recaptured));
                }
            }
        }
    }

    #[test]
    fn only_inbound_ale_clones_expose_network_rejection_metadata() {
        for inbound in [false, true] {
            for ipv6 in [false, true] {
                for loopback in [false, true] {
                    // No native or heap storage is owned here. Avoid linking
                    // the kernel-only NBL destructor into this user-mode test.
                    let packet = core::mem::ManuallyDrop::new(super::TransportPacketList {
                        protocol: TransportProtocol::Tcp,
                        ipv6,
                        // No native packet is needed to test the stored routing
                        // metadata; the borrowed null wrapper owns no allocation.
                        net_buffer_list: unsafe { super::NetBufferList::new(core::ptr::null_mut()) },
                        event_data_offset: if ipv6 { 40 } else { 20 },
                        remote_ip: [0; 16],
                        endpoint_handle: 0,
                        multicast_instance_id: 0,
                        remote_scope_id: unsafe { core::mem::zeroed() },
                        control_data: None,
                        inbound,
                        loopback,
                        completion: InjectionCompletion {
                            path: InjectionPath::for_transport(inbound),
                            failure_callback: None,
                        },
                        compartment_id: Some(7),
                        interface_index: 20,
                        sub_interface_index: 3,
                        send_params: unsafe { core::mem::zeroed() },
                    });
                    let info = packet.inbound_network_info();
                    assert_eq!(info.is_some(), inbound);
                    if let Some(info) = info {
                        assert!(info.inbound);
                        assert_eq!(info.ipv6, ipv6);
                        assert_eq!(info.loopback, loopback);
                        assert_eq!(info.compartment_id, Some(7));
                        assert_eq!(info.interface_index, 20);
                        assert_eq!(info.sub_interface_index, 3);
                    }
                }
            }
        }
    }

    #[test]
    fn completion_paths_match_native_injection_apis() {
        assert_eq!(
            InjectionPath::for_network(true, false),
            InjectionPath::NetworkReceive
        );
        assert_eq!(
            InjectionPath::for_network(true, true),
            InjectionPath::NetworkSend
        );
        assert_eq!(
            InjectionPath::for_network(false, false),
            InjectionPath::NetworkSend
        );
        assert_eq!(
            InjectionPath::for_transport(true),
            InjectionPath::TransportReceive
        );
        assert_eq!(
            InjectionPath::for_transport(false),
            InjectionPath::TransportSend
        );
    }

    #[test]
    fn native_injection_states_preserve_packet_origin() {
        assert_eq!(
            packet_injection_origin(FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_NOT_INJECTED),
            PacketInjectionOrigin::NotInjected
        );
        assert_eq!(
            packet_injection_origin(FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_SELF),
            PacketInjectionOrigin::InjectedBySelf
        );
        assert_eq!(
            packet_injection_origin(
                FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF
            ),
            PacketInjectionOrigin::InjectedBySelf
        );
        assert_eq!(
            packet_injection_origin(FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTED_BY_OTHER),
            PacketInjectionOrigin::InjectedByOther
        );
        assert_eq!(
            packet_injection_origin(FWPS_PACKET_INJECTION_STATE::FWPS_PACKET_INJECTION_STATE_MAX),
            PacketInjectionOrigin::Unknown
        );
    }

    #[test]
    fn only_tcp_requires_dpc_transport_injection() {
        assert!(TransportProtocol::Tcp.requires_dpc());
        assert!(!TransportProtocol::Udp.requires_dpc());
    }

    #[test]
    fn ale_loopback_multicast_uses_transport_not_network_send() {
        for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            assert!(protocol.uses_network_send_for_ale(true, true, false));
            assert_eq!(
                protocol.uses_network_send_for_ale(false, true, false),
                protocol == TransportProtocol::Udp,
            );
            assert!(!protocol.uses_network_send_for_ale(true, false, false));
            assert!(!protocol.uses_network_send_for_ale(true, true, true));
        }
    }

    #[test]
    fn outbound_udp_ale_replay_never_uses_a_transport_endpoint() {
        for loopback in [false, true] {
            for multicast in [false, true] {
                assert!(TransportProtocol::Udp.uses_network_send_for_ale(false, loopback, multicast));
                assert!(!TransportProtocol::Tcp.uses_network_send_for_ale(false, loopback, multicast));
            }
        }
    }

    #[test]
    fn inbound_ale_does_not_read_control_data() {
        let control_data =
            capture_ale_control_data(true, || panic!("inbound ALE must not read control data"));

        assert!(control_data.is_none());
    }

    #[test]
    fn outbound_ale_preserves_absent_control_data() {
        assert!(capture_ale_control_data(false, || None).is_none());
    }

    #[test]
    fn outbound_ale_control_data_is_independently_owned() {
        let mut original = alloc::vec![1, 2, 3, 4];
        let control_data = capture_ale_control_data(false, || Some(original.as_slice())).unwrap();

        assert_eq!(control_data.as_ref(), original.as_slice());
        assert_ne!(control_data.as_ptr(), original.as_ptr());
        original.fill(0);
        drop(original);
        assert_eq!(control_data.as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn network_injection_preserves_explicit_compartment() {
        assert_eq!(resolve_compartment_id(Some(42)), 42);
    }

    #[test]
    fn network_injection_uses_unspecified_compartment_when_metadata_is_absent() {
        assert_eq!(resolve_compartment_id(None), UNSPECIFIED_COMPARTMENT_ID);
    }

    #[test]
    fn immediate_injection_failure_reclaims_context() {
        let dropped = Arc::new(AtomicBool::new(false));
        let packet = Box::into_raw(Box::new(DropProbe(dropped.clone())));

        let result = unsafe { reclaim_immediate_injection_failure(packet, -1) };

        assert!(result.is_err());
        assert!(dropped.load(Ordering::Acquire));
    }

    #[test]
    fn successful_injection_leaves_context_for_completion() {
        let dropped = Arc::new(AtomicBool::new(false));
        let packet = Box::into_raw(Box::new(DropProbe(dropped.clone())));

        let result = unsafe { reclaim_immediate_injection_failure(packet, 0) };

        assert!(result.is_ok());
        assert!(!dropped.load(Ordering::Acquire));
        unsafe {
            drop(Box::from_raw(packet));
        }
        assert!(dropped.load(Ordering::Acquire));
    }
}
