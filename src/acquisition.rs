//! Closed, explicit, read-only Docker Engine acquisition over a supplied Unix socket.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::num::NonZeroU16;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde_json::Value;
use socket2::{Domain, SockAddr, Socket, Type};

use crate::evidence::{Capture, CaptureBounds, CapturedExchange, HttpStatus, ProtectedValue};
use crate::observation::{ResourceRef, is_redacted};
use crate::version::{ApiVersion, ObservationId, ObservationIdError};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_COLLECTION_ITEMS: usize = 4096;
const IO_POLL_INTERVAL: Duration = Duration::from_millis(100);
const MAX_KNOWN_API_MINOR: u16 = 49;

/// Acquisition errors never contain socket paths, native names, or response bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquisitionError {
    Endpoint,
    Cancelled,
    Deadline,
    Io,
    Protocol,
    Status,
    Version,
    Shape,
    Selection,
    Budget(LimitError),
}

impl From<LimitError> for AcquisitionError {
    fn from(value: LimitError) -> Self {
        Self::Budget(value)
    }
}

/// A caller-provided endpoint. No ambient socket search is permitted.
pub struct Endpoint(std::path::PathBuf);

impl Endpoint {
    #[must_use]
    pub fn unix_socket(path: std::path::PathBuf) -> Self {
        Self(path)
    }

    /// Access is explicit so callers can decide how to protect the path.
    #[must_use]
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Endpoint([redacted])")
    }
}

/// Identifiers may disclose application names and are excluded from `Debug`.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct NativeId(String);

impl NativeId {
    pub fn new(value: String) -> Option<Self> {
        (!value.is_empty()).then_some(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for NativeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeId([redacted])")
    }
}

/// The only requests the transport may issue. No arbitrary URL or method.
#[derive(Debug)]
pub enum ReadRequest {
    DaemonVersion,
    DaemonInfo,
    ListContainers,
    InspectContainer(NativeId),
    ListNetworks,
    InspectNetwork(NativeId),
    ListVolumes,
    InspectVolume(NativeId),
}

/// Explicit selectors are applied before bounded resource expansion.
pub enum Selector {
    /// Exact canonical (64 hexadecimal character) container IDs. No list is read.
    ContainerIds(Vec<NativeId>),
    /// Exact canonical Docker network IDs as standalone resource roots.
    NetworkIds(Vec<NativeId>),
    /// Exact Docker volume names as standalone resource roots.
    VolumeNames(Vec<NativeId>),
    /// Exact names obtained from bounded list metadata, never abbreviations.
    ContainerNames(Vec<NativeId>),
    /// A literal prefix of a container name, matched against bounded metadata.
    NamePrefix(NativeId),
    /// Literal label key and optional exact value, matched against bounded metadata.
    Label {
        key: ProtectedValue,
        value: Option<ProtectedValue>,
    },
    /// Read protected list metadata without inspecting any container.
    Discovery,
    AllContainers,
}

impl std::fmt::Debug for Selector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::ContainerIds(_) => "ContainerIds",
            Self::NetworkIds(_) => "NetworkIds",
            Self::VolumeNames(_) => "VolumeNames",
            Self::ContainerNames(_) => "ContainerNames",
            Self::NamePrefix(_) => "NamePrefix",
            Self::Label { .. } => "Label",
            Self::Discovery => "Discovery",
            Self::AllContainers => "AllContainers",
        };
        f.write_str(kind)
    }
}

/// Why a selected root was inspected. Native values remain in protected exchanges.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionReason {
    ExactId,
    ExactNetworkId,
    ExactVolumeName,
    ExactName,
    NamePrefix,
    Label,
    ExplicitAll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootKind {
    Container,
    Network,
    Volume,
}

impl Selector {
    pub(crate) fn root_binding(&self) -> (RootKind, SelectionReason) {
        match self {
            Self::ContainerIds(_) => (RootKind::Container, SelectionReason::ExactId),
            Self::NetworkIds(_) => (RootKind::Network, SelectionReason::ExactNetworkId),
            Self::VolumeNames(_) => (RootKind::Volume, SelectionReason::ExactVolumeName),
            Self::ContainerNames(_) => (RootKind::Container, SelectionReason::ExactName),
            Self::NamePrefix(_) => (RootKind::Container, SelectionReason::NamePrefix),
            Self::Label { .. } => (RootKind::Container, SelectionReason::Label),
            Self::Discovery | Self::AllContainers => {
                (RootKind::Container, SelectionReason::ExplicitAll)
            }
        }
    }
}

/// An opaque inspected container root and its explicit selection reason.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SelectedRoot {
    pub resource: ResourceRef,
    pub kind: RootKind,
    pub reason: SelectionReason,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub max_requests: usize,
    pub max_selected_resources: usize,
    pub max_expansions: usize,
    pub max_response_bytes: usize,
    pub max_total_bytes: usize,
    pub max_elapsed: Duration,
}

impl Limits {
    /// No limit is implicit; each dimension must be nonzero and response bytes
    /// must fit inside the total byte budget.
    pub fn validate(self) -> Result<Self, LimitError> {
        if self.max_requests == 0
            || self.max_selected_resources == 0
            || self.max_expansions == 0
            || self.max_response_bytes == 0
            || self.max_response_bytes == usize::MAX
            || self.max_total_bytes == 0
            || self.max_response_bytes > self.max_total_bytes
            || self.max_elapsed.is_zero()
        {
            return Err(LimitError::Invalid);
        }
        Ok(self)
    }
}

/// Errors deliberately omit endpoint, native identifiers, and response bodies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LimitError {
    Invalid,
    Requests,
    PendingResponse,
    ResponseWithoutRequest,
    Exhausted,
    SelectedResources,
    Expansions,
    Bytes,
    Elapsed,
    Input,
    InvalidResourceRef,
    Incomplete,
    ObservationIdExhausted,
    CaptureAccounting,
    MissingApiVersion,
    ResourceConflict,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum ResourceKind {
    Container,
    Network,
    Volume,
}

struct PendingRequest {
    request: ReadRequest,
    resource: Option<ResourceRef>,
    api_version: Option<ApiVersion>,
}

/// One acquisition's counters; captures are not atomic daemon snapshots.
pub struct Budget {
    observation_id: ObservationId,
    limits: Limits,
    started: Instant,
    requests: usize,
    selected_resources: usize,
    expansions: usize,
    bytes_read: usize,
    pending: Option<PendingRequest>,
    exchanges: Vec<CapturedExchange>,
    resource_ids: HashMap<ResourceRef, (ResourceKind, NativeId)>,
    native_refs: HashMap<(ResourceKind, NativeId), ResourceRef>,
    failed: bool,
}

impl Budget {
    pub fn new(limits: Limits) -> Result<Self, LimitError> {
        let limits = limits.validate()?;
        Ok(Self {
            observation_id: ObservationId::fresh()
                .map_err(|ObservationIdError::Exhausted| LimitError::ObservationIdExhausted)?,
            limits,
            started: Instant::now(),
            requests: 0,
            selected_resources: 0,
            expansions: 0,
            bytes_read: 0,
            pending: None,
            exchanges: Vec::new(),
            resource_ids: HashMap::new(),
            native_refs: HashMap::new(),
            failed: false,
        })
    }

    fn check_time(&mut self) -> Result<(), LimitError> {
        if self.failed {
            return Err(LimitError::Exhausted);
        }
        if self.started.elapsed() > self.limits.max_elapsed {
            self.failed = true;
            Err(LimitError::Elapsed)
        } else {
            Ok(())
        }
    }

    /// Record the exact closed request and URL API version before transport I/O.
    /// Inspect requests require a local resource reference; list and version
    /// requests must not be assigned one.
    pub fn record_request(
        &mut self,
        request: ReadRequest,
        resource: Option<ResourceRef>,
        api_version: Option<ApiVersion>,
    ) -> Result<(), LimitError> {
        self.check_time()?;
        if self.pending.is_some() {
            return Err(LimitError::PendingResponse);
        }
        let inspected = match &request {
            ReadRequest::InspectContainer(id) => Some((ResourceKind::Container, id)),
            ReadRequest::InspectNetwork(id) => Some((ResourceKind::Network, id)),
            ReadRequest::InspectVolume(id) => Some((ResourceKind::Volume, id)),
            _ => None,
        };
        if inspected.is_some() != resource.is_some() {
            return Err(LimitError::InvalidResourceRef);
        }
        if !matches!(request, ReadRequest::DaemonVersion) && api_version.is_none() {
            return Err(LimitError::MissingApiVersion);
        }
        if let (Some(reference), Some((kind, id))) = (resource, inspected) {
            if self
                .resource_ids
                .get(&reference)
                .is_some_and(|registered| registered.0 != kind || registered.1 != *id)
            {
                return Err(LimitError::ResourceConflict);
            }
            if self
                .native_refs
                .get(&(kind, id.clone()))
                .is_some_and(|registered| *registered != reference)
            {
                return Err(LimitError::ResourceConflict);
            }
            let next_expansions = self.expansions.checked_add(1).ok_or_else(|| {
                self.failed = true;
                LimitError::Expansions
            })?;
            if next_expansions > self.limits.max_expansions {
                self.failed = true;
                return Err(LimitError::Expansions);
            }
            self.expansions = next_expansions;
            self.resource_ids
                .entry(reference)
                .or_insert_with(|| (kind, id.clone()));
            self.native_refs
                .entry((kind, id.clone()))
                .or_insert(reference);
        }
        self.requests = self.requests.checked_add(1).ok_or_else(|| {
            self.failed = true;
            LimitError::Requests
        })?;
        if self.requests > self.limits.max_requests {
            self.failed = true;
            return Err(LimitError::Requests);
        }
        self.pending = Some(PendingRequest {
            request,
            resource,
            api_version,
        });
        Ok(())
    }

    pub fn record_selection(&mut self, count: usize) -> Result<(), LimitError> {
        self.check_time()?;
        self.selected_resources = self.selected_resources.checked_add(count).ok_or_else(|| {
            self.failed = true;
            LimitError::SelectedResources
        })?;
        if self.selected_resources > self.limits.max_selected_resources {
            self.failed = true;
            return Err(LimitError::SelectedResources);
        }
        Ok(())
    }

    pub fn record_expansion(&mut self, count: usize) -> Result<(), LimitError> {
        self.check_time()?;
        self.expansions = self.expansions.checked_add(count).ok_or_else(|| {
            self.failed = true;
            LimitError::Expansions
        })?;
        if self.expansions > self.limits.max_expansions {
            self.failed = true;
            return Err(LimitError::Expansions);
        }
        Ok(())
    }

    /// Read at most the remaining budget plus one sentinel byte. The sentinel
    /// detects an oversized body without allocating the remainder of it.
    /// The socket transport separately configures an I/O deadline: a blocking
    /// reader cannot be interrupted by this synchronous counter alone.
    pub fn read_response<R: Read>(
        &mut self,
        status: HttpStatus,
        reader: R,
    ) -> Result<&ProtectedValue, LimitError> {
        self.check_time()?;
        if self.pending.is_none() {
            return Err(LimitError::ResponseWithoutRequest);
        }
        let allowance = self
            .limits
            .max_response_bytes
            .min(self.limits.max_total_bytes - self.bytes_read);
        let mut limited = reader.take((allowance as u64).saturating_add(1));
        let mut bytes = Vec::new();
        let result = limited.read_to_end(&mut bytes);
        self.bytes_read = self.bytes_read.saturating_add(bytes.len());
        if result.is_err() {
            self.failed = true;
            return Err(LimitError::Input);
        }
        self.check_time()?;
        if bytes.len() > allowance {
            self.failed = true;
            return Err(LimitError::Bytes);
        }
        let pending = self.pending.take().expect("pending response checked above");
        self.exchanges.push(CapturedExchange::new(
            pending.request,
            pending.resource,
            pending.api_version,
            status,
            ProtectedValue::new(bytes),
        ));
        Ok(self
            .exchanges
            .last()
            .expect("exchange was just added")
            .body())
    }

    #[must_use]
    pub fn counts(&self) -> CaptureBounds {
        CaptureBounds {
            request_count: self.requests,
            selected_resources: self.selected_resources,
            expansions: self.expansions,
            bytes_read: self.bytes_read,
        }
    }

    /// Finish only after every counted request received one bounded response.
    /// The resulting ID is process local and is not proof of daemon contact.
    pub fn into_capture(self) -> Result<Capture, LimitError> {
        if self.failed {
            return Err(LimitError::Exhausted);
        }
        if self.started.elapsed() > self.limits.max_elapsed {
            return Err(LimitError::Elapsed);
        }
        if self.pending.is_some() || self.requests == 0 {
            return Err(LimitError::Incomplete);
        }
        Capture::from_completed(self.observation_id, self.counts(), self.exchanges)
            .map_err(|_| LimitError::CaptureAccounting)
    }
}

fn remaining(
    started: Instant,
    limit: Duration,
    cancelled: &AtomicBool,
) -> Result<Duration, AcquisitionError> {
    if cancelled.load(Ordering::Relaxed) {
        return Err(AcquisitionError::Cancelled);
    }
    limit
        .checked_sub(started.elapsed())
        .filter(|remaining| !remaining.is_zero())
        .ok_or(AcquisitionError::Deadline)
}

fn connect(
    endpoint: &Endpoint,
    started: Instant,
    limit: Duration,
    cancelled: &AtomicBool,
) -> Result<UnixStream, AcquisitionError> {
    if !endpoint.path().is_absolute() {
        return Err(AcquisitionError::Endpoint);
    }
    let address = SockAddr::unix(endpoint.path()).map_err(|_| AcquisitionError::Endpoint)?;
    loop {
        let timeout = remaining(started, limit, cancelled)?.min(IO_POLL_INTERVAL);
        let socket =
            Socket::new(Domain::UNIX, Type::STREAM, None).map_err(|_| AcquisitionError::Io)?;
        // Linux AF_UNIX reports a full listener queue as WouldBlock, without
        // establishing a pending connection. Polling that disconnected socket
        // through connect_timeout can instead report a terminal hangup error.
        #[cfg(target_os = "linux")]
        let outcome = {
            socket
                .set_nonblocking(true)
                .map_err(|_| AcquisitionError::Io)?;
            socket.connect(&address)
        };
        #[cfg(not(target_os = "linux"))]
        let outcome = socket.connect_timeout(&address, timeout);
        match outcome {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                {
                    socket
                        .set_nonblocking(false)
                        .map_err(|_| AcquisitionError::Io)?;
                    remaining(started, limit, cancelled)?;
                }
                let fd: OwnedFd = socket.into();
                return Ok(UnixStream::from(fd));
            }
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || (cfg!(not(target_os = "linux"))
                        && error.kind() == io::ErrorKind::TimedOut) =>
            {
                // Each retry owns a fresh socket; never reconnect an uncertain
                // descriptor or spin while the independently owned queue is full.
                drop(socket);
                #[cfg(target_os = "linux")]
                std::thread::sleep(remaining(started, limit, cancelled)?.min(timeout));
                remaining(started, limit, cancelled)?;
            }
            Err(_) => return Err(AcquisitionError::Io),
        }
    }
}

struct Wire<'a> {
    stream: UnixStream,
    started: Instant,
    limit: Duration,
    cancelled: &'a AtomicBool,
}

impl Wire<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> Result<usize, AcquisitionError> {
        loop {
            let timeout =
                remaining(self.started, self.limit, self.cancelled)?.min(IO_POLL_INTERVAL);
            self.stream
                .set_read_timeout(Some(timeout))
                .map_err(|_| AcquisitionError::Io)?;
            match self.stream.read(bytes) {
                Ok(count) => return Ok(count),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(AcquisitionError::Io),
            }
        }
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> Result<(), AcquisitionError> {
        while !bytes.is_empty() {
            let timeout =
                remaining(self.started, self.limit, self.cancelled)?.min(IO_POLL_INTERVAL);
            self.stream
                .set_write_timeout(Some(timeout))
                .map_err(|_| AcquisitionError::Io)?;
            match self.stream.write(bytes) {
                Ok(0) => return Err(AcquisitionError::Io),
                Ok(count) => bytes = &bytes[count..],
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(AcquisitionError::Io),
            }
        }
        Ok(())
    }

    fn byte(&mut self) -> Result<u8, AcquisitionError> {
        let mut byte = [0];
        if self.read(&mut byte)? != 1 {
            return Err(AcquisitionError::Protocol);
        }
        Ok(byte[0])
    }

    fn line(&mut self, cap: usize) -> Result<Vec<u8>, AcquisitionError> {
        let mut line = Vec::new();
        while line.len() < cap {
            line.push(self.byte()?);
            if line.ends_with(b"\r\n") {
                line.truncate(line.len() - 2);
                return Ok(line);
            }
        }
        Err(AcquisitionError::Protocol)
    }

    fn exact(&mut self, mut count: usize, out: &mut Vec<u8>) -> Result<(), AcquisitionError> {
        let mut buffer = [0; 8192];
        while count > 0 {
            let amount = count.min(buffer.len());
            let read = self.read(&mut buffer[..amount])?;
            if read == 0 {
                return Err(AcquisitionError::Protocol);
            }
            out.extend_from_slice(&buffer[..read]);
            count -= read;
        }
        Ok(())
    }
}

fn http_get(
    endpoint: &Endpoint,
    path: &str,
    started: Instant,
    limit: Duration,
    cancelled: &AtomicBool,
    allowance: usize,
) -> Result<(HttpStatus, Vec<u8>), AcquisitionError> {
    let mut wire = Wire {
        stream: connect(endpoint, started, limit, cancelled)?,
        started,
        limit,
        cancelled,
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    wire.write_all(request.as_bytes())?;

    let mut headers = Vec::new();
    while headers.len() < MAX_HEADER_BYTES {
        headers.push(wire.byte()?);
        if headers.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if !headers.ends_with(b"\r\n\r\n") {
        return Err(AcquisitionError::Protocol);
    }
    let headers = std::str::from_utf8(&headers).map_err(|_| AcquisitionError::Protocol)?;
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().ok_or(AcquisitionError::Protocol)?;
    let mut status_parts = status_line.split_ascii_whitespace();
    if !matches!(status_parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) {
        return Err(AcquisitionError::Protocol);
    }
    let code = status_parts
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or(AcquisitionError::Protocol)?;
    let status = HttpStatus::new(code).map_err(|_| AcquisitionError::Protocol)?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(AcquisitionError::Protocol)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(AcquisitionError::Protocol);
            }
            content_length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| AcquisitionError::Protocol)?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if chunked || !value.eq_ignore_ascii_case("chunked") {
                return Err(AcquisitionError::Protocol);
            }
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err(AcquisitionError::Protocol);
        }
    }
    if chunked == content_length.is_some() {
        return Err(AcquisitionError::Protocol);
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let line = wire.line(64)?;
            let hex = line
                .split(|byte| *byte == b';')
                .next()
                .ok_or(AcquisitionError::Protocol)?;
            let hex = std::str::from_utf8(hex).map_err(|_| AcquisitionError::Protocol)?;
            let size = usize::from_str_radix(hex, 16).map_err(|_| AcquisitionError::Protocol)?;
            if size == 0 {
                if !wire.line(MAX_HEADER_BYTES)?.is_empty() {
                    return Err(AcquisitionError::Protocol);
                }
                break;
            }
            if size > allowance.saturating_sub(body.len()) {
                return Err(AcquisitionError::Budget(LimitError::Bytes));
            }
            wire.exact(size, &mut body)?;
            if wire.byte()? != b'\r' || wire.byte()? != b'\n' {
                return Err(AcquisitionError::Protocol);
            }
        }
    } else if let Some(size) = content_length {
        if size > allowance {
            return Err(AcquisitionError::Budget(LimitError::Bytes));
        }
        wire.exact(size, &mut body)?;
    }
    Ok((status, body))
}

fn encode_segment(id: &NativeId) -> Result<String, AcquisitionError> {
    if id.as_str().len() > 1024 {
        return Err(AcquisitionError::Shape);
    }
    let mut encoded = String::new();
    for byte in id.as_str().bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "%{byte:02X}").map_err(|_| AcquisitionError::Shape)?;
        }
    }
    Ok(encoded)
}

fn request_path(
    request: &ReadRequest,
    api: Option<ApiVersion>,
) -> Result<String, AcquisitionError> {
    if matches!(request, ReadRequest::DaemonVersion) {
        return Ok("/version".to_owned());
    }
    let api = api.ok_or(AcquisitionError::Version)?;
    let prefix = format!("/v{}.{}", api.major, api.minor);
    let path = match request {
        ReadRequest::DaemonVersion => unreachable!(),
        ReadRequest::DaemonInfo => "/info".to_owned(),
        ReadRequest::ListContainers => "/containers/json?all=1".to_owned(),
        ReadRequest::InspectContainer(id) => format!("/containers/{}/json", encode_segment(id)?),
        ReadRequest::ListNetworks => "/networks".to_owned(),
        ReadRequest::InspectNetwork(id) => format!("/networks/{}", encode_segment(id)?),
        ReadRequest::ListVolumes => "/volumes".to_owned(),
        ReadRequest::InspectVolume(id) => format!("/volumes/{}", encode_segment(id)?),
    };
    Ok(prefix + &path)
}

// Native-test diagnostics reuse the canonical bounded transport, without
// exposing a product API or performing acquisition/expansion requests.
#[cfg(test)]
pub(crate) const DIAGNOSTIC_GET_BODY_LIMIT: usize = MAX_HEADER_BYTES;
#[cfg(test)]
const DIAGNOSTIC_GET_REQUEST_LIMIT: usize = 163;
// Maximal bounded response headers/payload/chunks/trailer plus the longest
// exact allowed GET request (canonical 64-byte ID, API 1.41 or 1.56).
#[cfg(test)]
pub(crate) const DIAGNOSTIC_GET_WIRE_LIMIT: usize = MAX_HEADER_BYTES
    + DIAGNOSTIC_GET_BODY_LIMIT
    + (DIAGNOSTIC_GET_BODY_LIMIT + 1) * (64 + 2)
    + MAX_HEADER_BYTES
    + DIAGNOSTIC_GET_REQUEST_LIMIT;

#[cfg(test)]
pub(crate) struct DiagnosticGetBudget {
    pub started: Instant,
    pub total: Duration,
    pub per_read: Duration,
    pub max_body: usize,
}

#[cfg(test)]
fn diagnostic_request_allowed(request: &ReadRequest, api: Option<ApiVersion>) -> bool {
    match request {
        ReadRequest::DaemonVersion => api.is_none(),
        ReadRequest::InspectContainer(id) => {
            id.as_str().len() == 64
                && id
                    .as_str()
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && api.is_some_and(|api| api.major.get() == 1 && matches!(api.minor, 41 | 56))
        }
        _ => false,
    }
}

#[cfg(test)]
pub(crate) fn diagnostic_get(
    endpoint: &Endpoint,
    request: &ReadRequest,
    api: Option<ApiVersion>,
    budget: DiagnosticGetBudget,
    cancelled: &AtomicBool,
) -> Result<(HttpStatus, Vec<u8>), AcquisitionError> {
    if !diagnostic_request_allowed(request, api) {
        return Err(AcquisitionError::Selection);
    }
    if budget.total.is_zero()
        || budget.total > Duration::from_secs(4)
        || budget.per_read.is_zero()
        || budget.per_read > Duration::from_secs(2)
    {
        return Err(AcquisitionError::Budget(LimitError::Elapsed));
    }
    if budget.max_body == 0 || budget.max_body > DIAGNOSTIC_GET_BODY_LIMIT {
        return Err(AcquisitionError::Budget(LimitError::Bytes));
    }
    remaining(budget.started, budget.total, cancelled)?;
    let limit = budget
        .total
        .min(budget.started.elapsed().saturating_add(budget.per_read));
    let path = request_path(request, api)?;
    let result = http_get(
        endpoint,
        &path,
        budget.started,
        limit,
        cancelled,
        budget.max_body,
    )?;
    // Successful final reads do not themselves call remaining(). Never turn a
    // response that completed outside either deadline into responsive evidence.
    remaining(budget.started, limit, cancelled)?;
    Ok(result)
}

fn exchange<'a>(
    budget: &'a mut Budget,
    endpoint: &Endpoint,
    request: ReadRequest,
    resource: Option<ResourceRef>,
    api: Option<ApiVersion>,
    cancelled: &AtomicBool,
) -> Result<&'a ProtectedValue, AcquisitionError> {
    let path = request_path(&request, api)?;
    budget.record_request(request, resource, api)?;
    let allowance = budget
        .limits
        .max_response_bytes
        .min(budget.limits.max_total_bytes - budget.bytes_read)
        .min(MAX_JSON_BYTES);
    let (status, body) = http_get(
        endpoint,
        &path,
        budget.started,
        budget.limits.max_elapsed,
        cancelled,
        allowance,
    )?;
    let captured = budget.read_response(status, body.as_slice())?;
    if status.code() != 200 {
        return Err(AcquisitionError::Status);
    }
    Ok(captured)
}

fn parse_api(text: &str) -> Option<ApiVersion> {
    let (major, minor) = text.split_once('.')?;
    if major.is_empty()
        || minor.is_empty()
        || !major.bytes().all(|b| b.is_ascii_digit())
        || !minor.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(ApiVersion::new(
        NonZeroU16::new(major.parse().ok()?)?,
        minor.parse().ok()?,
    ))
}

fn negotiated_api(body: &[u8]) -> Result<ApiVersion, AcquisitionError> {
    let version: Value = serde_json::from_slice(body).map_err(|_| AcquisitionError::Version)?;
    let maximum = version
        .get("ApiVersion")
        .and_then(Value::as_str)
        .and_then(parse_api)
        .ok_or(AcquisitionError::Version)?;
    let minimum = match version.get("MinAPIVersion") {
        Some(value) => Some(
            value
                .as_str()
                .and_then(parse_api)
                .ok_or(AcquisitionError::Version)?,
        ),
        None => None,
    };
    let known = ApiVersion::new(
        NonZeroU16::new(1).expect("one is nonzero"),
        MAX_KNOWN_API_MINOR,
    );
    if maximum.major.get() != 1 {
        return Err(AcquisitionError::Version);
    }
    let selected = maximum.min(known);
    if selected.minor < 41 || minimum.is_some_and(|minimum| minimum > selected) {
        return Err(AcquisitionError::Version);
    }
    Ok(selected)
}

fn valid_exact_container_id(id: &NativeId) -> bool {
    id.as_str().len() == 64 && id.as_str().bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_literal_name(name: &str) -> bool {
    let name = name.strip_prefix('/').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 255
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_volume_name(name: &str) -> bool {
    !name.starts_with('/') && valid_literal_name(name)
}

pub(crate) fn selected_ids(
    body: &[u8],
    selector: &Selector,
) -> Result<Vec<NativeId>, AcquisitionError> {
    let list: Value = serde_json::from_slice(body).map_err(|_| AcquisitionError::Shape)?;
    let entries = list.as_array().ok_or(AcquisitionError::Shape)?;
    if entries.len() > MAX_COLLECTION_ITEMS {
        return Err(AcquisitionError::Shape);
    }
    let names = match selector {
        Selector::ContainerNames(names) => {
            if names.is_empty() || names.iter().any(|name| !valid_literal_name(name.as_str())) {
                return Err(AcquisitionError::Selection);
            }
            Some(names)
        }
        Selector::NamePrefix(prefix) if !valid_literal_name(prefix.as_str()) => {
            return Err(AcquisitionError::Selection);
        }
        Selector::Label { key, value }
            if key.is_empty()
                || key.as_bytes().contains(&0)
                || value
                    .as_ref()
                    .is_some_and(|value| value.as_bytes().contains(&0)) =>
        {
            return Err(AcquisitionError::Selection);
        }
        _ => None,
    };
    let mut selected = Vec::new();
    let mut matched_names = HashSet::new();
    let mut seen_ids = HashSet::new();
    for entry in entries {
        let object = entry.as_object().ok_or(AcquisitionError::Shape)?;
        let id = object
            .get("Id")
            .and_then(Value::as_str)
            .and_then(|id| NativeId::new(id.to_owned()))
            .ok_or(AcquisitionError::Shape)?;
        if !valid_exact_container_id(&id) {
            return Err(AcquisitionError::Shape);
        }
        if !seen_ids.insert(id.clone()) {
            return Err(AcquisitionError::Shape);
        }
        let matches = match selector {
            Selector::AllContainers => true,
            Selector::Discovery => false,
            Selector::ContainerNames(_) | Selector::NamePrefix(_) => {
                let native_names = object
                    .get("Names")
                    .and_then(Value::as_array)
                    .ok_or(AcquisitionError::Shape)?;
                if native_names.len() > MAX_COLLECTION_ITEMS {
                    return Err(AcquisitionError::Shape);
                }
                let mut matches = false;
                for native_name in native_names {
                    let native_name = native_name.as_str().ok_or(AcquisitionError::Shape)?;
                    let native_name = native_name.strip_prefix('/').unwrap_or(native_name);
                    if let Some(names) = names {
                        for name in names {
                            if native_name == name.as_str().trim_start_matches('/') {
                                if !matched_names.insert(name.as_str()) {
                                    return Err(AcquisitionError::Selection);
                                }
                                matches = true;
                            }
                        }
                    } else if let Selector::NamePrefix(prefix) = selector {
                        matches |= native_name.starts_with(prefix.as_str().trim_start_matches('/'));
                    }
                }
                matches
            }
            Selector::Label { key, value } => {
                let labels = object
                    .get("Labels")
                    .and_then(Value::as_object)
                    .ok_or(AcquisitionError::Shape)?;
                if labels.len() > MAX_COLLECTION_ITEMS {
                    return Err(AcquisitionError::Shape);
                }
                match labels.get(
                    std::str::from_utf8(key.as_bytes()).map_err(|_| AcquisitionError::Selection)?,
                ) {
                    Some(found) => {
                        let found = found.as_str().ok_or(AcquisitionError::Shape)?;
                        value
                            .as_ref()
                            .is_none_or(|expected| found.as_bytes() == expected.as_bytes())
                    }
                    None => false,
                }
            }
            Selector::ContainerIds(_) | Selector::NetworkIds(_) | Selector::VolumeNames(_) => {
                return Err(AcquisitionError::Selection);
            }
        };
        if matches {
            selected.push(id);
        }
    }
    if names.is_some_and(|names| matched_names.len() != names.len())
        || matches!(selector, Selector::NamePrefix(_) | Selector::Label { .. })
            && selected.is_empty()
    {
        return Err(AcquisitionError::Selection);
    }
    Ok(selected)
}

fn validate_selector(selector: &Selector, limits: Limits) -> Result<(), AcquisitionError> {
    match selector {
        Selector::ContainerIds(ids) | Selector::NetworkIds(ids) => {
            if ids.len() > limits.max_selected_resources || ids.len() > MAX_COLLECTION_ITEMS {
                return Err(LimitError::SelectedResources.into());
            }
            if ids.iter().any(|id| !valid_exact_container_id(id)) {
                return Err(AcquisitionError::Selection);
            }
        }
        Selector::VolumeNames(names) => {
            if names.is_empty() || names.iter().any(|name| !valid_volume_name(name.as_str())) {
                return Err(AcquisitionError::Selection);
            }
            if names.len() > limits.max_selected_resources || names.len() > MAX_COLLECTION_ITEMS {
                return Err(LimitError::SelectedResources.into());
            }
        }
        Selector::ContainerNames(names) => {
            if names.is_empty() || names.iter().any(|name| !valid_literal_name(name.as_str())) {
                return Err(AcquisitionError::Selection);
            }
            if names.len() > limits.max_selected_resources || names.len() > MAX_COLLECTION_ITEMS {
                return Err(LimitError::SelectedResources.into());
            }
        }
        Selector::NamePrefix(prefix) if !valid_literal_name(prefix.as_str()) => {
            return Err(AcquisitionError::Selection);
        }
        Selector::Label { key, value }
            if key.is_empty()
                || key.as_bytes().len() > MAX_COLLECTION_ITEMS
                || key.as_bytes().contains(&0)
                || value.as_ref().is_some_and(|value| {
                    value.as_bytes().len() > MAX_COLLECTION_ITEMS || value.as_bytes().contains(&0)
                }) =>
        {
            return Err(AcquisitionError::Selection);
        }
        _ => {}
    }
    Ok(())
}

#[derive(Default, Eq, PartialEq)]
pub(crate) struct RelatedResources {
    // True records a name fallback. An ID-bound reference wins for the same key.
    pub(crate) networks: HashMap<NativeId, bool>,
    pub(crate) volumes: HashSet<NativeId>,
}

fn available_reference(value: Option<&Value>) -> Option<&Value> {
    value.filter(|value| !value.is_null() && !is_redacted(value))
}

impl RelatedResources {
    pub(crate) fn for_selector(selector: &Selector) -> Self {
        match selector {
            Selector::NetworkIds(ids) => Self {
                networks: ids.iter().cloned().map(|id| (id, false)).collect(),
                volumes: HashSet::new(),
            },
            Selector::VolumeNames(names) => Self {
                networks: HashMap::new(),
                volumes: names.iter().cloned().collect(),
            },
            _ => Self::default(),
        }
    }

    pub(crate) fn include_container(&mut self, root: &Value) -> Result<(), AcquisitionError> {
        let object = root.as_object().ok_or(AcquisitionError::Shape)?;
        if let Some(settings) = available_reference(object.get("NetworkSettings")) {
            let settings = settings.as_object().ok_or(AcquisitionError::Shape)?;
            if let Some(endpoints) = available_reference(settings.get("Networks")) {
                let entries = endpoints.as_object().ok_or(AcquisitionError::Shape)?;
                if entries.len() > MAX_COLLECTION_ITEMS {
                    return Err(AcquisitionError::Shape);
                }
                for (name, endpoint) in entries {
                    let endpoint = endpoint.as_object().ok_or(AcquisitionError::Shape)?;
                    let network_id = available_reference(endpoint.get("NetworkID"))
                        .map(|value| value.as_str().ok_or(AcquisitionError::Shape))
                        .transpose()?
                        .filter(|value| !value.is_empty());
                    let id = NativeId::new(network_id.unwrap_or(name).to_owned())
                        .ok_or(AcquisitionError::Shape)?;
                    let by_name = network_id.is_none();
                    self.networks
                        .entry(id)
                        .and_modify(|previous| *previous &= by_name)
                        .or_insert(by_name);
                }
            }
        }
        if let Some(mounts) = available_reference(object.get("Mounts")) {
            let entries = mounts.as_array().ok_or(AcquisitionError::Shape)?;
            if entries.len() > MAX_COLLECTION_ITEMS {
                return Err(AcquisitionError::Shape);
            }
            for mount in entries {
                let mount = mount.as_object().ok_or(AcquisitionError::Shape)?;
                if mount.get("Type").and_then(Value::as_str) == Some("volume") {
                    let name = mount
                        .get("Name")
                        .and_then(Value::as_str)
                        .and_then(|name| NativeId::new(name.to_owned()))
                        .ok_or(AcquisitionError::Shape)?;
                    self.volumes.insert(name);
                }
            }
        }
        Ok(())
    }
}

fn inspect_identity(body: &[u8], key: &str, expected: &NativeId) -> Result<(), AcquisitionError> {
    let root: Value = serde_json::from_slice(body).map_err(|_| AcquisitionError::Shape)?;
    if root.get(key).and_then(Value::as_str) == Some(expected.as_str()) {
        Ok(())
    } else {
        Err(AcquisitionError::Shape)
    }
}

fn inspected_network_id(body: &[u8]) -> Result<NativeId, AcquisitionError> {
    let root: Value = serde_json::from_slice(body).map_err(|_| AcquisitionError::Shape)?;
    root.get("Id")
        .and_then(Value::as_str)
        .and_then(|id| NativeId::new(id.to_owned()))
        .ok_or(AcquisitionError::Shape)
}

#[derive(Clone, Copy)]
pub(crate) enum AcquisitionShape {
    ContainerIdentity,
    ContainerRelated,
    NetworkRequest,
    NetworkIdentity,
    NetworkId,
    DuplicateNetworkId,
    DuplicateNoncanonicalNetworkId,
    VolumeRequest,
    VolumeIdentity,
}

fn observe_shape(
    error: AcquisitionError,
    detail: &mut Option<AcquisitionShape>,
    shape: AcquisitionShape,
) -> AcquisitionError {
    if error == AcquisitionError::Shape {
        *detail = Some(shape);
    }
    error
}

#[cfg(test)]
pub(crate) fn acquire_with_shape_detail(
    endpoint: &Endpoint,
    selector: Selector,
    limits: Limits,
    cancelled: &AtomicBool,
) -> Result<Capture, (AcquisitionError, Option<AcquisitionShape>)> {
    let mut detail = None;
    acquire_inner(endpoint, selector, limits, cancelled, &mut detail)
        .map_err(|error| (error, detail))
}

/// Read a bounded inventory from one explicitly supplied Unix socket.
///
/// The caller can cancel between I/O polls. Each completed exchange is protected
/// and tagged with the API version used in its URL. Socket contact is not peer
/// authentication, and the resulting reads are not an atomic daemon snapshot.
pub fn acquire(
    endpoint: &Endpoint,
    selector: Selector,
    limits: Limits,
    cancelled: &AtomicBool,
) -> Result<Capture, AcquisitionError> {
    acquire_inner(endpoint, selector, limits, cancelled, &mut None)
}

fn acquire_inner(
    endpoint: &Endpoint,
    selector: Selector,
    limits: Limits,
    cancelled: &AtomicBool,
    detail: &mut Option<AcquisitionShape>,
) -> Result<Capture, AcquisitionError> {
    validate_selector(&selector, limits)?;
    let mut budget = Budget::new(limits)?;
    let api = negotiated_api(
        exchange(
            &mut budget,
            endpoint,
            ReadRequest::DaemonVersion,
            None,
            None,
            cancelled,
        )?
        .as_bytes(),
    )?;
    exchange(
        &mut budget,
        endpoint,
        ReadRequest::DaemonInfo,
        None,
        Some(api),
        cancelled,
    )?;

    let (root_kind, reason) = selector.root_binding();
    let containers = match &selector {
        Selector::ContainerIds(ids) => ids.clone(),
        Selector::NetworkIds(_) | Selector::VolumeNames(_) => Vec::new(),
        Selector::ContainerNames(_)
        | Selector::NamePrefix(_)
        | Selector::Label { .. }
        | Selector::Discovery
        | Selector::AllContainers => selected_ids(
            exchange(
                &mut budget,
                endpoint,
                ReadRequest::ListContainers,
                None,
                Some(api),
                cancelled,
            )?
            .as_bytes(),
            &selector,
        )?,
    };
    let mut seen = HashSet::new();
    let containers: Vec<_> = containers
        .into_iter()
        .filter(|id| seen.insert(id.clone()))
        .collect();
    let mut related = RelatedResources::for_selector(&selector);
    budget.record_selection(containers.len() + related.networks.len() + related.volumes.len())?;
    let mut next_reference = 1_u64;
    let mut selected_roots = Vec::with_capacity(budget.counts().selected_resources);
    let mut network_name_fallbacks = HashSet::new();
    let mut inspected_network_ids = HashMap::new();
    for id in containers {
        let reference = ResourceRef::new(next_reference);
        selected_roots.push(SelectedRoot {
            resource: reference,
            kind: RootKind::Container,
            reason,
        });
        next_reference = next_reference
            .checked_add(1)
            .ok_or(AcquisitionError::Shape)?;
        let body = exchange(
            &mut budget,
            endpoint,
            ReadRequest::InspectContainer(id.clone()),
            Some(reference),
            Some(api),
            cancelled,
        )?;
        inspect_identity(body.as_bytes(), "Id", &id)
            .map_err(|error| observe_shape(error, detail, AcquisitionShape::ContainerIdentity))?;
        let container =
            serde_json::from_slice(body.as_bytes()).map_err(|_| AcquisitionError::Shape)?;
        related
            .include_container(&container)
            .map_err(|error| observe_shape(error, detail, AcquisitionShape::ContainerRelated))?;
        let pending = related
            .networks
            .len()
            .checked_add(related.volumes.len())
            .ok_or(AcquisitionError::Budget(LimitError::Expansions))?;
        let projected = budget
            .expansions
            .checked_add(pending)
            .ok_or(AcquisitionError::Budget(LimitError::Expansions))?;
        if projected > budget.limits.max_expansions {
            return Err(AcquisitionError::Budget(LimitError::Expansions));
        }
    }
    let mut networks: Vec<_> = related.networks.into_iter().collect();
    networks.sort_by(|left, right| left.0.as_str().cmp(right.0.as_str()));
    let mut volumes: Vec<_> = related.volumes.into_iter().collect();
    volumes.sort_by(|left, right| left.as_str().cmp(right.as_str()));
    for (id, by_name) in networks {
        let reference = ResourceRef::new(next_reference);
        if by_name {
            network_name_fallbacks.insert(reference);
        }
        if root_kind == RootKind::Network {
            selected_roots.push(SelectedRoot {
                resource: reference,
                kind: RootKind::Network,
                reason,
            });
        }
        next_reference = next_reference
            .checked_add(1)
            .ok_or(AcquisitionError::Shape)?;
        let body = exchange(
            &mut budget,
            endpoint,
            ReadRequest::InspectNetwork(id.clone()),
            Some(reference),
            Some(api),
            cancelled,
        )
        .map_err(|error| observe_shape(error, detail, AcquisitionShape::NetworkRequest))?;
        inspect_identity(body.as_bytes(), if by_name { "Name" } else { "Id" }, &id)
            .map_err(|error| observe_shape(error, detail, AcquisitionShape::NetworkIdentity))?;
        let native_id = inspected_network_id(body.as_bytes())
            .map_err(|error| observe_shape(error, detail, AcquisitionShape::NetworkId))?;
        match inspected_network_ids.entry(native_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(());
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                let id = entry.key().as_str();
                *detail = Some(
                    if id.len() == 64
                        && id
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    {
                        AcquisitionShape::DuplicateNetworkId
                    } else {
                        AcquisitionShape::DuplicateNoncanonicalNetworkId
                    },
                );
                return Err(AcquisitionError::Shape);
            }
        }
    }
    for id in volumes {
        let reference = ResourceRef::new(next_reference);
        if root_kind == RootKind::Volume {
            selected_roots.push(SelectedRoot {
                resource: reference,
                kind: RootKind::Volume,
                reason,
            });
        }
        next_reference = next_reference
            .checked_add(1)
            .ok_or(AcquisitionError::Shape)?;
        let body = exchange(
            &mut budget,
            endpoint,
            ReadRequest::InspectVolume(id.clone()),
            Some(reference),
            Some(api),
            cancelled,
        )
        .map_err(|error| observe_shape(error, detail, AcquisitionShape::VolumeRequest))?;
        inspect_identity(body.as_bytes(), "Name", &id)
            .map_err(|error| observe_shape(error, detail, AcquisitionShape::VolumeIdentity))?;
    }
    remaining(budget.started, budget.limits.max_elapsed, cancelled)?;
    let capture = budget
        .into_capture()?
        .with_selected_roots(selected_roots)
        .with_selector(selector)
        .with_network_name_fallbacks(network_name_fallbacks)
        .with_explicit_socket();
    Ok(if matches!(capture.selector(), Some(Selector::Discovery)) {
        capture.with_discovery_only()
    } else {
        capture
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_read_request_guard_is_closed_before_io() {
        let canonical = NativeId::new("a".repeat(64)).unwrap();
        assert!(diagnostic_request_allowed(
            &ReadRequest::DaemonVersion,
            None
        ));
        assert!(diagnostic_request_allowed(
            &ReadRequest::InspectContainer(canonical.clone()),
            Some(api())
        ));
        assert!(diagnostic_request_allowed(
            &ReadRequest::InspectContainer(canonical.clone()),
            Some(ApiVersion::new(NonZeroU16::new(1).unwrap(), 56))
        ));
        assert!(!diagnostic_request_allowed(
            &ReadRequest::DaemonVersion,
            Some(api())
        ));
        for request in [
            ReadRequest::DaemonInfo,
            ReadRequest::ListContainers,
            ReadRequest::ListNetworks,
            ReadRequest::ListVolumes,
            ReadRequest::InspectNetwork(canonical.clone()),
            ReadRequest::InspectVolume(canonical),
        ] {
            assert!(!diagnostic_request_allowed(&request, Some(api())));
        }
        for id in [
            "protected-secret".to_owned(),
            "a".repeat(63),
            "A".repeat(64),
            "a/".repeat(32),
        ] {
            assert!(!diagnostic_request_allowed(
                &ReadRequest::InspectContainer(NativeId::new(id).unwrap()),
                Some(api())
            ));
        }
        let request = ReadRequest::InspectContainer(NativeId::new("a".repeat(64)).unwrap());
        for candidate in [
            None,
            Some(ApiVersion::new(NonZeroU16::new(2).unwrap(), 41)),
            Some(ApiVersion::new(NonZeroU16::new(1).unwrap(), 40)),
        ] {
            assert!(!diagnostic_request_allowed(&request, candidate));
        }
        let endpoint = Endpoint::unix_socket(std::path::PathBuf::from(
            "/nonexistent-diagnostic-test.sock",
        ));
        let cancelled = AtomicBool::new(false);
        for (total, per_read, max_body, expected) in [
            (
                Duration::ZERO,
                Duration::from_secs(1),
                16,
                AcquisitionError::Budget(LimitError::Elapsed),
            ),
            (
                Duration::from_secs(5),
                Duration::from_secs(1),
                16,
                AcquisitionError::Budget(LimitError::Elapsed),
            ),
            (
                Duration::from_secs(4),
                Duration::from_secs(3),
                16,
                AcquisitionError::Budget(LimitError::Elapsed),
            ),
            (
                Duration::from_secs(4),
                Duration::from_secs(1),
                MAX_HEADER_BYTES + 1,
                AcquisitionError::Budget(LimitError::Bytes),
            ),
        ] {
            assert_eq!(
                diagnostic_get(
                    &endpoint,
                    &ReadRequest::DaemonVersion,
                    None,
                    DiagnosticGetBudget {
                        started: Instant::now(),
                        total,
                        per_read,
                        max_body
                    },
                    &cancelled
                )
                .err(),
                Some(expected)
            );
        }
        assert_eq!(
            diagnostic_get(
                &endpoint,
                &ReadRequest::DaemonVersion,
                None,
                DiagnosticGetBudget {
                    started: Instant::now() - Duration::from_secs(4),
                    total: Duration::from_secs(4),
                    per_read: Duration::from_secs(2),
                    max_body: 16
                },
                &cancelled
            )
            .err(),
            Some(AcquisitionError::Deadline)
        );
    }

    fn diagnostic_socket_response(
        response: &[u8],
        delay: Duration,
        started: Instant,
        total: Duration,
        per_read: Duration,
    ) -> Result<(HttpStatus, Vec<u8>), AcquisitionError> {
        diagnostic_socket_response_for(
            &ReadRequest::DaemonVersion,
            None,
            response,
            delay,
            started,
            total,
            per_read,
        )
    }

    fn diagnostic_socket_response_for(
        request: &ReadRequest,
        api: Option<ApiVersion>,
        response: &[u8],
        delay: Duration,
        started: Instant,
        total: Duration,
        per_read: Duration,
    ) -> Result<(HttpStatus, Vec<u8>), AcquisitionError> {
        use std::os::unix::net::UnixListener;
        let request_path = request_path(request, api).unwrap();
        let expected_request = format!(
            "GET {request_path} HTTP/1.1\r\nHost: docker\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        let expected_length = if matches!(request, ReadRequest::DaemonVersion) {
            84
        } else {
            163
        };
        assert_eq!(expected_request.len(), expected_length);
        assert!(expected_request.len() <= DIAGNOSTIC_GET_REQUEST_LIMIT);
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "docker-lens-diagnostic-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("engine.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let response = response.to_vec();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_millis(300);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream
                            .set_read_timeout(Some(Duration::from_millis(100)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut buffer = [0; 1024];
                        while request.len() < 4096 && !request.ends_with(b"\r\n\r\n") {
                            match stream.read(&mut buffer) {
                                Ok(0) | Err(_) => return,
                                Ok(count) => request.extend_from_slice(&buffer[..count]),
                            }
                        }
                        assert!(request == expected_request.as_bytes());
                        assert!(request.len() <= DIAGNOSTIC_GET_REQUEST_LIMIT);
                        std::thread::sleep(delay);
                        let _ = stream.write_all(&response);
                        return;
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(1))
                    }
                    Err(_) => return,
                }
            }
        });
        let result = diagnostic_get(
            &Endpoint::unix_socket(path.clone()),
            request,
            api,
            DiagnosticGetBudget {
                started,
                total,
                per_read,
                max_body: MAX_HEADER_BYTES,
            },
            &AtomicBool::new(false),
        );
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
        result
    }

    #[test]
    fn diagnostic_wire_allowance_includes_the_longest_allowed_get_requests() {
        assert_eq!(
            DIAGNOSTIC_GET_WIRE_LIMIT,
            69 * DIAGNOSTIC_GET_BODY_LIMIT + 66 + DIAGNOSTIC_GET_REQUEST_LIMIT
        );
        let request = ReadRequest::InspectContainer(NativeId::new("a".repeat(64)).unwrap());
        for minor in [41, 56] {
            let result = diagnostic_socket_response_for(
                &request,
                Some(ApiVersion::new(NonZeroU16::new(1).unwrap(), minor)),
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
                Duration::ZERO,
                Instant::now(),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            assert_eq!(result.0.code(), 200);
        }
    }

    #[test]
    fn diagnostic_get_reuses_complete_bounded_framing_and_shared_deadlines() {
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        ] {
            let result = diagnostic_socket_response(
                response,
                Duration::ZERO,
                Instant::now(),
                Duration::from_secs(1),
                Duration::from_secs(1),
            )
            .unwrap();
            assert_eq!(result.0.code(), 200);
            assert_eq!(result.1, b"{}");
        }
        for response in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n{}",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}",
        ] {
            assert_eq!(
                diagnostic_socket_response(
                    response,
                    Duration::ZERO,
                    Instant::now(),
                    Duration::from_secs(1),
                    Duration::from_secs(1)
                )
                .err(),
                Some(AcquisitionError::Protocol)
            );
        }
        // Each read gets at most its own clipped slice of the SAME started/total.
        // A first request's elapsed time cannot reset the second request budget.
        assert_eq!(
            diagnostic_socket_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
                Duration::from_millis(100),
                Instant::now(),
                Duration::from_secs(1),
                Duration::from_millis(20)
            )
            .err(),
            Some(AcquisitionError::Deadline)
        );
        assert_eq!(
            diagnostic_socket_response(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}",
                Duration::from_millis(100),
                Instant::now() - Duration::from_millis(80),
                Duration::from_millis(100),
                Duration::from_secs(1)
            )
            .err(),
            Some(AcquisitionError::Deadline)
        );
    }

    fn limits() -> Limits {
        Limits {
            max_requests: 2,
            max_selected_resources: 2,
            max_expansions: 1,
            max_response_bytes: 4,
            max_total_bytes: 6,
            max_elapsed: Duration::from_secs(30),
        }
    }

    fn ok() -> HttpStatus {
        HttpStatus::new(200).unwrap()
    }

    fn api() -> ApiVersion {
        ApiVersion::new(std::num::NonZeroU16::new(1).unwrap(), 41)
    }

    fn version(budget: &mut Budget) {
        budget
            .record_request(ReadRequest::DaemonVersion, None, None)
            .unwrap();
    }

    #[test]
    fn response_is_bounded_while_reading() {
        let mut budget = Budget::new(limits()).unwrap();
        version(&mut budget);
        assert_eq!(
            budget
                .read_response(ok(), "abcd".as_bytes())
                .unwrap()
                .as_bytes(),
            b"abcd"
        );
        budget
            .record_request(ReadRequest::ListContainers, None, Some(api()))
            .unwrap();
        assert_eq!(
            budget.read_response(ok(), "xyz".as_bytes()).err(),
            Some(LimitError::Bytes)
        );
        assert_eq!(budget.counts().bytes_read, 7);
        assert_eq!(
            budget.read_response(ok(), "xy".as_bytes()).err(),
            Some(LimitError::Exhausted)
        );
    }

    #[test]
    fn every_expansion_dimension_is_checked() {
        let mut budget = Budget::new(limits()).unwrap();
        version(&mut budget);
        budget.read_response(ok(), "".as_bytes()).unwrap();
        budget
            .record_request(ReadRequest::ListContainers, None, Some(api()))
            .unwrap();
        budget.read_response(ok(), "".as_bytes()).unwrap();
        assert_eq!(
            budget.record_request(ReadRequest::ListNetworks, None, Some(api())),
            Err(LimitError::Requests)
        );
        let mut selection = Budget::new(limits()).unwrap();
        selection.record_selection(2).unwrap();
        assert_eq!(
            selection.record_selection(1),
            Err(LimitError::SelectedResources)
        );
        let mut expansion = Budget::new(limits()).unwrap();
        expansion.record_expansion(1).unwrap();
        assert_eq!(expansion.record_expansion(1), Err(LimitError::Expansions));
    }

    #[test]
    fn response_requires_one_counted_request_and_failure_poison_budget() {
        let mut budget = Budget::new(limits()).unwrap();
        assert_eq!(
            budget.read_response(ok(), "a".as_bytes()).err(),
            Some(LimitError::ResponseWithoutRequest)
        );
        version(&mut budget);
        assert_eq!(
            budget.record_request(ReadRequest::ListContainers, None, Some(api())),
            Err(LimitError::PendingResponse)
        );
        assert_eq!(
            budget.read_response(ok(), "12345".as_bytes()).err(),
            Some(LimitError::Bytes)
        );
        assert_eq!(budget.counts().bytes_read, 5);
        assert_eq!(
            budget.record_request(ReadRequest::ListContainers, None, Some(api())),
            Err(LimitError::Exhausted)
        );
    }

    #[test]
    fn failed_reader_cannot_reuse_byte_or_request_allowance() {
        struct FailsAfterOneRead(bool);
        impl Read for FailsAfterOneRead {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.0 {
                    Err(std::io::Error::other("sensitive transport detail"))
                } else {
                    self.0 = true;
                    buffer[0] = b'x';
                    Ok(1)
                }
            }
        }
        let mut budget = Budget::new(limits()).unwrap();
        version(&mut budget);
        assert_eq!(
            budget.read_response(ok(), FailsAfterOneRead(false)).err(),
            Some(LimitError::Input)
        );
        assert_eq!(budget.counts().bytes_read, 1);
        assert_eq!(
            budget.read_response(ok(), "ok".as_bytes()).err(),
            Some(LimitError::Exhausted)
        );
    }

    #[test]
    fn sensitive_request_parts_are_redacted() {
        let id = NativeId::new("private-name".into()).unwrap();
        let request = format!("{:?}", ReadRequest::InspectContainer(id));
        assert!(!request.contains("private-name"));
        let endpoint = format!("{:?}", Endpoint::unix_socket("/private/socket".into()));
        assert!(!endpoint.contains("/private/socket"));
    }

    #[test]
    fn captured_exchange_keeps_request_resource_version_and_status_together() {
        let mut budget = Budget::new(limits()).unwrap();
        let api = ApiVersion::new(std::num::NonZeroU16::new(1).unwrap(), 41);
        let resource = ResourceRef::new(7);
        assert_eq!(
            budget.record_request(ReadRequest::ListContainers, Some(resource), Some(api)),
            Err(LimitError::InvalidResourceRef)
        );
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectContainer(NativeId::new("private-id".into()).unwrap()),
                None,
                Some(api)
            ),
            Err(LimitError::InvalidResourceRef)
        );
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("private-id".into()).unwrap()),
                Some(resource),
                Some(api),
            )
            .unwrap();
        assert_eq!(budget.into_capture().err(), Some(LimitError::Incomplete));

        let mut budget = Budget::new(limits()).unwrap();
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("private-id".into()).unwrap()),
                Some(resource),
                Some(api),
            )
            .unwrap();
        let status = HttpStatus::new(404).unwrap();
        assert_eq!(
            budget
                .read_response(status, "private-body".as_bytes())
                .err(),
            Some(LimitError::Bytes)
        );
        assert_eq!(budget.into_capture().err(), Some(LimitError::Exhausted));

        let mut budget = Budget::new(limits()).unwrap();
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("private-id".into()).unwrap()),
                Some(resource),
                Some(api),
            )
            .unwrap();
        budget.read_response(status, "s3cr".as_bytes()).unwrap();
        let capture = budget.into_capture().unwrap();
        assert_eq!(capture.bounds().request_count, 1);
        let exchange = &capture.exchanges()[0];
        assert!(matches!(
            exchange.request(),
            ReadRequest::InspectContainer(_)
        ));
        assert_eq!(exchange.resource(), Some(resource));
        assert_eq!(exchange.api_version(), Some(api));
        assert_eq!(exchange.status(), status);
        assert_eq!(exchange.body().as_bytes(), b"s3cr");
        let debug = format!("{capture:?} {exchange:?}");
        assert!(!debug.contains("private-id"));
        assert!(!debug.contains("s3cr"));
    }

    #[test]
    fn arithmetic_overflow_poisons_each_budget_dimension() {
        let mut broad = limits();
        broad.max_requests = usize::MAX;
        broad.max_selected_resources = usize::MAX;
        broad.max_expansions = usize::MAX;

        let mut requests = Budget::new(broad).unwrap();
        requests.requests = usize::MAX;
        assert_eq!(
            requests.record_request(ReadRequest::DaemonVersion, None, None),
            Err(LimitError::Requests)
        );
        assert_eq!(
            requests.record_request(ReadRequest::DaemonVersion, None, None),
            Err(LimitError::Exhausted)
        );

        let mut selected = Budget::new(broad).unwrap();
        selected.selected_resources = usize::MAX;
        assert_eq!(
            selected.record_selection(1),
            Err(LimitError::SelectedResources)
        );
        assert_eq!(selected.record_selection(0), Err(LimitError::Exhausted));

        let mut expanded = Budget::new(broad).unwrap();
        expanded.expansions = usize::MAX;
        assert_eq!(expanded.record_expansion(1), Err(LimitError::Expansions));
        assert_eq!(expanded.record_expansion(0), Err(LimitError::Exhausted));
    }

    #[test]
    fn versioned_reads_require_the_actual_request_api_version() {
        let mut budget = Budget::new(limits()).unwrap();
        assert_eq!(
            budget.record_request(ReadRequest::DaemonInfo, None, None),
            Err(LimitError::MissingApiVersion)
        );
        assert_eq!(
            budget.record_request(ReadRequest::ListContainers, None, None),
            Err(LimitError::MissingApiVersion)
        );
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectContainer(NativeId::new("private".into()).unwrap()),
                Some(ResourceRef::new(1)),
                None
            ),
            Err(LimitError::MissingApiVersion)
        );
        budget
            .record_request(ReadRequest::DaemonVersion, None, None)
            .unwrap();
        assert_eq!(
            budget.read_response(ok(), b"version".as_slice()).err(),
            Some(LimitError::Bytes)
        );

        let mut budget = Budget::new(limits()).unwrap();
        budget
            .record_request(ReadRequest::DaemonInfo, None, Some(api()))
            .unwrap();
        budget.read_response(ok(), b"info".as_slice()).unwrap();
        let capture = budget.into_capture().unwrap();
        assert_eq!(capture.exchanges()[0].api_version(), Some(api()));
    }

    #[test]
    fn inspections_count_as_expansions_even_without_manual_accounting() {
        let mut budget = Budget::new(limits()).unwrap();
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("first".into()).unwrap()),
                Some(ResourceRef::new(1)),
                Some(api()),
            )
            .unwrap();
        budget.read_response(ok(), b"one".as_slice()).unwrap();
        assert_eq!(budget.counts().expansions, 1);
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectVolume(NativeId::new("second".into()).unwrap()),
                Some(ResourceRef::new(2)),
                Some(api())
            ),
            Err(LimitError::Expansions)
        );
        assert_eq!(budget.into_capture().err(), Some(LimitError::Exhausted));
    }

    #[test]
    fn a_resource_ref_cannot_change_kind_or_native_id() {
        let mut broad = limits();
        broad.max_requests = 4;
        broad.max_expansions = 4;
        let mut budget = Budget::new(broad).unwrap();
        let reference = ResourceRef::new(9);
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("private-a".into()).unwrap()),
                Some(reference),
                Some(api()),
            )
            .unwrap();
        budget.read_response(ok(), b"one".as_slice()).unwrap();
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectContainer(NativeId::new("private-b".into()).unwrap()),
                Some(reference),
                Some(api())
            ),
            Err(LimitError::ResourceConflict)
        );
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectVolume(NativeId::new("private-a".into()).unwrap()),
                Some(reference),
                Some(api())
            ),
            Err(LimitError::ResourceConflict)
        );
        assert_eq!(budget.counts().expansions, 1);
        budget
            .record_request(
                ReadRequest::InspectContainer(NativeId::new("private-a".into()).unwrap()),
                Some(reference),
                Some(api()),
            )
            .unwrap();
        budget.read_response(ok(), b"two".as_slice()).unwrap();
        let capture = budget.into_capture().unwrap();
        assert_eq!(capture.exchanges().len(), 2);
        assert!(!format!("{capture:?}").contains("private-a"));
    }

    #[test]
    fn one_native_object_cannot_acquire_two_local_references() {
        let mut broad = limits();
        broad.max_expansions = 2;
        let mut budget = Budget::new(broad).unwrap();
        let db = || NativeId::new("db".into()).unwrap();
        budget
            .record_request(
                ReadRequest::InspectContainer(db()),
                Some(ResourceRef::new(1)),
                Some(api()),
            )
            .unwrap();
        budget.read_response(ok(), b"one".as_slice()).unwrap();
        assert_eq!(
            budget.record_request(
                ReadRequest::InspectContainer(db()),
                Some(ResourceRef::new(2)),
                Some(api())
            ),
            Err(LimitError::ResourceConflict)
        );
        assert_eq!(budget.counts().expansions, 1);
        budget
            .record_request(
                ReadRequest::InspectContainer(db()),
                Some(ResourceRef::new(1)),
                Some(api()),
            )
            .unwrap();
        budget.read_response(ok(), b"two".as_slice()).unwrap();
        let capture = budget.into_capture().unwrap();
        assert_eq!(capture.exchanges().len(), 2);
        assert_eq!(
            capture.exchanges()[0].resource(),
            capture.exchanges()[1].resource()
        );
        assert!(!format!("{capture:?}").contains("db"));
    }

    #[test]
    fn list_selection_is_literal_and_does_not_select_unrelated_peers() {
        let list = br#"[{"Id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","Names":["/app"],"Labels":{"com.example.project":"private"}},{"Id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","Names":["/app-peer"],"Labels":{"com.example.project":"other"}}]"#;
        let ids = |selector| selected_ids(list, &selector).unwrap();
        assert_eq!(
            ids(Selector::ContainerNames(vec![
                NativeId::new("app".into()).unwrap()
            ]))[0]
                .as_str(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(
            ids(Selector::NamePrefix(NativeId::new("app-".into()).unwrap()))[0].as_str(),
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(
            ids(Selector::Label {
                key: ProtectedValue::new(b"com.example.project".to_vec()),
                value: Some(ProtectedValue::new(b"private".to_vec())),
            })[0]
                .as_str(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert!(matches!(
            selected_ids(
                list,
                &Selector::ContainerNames(vec![NativeId::new("missing".into()).unwrap()])
            ),
            Err(AcquisitionError::Selection)
        ));
        assert!(matches!(
            validate_selector(
                &Selector::NamePrefix(NativeId::new("app*".into()).unwrap()),
                limits()
            ),
            Err(AcquisitionError::Selection)
        ));
        assert!(matches!(
            validate_selector(
                &Selector::ContainerIds(vec![NativeId::new("id-a".into()).unwrap()]),
                limits()
            ),
            Err(AcquisitionError::Selection)
        ));
    }

    #[test]
    fn list_ids_and_nested_metadata_are_bounded_before_inspection() {
        let selected = Selector::NamePrefix(NativeId::new("app".into()).unwrap());
        assert_eq!(
            selected_ids(br#"[{"Id":"short","Names":["/app"]}]"#, &selected),
            Err(AcquisitionError::Shape)
        );
        assert_eq!(selected_ids(br#"[{"Id":"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg","Names":["/app"]}]"#, &selected), Err(AcquisitionError::Shape));
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let names = vec!["/app"; MAX_COLLECTION_ITEMS + 1];
        let body = serde_json::json!([{"Id": id, "Names": names}]).to_string();
        assert_eq!(
            selected_ids(body.as_bytes(), &selected),
            Err(AcquisitionError::Shape)
        );
        let labels: serde_json::Map<String, Value> = (0..=MAX_COLLECTION_ITEMS)
            .map(|index| (format!("key{index}"), Value::String("value".to_owned())))
            .collect();
        let body = serde_json::json!([{"Id": id, "Labels": labels}]).to_string();
        let label = Selector::Label {
            key: ProtectedValue::new(b"key0".to_vec()),
            value: None,
        };
        assert_eq!(
            selected_ids(body.as_bytes(), &label),
            Err(AcquisitionError::Shape)
        );
    }

    #[test]
    fn volume_roots_reject_container_name_slashes() {
        assert_eq!(
            validate_selector(
                &Selector::VolumeNames(vec![NativeId::new("/data".into()).unwrap()]),
                limits()
            ),
            Err(AcquisitionError::Selection)
        );
    }

    #[test]
    fn reference_collection_preserves_fallbacks_and_ignores_whole_redaction() {
        let mut related = RelatedResources::default();
        let protected = serde_json::json!({
            "NetworkSettings":{"Networks":{"__docker_lens_redacted__":true}},
            "Mounts":{"__docker_lens_redacted__":true}
        });
        related.include_container(&protected).unwrap();
        assert!(related.networks.is_empty() && related.volumes.is_empty());

        let fixture = serde_json::json!({
            "NetworkSettings":{"Networks":{
                "legacy":{},
                "null-id":{"NetworkID":null},
                "redacted-id":{"NetworkID":{"__docker_lens_redacted__":true}},
                "bound":{"NetworkID":"native-network-id"}
            }},
            "Mounts":[{"Type":"volume","Name":"data"},{"Type":"volume","Name":"data"}]
        });
        related.include_container(&fixture).unwrap();
        related.include_container(&fixture).unwrap();
        let named = |name| NativeId::new(String::from(name)).unwrap();
        assert_eq!(
            related.networks,
            HashMap::from([
                (named("legacy"), true),
                (named("null-id"), true),
                (named("redacted-id"), true),
                (named("native-network-id"), false),
            ])
        );
        assert_eq!(related.volumes, HashSet::from([named("data")]));
        assert_eq!(
            RelatedResources::default().include_container(&serde_json::json!({
                "NetworkSettings":{"Networks":{"malformed":{"NetworkID":42}}}
            })),
            Err(AcquisitionError::Shape)
        );
    }
}
