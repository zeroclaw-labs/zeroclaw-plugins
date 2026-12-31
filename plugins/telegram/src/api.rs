//! The Bot API as the rest of the core sees it: one trait for the requests,
//! the reply envelope, and the multipart body of a file upload.
//!
//! The component shim implements [`BotApi`] over `wasi:http` with the token
//! in hand; tests implement it with a script. Nothing here holds the token or
//! a URL, so no error built here can leak either.

use std::cell::RefCell;
use std::fmt::Write as _;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, Waker};

use serde_json::Value;

/// What Telegram answered: the HTTP status and the JSON envelope, or `Null`
/// when the body was not JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiReply {
    pub status: u16,
    pub body: Value,
}

impl ApiReply {
    /// Only a complete body can provide evidence that Telegram accepted a send.
    pub fn from_http(status: u16, bytes: &[u8], complete: bool, over_limit: bool) -> Self {
        let body = if complete && !over_limit {
            serde_json::from_slice(bytes).unwrap_or(Value::Null)
        } else {
            Value::Null
        };
        Self { status, body }
    }

    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status) && self.body["ok"].as_bool() == Some(true)
    }

    pub fn result(&self) -> Option<&Value> {
        self.body.get("result")
    }

    /// Telegram's `error_code`, or the HTTP status when the envelope has none.
    pub fn error_code(&self) -> i64 {
        self.body
            .get("error_code")
            .and_then(Value::as_i64)
            .unwrap_or(i64::from(self.status))
    }

    pub fn refusal_code(&self) -> Option<i64> {
        let code = self.body["error_code"].as_i64()?;
        (self.body["ok"].as_bool() == Some(false)
            && ((200..300).contains(&self.status) || i64::from(self.status) == code))
            .then_some(code)
    }

    fn bad_request_mentions(&self, reasons: &[&str]) -> bool {
        self.refusal_code() == Some(400)
            && self.body["description"].as_str().is_some_and(|text| {
                let text = text.to_ascii_lowercase();
                reasons.iter().any(|&reason| text.contains(reason))
            })
    }

    pub fn formatting_refused(&self) -> bool {
        self.bad_request_mentions(&[
            "parse entities",
            "parse message text",
            "unsupported parse mode",
            "unsupported start tag",
            "can't find end of the entity",
            "is reserved and must be escaped",
        ])
    }

    pub fn file_url_refused(&self) -> bool {
        self.bad_request_mentions(&[
            "failed to get http url content",
            "wrong type of the web page content",
            "wrong file identifier/http url",
            "wrong http url",
            "wrong file type",
            "webpage_curl_failed",
            "webpage_media_empty",
            "image_process_failed",
            "photo_invalid_dimensions",
            "file is too big",
        ])
    }

    pub fn cannot_edit(&self) -> bool {
        self.bad_request_mentions(&[
            "message to edit not found",
            "message can't be edited",
            "message cannot be edited",
            "message_id_invalid",
        ])
    }

    pub fn already_deleted(&self) -> bool {
        self.bad_request_mentions(&["message to delete not found"])
    }

    pub fn send_failure(&self) -> String {
        if self.body["ok"].as_bool() == Some(false) {
            self.summary()
        } else {
            format!(
                "HTTP {}, delivery unknown (no complete Bot API answer); request not repeated",
                self.status
            )
        }
    }

    /// Telegram's `description`, bounded and with control characters removed.
    pub fn description(&self) -> String {
        let text = self
            .body
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("no description");
        let clean: String = text.chars().filter(|ch| !ch.is_control()).collect();
        redact_bot_tokens(clean).chars().take(200).collect()
    }

    /// The wait Telegram asks for on a flood limit: `parameters.retry_after`,
    /// or one second when a 429 names none. `None` for any other answer.
    pub fn retry_after_secs(&self) -> Option<u64> {
        if self.status != 429 && self.error_code() != 429 {
            return None;
        }
        Some(
            self.body
                .get("parameters")
                .and_then(|parameters| parameters.get("retry_after"))
                .and_then(Value::as_u64)
                .unwrap_or(1),
        )
    }

    /// Whether Telegram refused an edit because the text is already there.
    pub fn not_modified(&self) -> bool {
        self.bad_request_mentions(&["message is not modified"])
    }

    /// The status and Telegram's reason, for an error returned to the host.
    pub fn summary(&self) -> String {
        format!("{}: {}", self.error_code(), self.description())
    }
}

/// Remove token-shaped runs from a diagnostic before truncation.
fn redact_bot_tokens(text: String) -> String {
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i - start < 6 || bytes.get(i) != Some(&b':') {
            continue;
        }
        let secret = i + 1;
        let mut end = secret;
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
        {
            end += 1;
        }
        if end - secret >= 30 {
            out.push_str(&text[copied..start]);
            out.push_str("[bot token]");
            copied = end;
            i = end;
        }
    }
    if copied == 0 {
        return text;
    }
    out.push_str(&text[copied..]);
    out
}

/// A file sent as one part of a multipart request.
#[derive(Debug, Clone, Copy)]
pub struct FilePart<'a> {
    /// The form field: `photo`, `document`, `video`, `audio` or `voice`.
    pub field: &'a str,
    pub file_name: &'a str,
    pub mime_type: Option<&'a str>,
    pub data: &'a [u8],
}

/// An owned receive-side operation. Inspect it once per host call. A pending
/// operation keeps its transport resources, without borrowing the call frame.
pub type Pending<T> = Pin<Box<dyn Future<Output = Result<T, String>>>>;

/// The foreground needed this receive operation's connection slot.
pub const PREEMPTED: &str = "receive operation interrupted for an outbound request";

pub fn inspect<T>(request: &mut Pending<T>) -> Poll<Result<T, String>> {
    request
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
}

type Exchange<T> = RefCell<Option<Pending<T>>>;

/// Receive I/O normally uses a separate connection. If the host only grants
/// one slot, drop the background exchanges before retrying the unsent call.
pub struct ReceiveConnections<T>(RefCell<Vec<Weak<Exchange<T>>>>);

impl<T> Default for ReceiveConnections<T> {
    fn default() -> Self {
        Self(RefCell::default())
    }
}

impl<T: 'static> ReceiveConnections<T> {
    pub fn track(&self, exchange: Pending<T>) -> Pending<T> {
        let slot = Rc::new(RefCell::new(Some(exchange)));
        let mut live = self.0.borrow_mut();
        live.retain(|weak| weak.strong_count() != 0);
        live.push(Rc::downgrade(&slot));
        Box::pin(poll_fn(move |cx| match slot.borrow_mut().as_mut() {
            Some(exchange) => exchange.as_mut().poll(cx),
            None => Poll::Ready(Err(PREEMPTED.to_string())),
        }))
    }

    pub fn release(&self) -> bool {
        let mut released = false;
        for slot in self
            .0
            .borrow_mut()
            .drain(..)
            .filter_map(|weak| weak.upgrade())
        {
            released |= slot.borrow_mut().take().is_some();
        }
        released
    }

    pub fn foreground<R>(&self, mut send: impl FnMut() -> Result<R, String>) -> Result<R, String> {
        match send() {
            Err(error) if error == "ConnectionLimitReached" && self.release() => send(),
            result => result,
        }
    }
}

/// What the core needs from outside, so its rules can be tested without a
/// network or a real clock.
pub trait BotApi {
    /// Milliseconds on a monotonic clock.
    fn now_ms(&self) -> u64;
    /// Whether this listener call has time to advance more receive work.
    fn receive_time_left(&self) -> bool {
        true
    }
    fn sleep_ms(&mut self, ms: u64);
    /// Call a Bot API method with a JSON body. `Err` is why no answer came,
    /// as a short name with no URL in it.
    fn call(&mut self, method: &str, body: &Value) -> Result<ApiReply, String>;
    /// Start a JSON request without waiting for the connection or the answer.
    fn begin(&mut self, method: &str, body: &Value) -> Pending<ApiReply>;
    /// Call a Bot API method with form fields and one file.
    fn upload(
        &mut self,
        method: &str,
        fields: &[(&str, String)],
        file: &FilePart<'_>,
    ) -> Result<ApiReply, String>;
    /// Fetch a file by the `file_path` that `getFile` returned, refusing more
    /// than `max_bytes`.
    fn download(&mut self, file_path: &str, max_bytes: u64) -> Pending<Vec<u8>>;
}

/// Whether a request may still start: a call that began at `started_ms` must
/// not begin another request after `budget_ms`, so it ends inside the host's
/// deadline for one plugin call.
pub fn within_budget(api: &impl BotApi, started_ms: u64, budget_ms: u64) -> bool {
    api.now_ms().saturating_sub(started_ms) < budget_ms
}

/// Pause before the one retry of a request that never reached Telegram.
pub const RETRY_PAUSE_MS: u64 = 250;

/// Whether a transport error means the request never reached Telegram: the
/// name did not resolve, the connection was not made, or TLS did not
/// complete. Sending such a request again cannot deliver it twice. A read
/// timeout is not on the list: the request may have arrived.
pub fn not_sent(error: &str) -> bool {
    matches!(
        error,
        "DnsTimeout"
            | "DnsError"
            | "DestinationNotFound"
            | "DestinationUnavailable"
            | "DestinationIpUnroutable"
            | "ConnectionRefused"
            | "ConnectionTimeout"
            | "ConnectionLimitReached"
            | "TlsProtocolError"
    )
}

/// Keep a connect-stage error distinct from a request whose result was lost.
pub fn send_transport_error(error: String) -> String {
    if not_sent(&error) || error == "out of time for this call" {
        error
    } else {
        format!("{error}, delivery unknown; request not repeated")
    }
}

/// Call a Bot API method, and once more if the first attempt never reached
/// Telegram. Every request opens its own connection, and now and then one
/// stalls before it is made.
pub fn call_retrying<A: BotApi>(
    api: &mut A,
    method: &str,
    body: &Value,
) -> Result<ApiReply, String> {
    match api.call(method, body) {
        Err(error) if not_sent(&error) => {
            api.sleep_ms(RETRY_PAUSE_MS);
            api.call(method, body)
        }
        answer => answer,
    }
    .map_err(send_transport_error)
}

/// One receive-side method, including the same single connect-stage retry
/// as an outbound method. The pause also yields the instance to the host.
pub struct ReceiveCall {
    method: &'static str,
    body: Value,
    answer: Option<Pending<ApiReply>>,
    retry_at: Option<u64>,
    kind: ReceiveKind,
    waiting_for_slot: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiveKind {
    Repeatable,
    Notice,
    ApprovalFeedback,
}

impl ReceiveCall {
    pub fn new(method: &'static str, body: Value) -> Self {
        Self {
            method,
            body,
            answer: None,
            retry_at: None,
            kind: ReceiveKind::Repeatable,
            waiting_for_slot: false,
        }
    }

    /// A notice is sent again only when it certainly never left.
    pub fn once(method: &'static str, body: Value) -> Self {
        Self {
            kind: ReceiveKind::Notice,
            ..Self::new(method, body)
        }
    }

    pub fn feedback(method: &'static str, body: Value) -> Self {
        Self {
            kind: ReceiveKind::ApprovalFeedback,
            ..Self::new(method, body)
        }
    }

    pub fn waiting_for_slot(&self) -> bool {
        self.waiting_for_slot
    }

    pub fn step(&mut self, api: &mut impl BotApi) -> Poll<Result<ApiReply, String>> {
        if self.retry_at.is_some_and(|at| api.now_ms() < at) {
            return Poll::Pending;
        }
        let request = self
            .answer
            .get_or_insert_with(|| api.begin(self.method, &self.body));
        match inspect(request) {
            Poll::Ready(Err(error))
                if self.kind == ReceiveKind::ApprovalFeedback
                    && error == "ConnectionLimitReached" =>
            {
                self.answer = None;
                self.waiting_for_slot = true;
                Poll::Pending
            }
            Poll::Ready(Err(error)) if error == PREEMPTED && self.kind != ReceiveKind::Notice => {
                self.answer = None;
                Poll::Pending
            }
            Poll::Ready(Err(error)) if self.retry_at.is_none() && not_sent(&error) => {
                self.answer = None;
                self.retry_at = Some(api.now_ms().saturating_add(RETRY_PAUSE_MS));
                Poll::Pending
            }
            result => result,
        }
    }
}

/// [`call_retrying`] for an upload.
pub fn upload_retrying<A: BotApi>(
    api: &mut A,
    method: &str,
    fields: &[(&str, String)],
    file: &FilePart<'_>,
) -> Result<ApiReply, String> {
    match api.upload(method, fields, file) {
        Err(error) if not_sent(&error) => {
            api.sleep_ms(RETRY_PAUSE_MS);
            api.upload(method, fields, file)
        }
        answer => answer,
    }
    .map_err(send_transport_error)
}

// ── multipart/form-data ──────────────────────────────────────────────────────

/// A boundary that does not occur in `data`. `seed` varies it between calls.
pub fn pick_boundary(seed: u64, data: &[u8]) -> String {
    let mut seed = seed;
    loop {
        let boundary = format!("zeroclaw-telegram-{seed:016x}");
        if !contains(data, boundary.as_bytes()) {
            return boundary;
        }
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// A header value with the characters that would end it removed.
fn header_safe(value: &str) -> String {
    value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '"' && *ch != '\\')
        .collect()
}

/// The `Content-Type` header for a body built with `boundary`.
pub fn multipart_content_type(boundary: &str) -> String {
    format!("multipart/form-data; boundary={boundary}")
}

/// A `multipart/form-data` body: each text field, then the file.
pub fn multipart_body(boundary: &str, fields: &[(&str, String)], file: &FilePart<'_>) -> Vec<u8> {
    let mut body = Vec::with_capacity(file.data.len() + 512);
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"\r\n\r\n",
                header_safe(name)
            )
            .as_bytes(),
        );
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    let file_name = match header_safe(file.file_name) {
        name if name.is_empty() => "file".to_string(),
        name => name,
    };
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{file_name}\"\r\nContent-Type: {}\r\n\r\n",
            header_safe(file.field),
            header_safe(file.mime_type.unwrap_or("application/octet-stream")),
        )
        .as_bytes(),
    );
    body.extend_from_slice(file.data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

/// An `http` or `https` URL split the way `wasi:http` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTarget {
    pub https: bool,
    pub authority: String,
    /// The path and query, `/` when the URL has neither.
    pub path_with_query: String,
}

/// Split an `http` or `https` URL for `wasi:http`. `None` for any other
/// scheme, an empty host, or embedded credentials.
pub fn split_http_url(url: &str) -> Option<HttpTarget> {
    let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else {
        (false, url.strip_prefix("http://")?)
    };
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') || authority.contains('#') {
        return None;
    }
    let path_with_query = match tail {
        "" => "/".to_string(),
        tail if tail.starts_with('?') => format!("/{tail}"),
        tail => tail.to_string(),
    };
    Some(HttpTarget {
        https,
        authority: authority.to_string(),
        path_with_query: path_with_query.split('#').next().unwrap_or("/").to_string(),
    })
}

/// Percent-encode a `getFile` path for a URL, keeping `/` between segments.
pub fn encode_file_path(file_path: &str) -> String {
    let mut out = String::with_capacity(file_path.len());
    for byte in file_path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}
