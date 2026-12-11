//! A ZeroClaw channel plugin for Telegram, over the Bot API through
//! `wasi:http`.
//!
//! It does what ZeroClaw's built-in Telegram channel does, as far as the
//! plugin contract carries it: replies converted from Markdown and split at
//! the message limit, files in both directions, typing, reactions, drafts
//! edited in place while a reply streams, and tool approvals with buttons.
//! The README lists what the contract cannot carry.
//!
//! The host runs one call on an instance at a time and bounds each one, so
//! `poll-message` starts a Bot API request or checks one already running.
//! No receive-side network wait holds the export lock.
//!
//! The rules live in the pure modules below, covered by host tests; the
//! component shim in this file performs the I/O they ask for. The public
//! config is read with `config.get`, and the bot token with `secrets.get`,
//! inside each call that needs them, and neither is kept: an edited setting or
//! a rotated token applies on the next call.
//!
//! Build:  rustup target add wasm32-wasip2
//!         cargo build --target wasm32-wasip2 --release

pub mod api;
pub mod approval;
pub mod format;
pub mod outbound;
pub mod poll;
pub mod session;
pub mod telegram;

#[cfg(target_family = "wasm")]
mod component {
    wit_bindgen::generate!({
        path: "../../wit/v0",
        world: "channel-plugin",
        features: ["plugins-wit-v0"],
    });

    use std::cell::RefCell;
    use std::future::ready;
    use std::hash::{BuildHasher, RandomState};
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use serde_json::{json, Value};

    use crate::api::{
        encode_file_path, multipart_body, multipart_content_type, pick_boundary, ApiReply, BotApi,
        FilePart, Pending, ReceiveConnections,
    };
    use crate::approval::{Decision, Request};
    use crate::outbound::{self, TOO_LARGE};
    use crate::poll::{Health, Notice, Trouble};
    use crate::session::{Event, Session};
    use crate::telegram::{
        bot_id_from_token, Attachment, BotIdentity, Inbound, StreamMode, TelegramConfig,
    };

    use exports::zeroclaw::plugin::channel::{
        ApprovalRequest, ApprovalResponse, ChannelCapabilities, Guest as Channel, InboundMessage,
        MediaAttachment, SendMessage, WebhookRejection, WebhookRequest, WebhookResponse,
    };
    use exports::zeroclaw::plugin::plugin_info::Guest as PluginInfo;
    use zeroclaw::plugin::logging::{self, LogLevel, PluginAction, PluginEvent, PluginOutcome};
    use zeroclaw::plugin::{config, secrets};

    const PLUGIN_NAME: &str = "telegram";
    const TOKEN_PROPERTY: &str = "bot_token";
    const USER_AGENT: &str = concat!(
        "zeroclaw-telegram/",
        env!("CARGO_PKG_VERSION"),
        " (https://github.com/zeroclaw-labs/zeroclaw-plugins)"
    );
    /// Every request of one call ends by this long after the call began, so
    /// the call returns inside the host's deadline (30 s by default).
    const CALL_LIMIT: Duration = Duration::from_secs(26);
    /// Time an approval call may take beyond the wait it is configured for.
    const APPROVAL_MARGIN: Duration = Duration::from_secs(6);

    /// What the host reads outside a call, where config is unavailable. A
    /// rebuilt instance must report the same values, so they are taken from
    /// config in `configure` and never from the network.
    struct Boot {
        drafts: bool,
        approvals: bool,
        username: Option<String>,
    }

    /// Everything one instance keeps between calls.
    struct Instance {
        session: Session,
        account_key: RandomState,
        account: u64,
        credential: u64,
        receive: Rc<ReceiveConnections<http::Answer>>,
        boot: Boot,
        /// Config or the token could not be read on the last poll.
        config_unavailable: bool,
    }

    thread_local! {
        // The component model does not re-enter a guest during a host call, so
        // holding this borrow across one cannot be observed.
        static INSTANCE: RefCell<Option<Instance>> = const { RefCell::new(None) };
        static CLOCK: Instant = Instant::now();
    }

    fn with_instance<R>(f: impl FnOnce(&mut Instance) -> R) -> Option<R> {
        INSTANCE.with(|cell| cell.borrow_mut().as_mut().map(f))
    }

    /// Monotonic milliseconds, for timers.
    fn now_ms() -> u64 {
        CLOCK.with(|origin| u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX))
    }

    fn seed() -> u64 {
        use std::hash::{BuildHasher, Hasher};
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(now_ms());
        hasher.finish()
    }

    // ── host services, read at the point of use ──────────────────────────────

    fn public_config() -> Result<TelegramConfig, String> {
        let json = config::get()
            .map_err(|error| format!("telegram: config unavailable ({})", error.name()))?;
        TelegramConfig::from_public_json(&json)
    }

    fn bot_token() -> Result<String, String> {
        let token = secrets::get(TOKEN_PROPERTY)
            .map_err(|error| format!("telegram: cannot read bot_token ({})", error.name()))?;
        if token.trim().is_empty() {
            return Err("telegram: bot_token is empty".to_string());
        }
        Ok(token)
    }

    fn log(
        level: LogLevel,
        action: PluginAction,
        outcome: Option<PluginOutcome>,
        message: &str,
        attrs: Value,
    ) {
        logging::log_record(
            level,
            &PluginEvent {
                function_name: "telegram::channel".to_string(),
                action,
                outcome,
                duration_ms: None,
                attrs: Some(attrs.to_string()),
                message: message.to_string(),
            },
        );
    }

    /// Write the records a call produced. Never the token, a URL, or message
    /// content.
    fn report(events: Vec<Event>) {
        for event in events {
            match event {
                Event::Poll(Notice::Failed {
                    trouble,
                    code,
                    detail,
                    retry_in_ms,
                }) => {
                    let level = match trouble {
                        Trouble::Unauthorized | Trouble::Conflict => LogLevel::Error,
                        _ => LogLevel::Warn,
                    };
                    log(
                        level,
                        PluginAction::Fail,
                        Some(PluginOutcome::Failure),
                        "telegram: getUpdates is failing; backing off",
                        json!({
                            "reason": trouble.as_str(),
                            "code": code,
                            "detail": detail,
                            "hint": trouble.hint(),
                            "retry_in_secs": retry_in_ms / 1000,
                        }),
                    );
                }
                Event::Poll(Notice::Recovered { after }) => log(
                    LogLevel::Info,
                    PluginAction::Reconnect,
                    Some(PluginOutcome::Success),
                    "telegram: getUpdates works again",
                    json!({ "after": after.as_str() }),
                ),
                Event::UsernameUnknown(detail) => log(
                    LogLevel::Warn,
                    PluginAction::Query,
                    Some(PluginOutcome::Failure),
                    "telegram: could not learn the bot's username; group messages are dropped while mention_only is on",
                    json!({ "detail": detail, "hint": "set bot_username in this instance's config" }),
                ),
                Event::CommandsNotRegistered(detail) => log(
                    LogLevel::Warn,
                    PluginAction::Register,
                    Some(PluginOutcome::Failure),
                    "telegram: could not register the bot commands",
                    json!({ "detail": detail }),
                ),
                Event::MediaSkipped { file_name, reason } => log(
                    LogLevel::Warn,
                    PluginAction::Skip,
                    Some(PluginOutcome::Failure),
                    "telegram: a message was delivered without one of its files",
                    json!({ "file_name": file_name, "reason": reason }),
                ),
                Event::SenderNotAllowed { identity } => log(
                    LogLevel::Warn,
                    PluginAction::Reject,
                    None,
                    "telegram: a sender who is not allowed wrote; a notice to them is queued",
                    json!({
                        "sender": identity,
                        "hint": "add the username or id to allowed_users and to the agent's peer group",
                    }),
                ),
                Event::ApprovalNotAccepted => log(
                    LogLevel::Warn,
                    PluginAction::Reject,
                    None,
                    "telegram: an approval button was pressed by someone who may not decide",
                    json!({ "hint": "list who may decide in approvers" }),
                ),
            }
        }
    }

    // ── the Bot API over wasi:http ───────────────────────────────────────────

    mod http {
        use std::borrow::Cow;
        use std::cell::Cell;
        use std::future::{poll_fn, Future};
        use std::pin::pin;
        use std::task::Poll;
        use std::task::{Context, Waker};
        use std::time::{Duration, Instant};

        use wasip2::clocks::monotonic_clock::subscribe_duration;
        use wasip2::http::outgoing_handler;
        use wasip2::http::types::{
            ErrorCode, Fields, Method, OutgoingBody, OutgoingRequest, RequestOptions, Scheme,
        };
        use wasip2::io::poll::{poll, Pollable};
        use wasip2::io::streams::StreamError;

        use crate::api::{split_http_url, Pending};

        /// Per-request bounds. `wasi:http` applies the first three; writing
        /// the request and reading the answer stop at `total`, and the answer
        /// at `max_body`.
        #[derive(Clone, Copy)]
        pub struct Limits {
            pub connect: Duration,
            pub first_byte: Duration,
            pub between_bytes: Duration,
            pub total: Duration,
            pub max_body: usize,
        }

        /// A Bot API method call.
        pub const API: Limits = Limits {
            connect: Duration::from_secs(4),
            first_byte: Duration::from_secs(8),
            between_bytes: Duration::from_secs(4),
            total: Duration::from_secs(12),
            max_body: 4 * 1024 * 1024,
        };

        /// The health probe: inside `channel doctor`'s 10 s limit.
        pub const PROBE: Limits = Limits {
            connect: Duration::from_secs(2),
            first_byte: Duration::from_secs(3),
            between_bytes: Duration::from_secs(1),
            total: Duration::from_secs(5),
            max_body: 64 * 1024,
        };

        /// A file in either direction.
        pub const TRANSFER: Limits = Limits {
            connect: Duration::from_secs(4),
            first_byte: Duration::from_secs(15),
            between_bytes: Duration::from_secs(5),
            total: Duration::from_secs(22),
            max_body: 256 * 1024,
        };

        impl Limits {
            /// These limits cut to the time left before `deadline`. `None`
            /// when no time is left.
            pub fn before(mut self, deadline: Instant) -> Option<Self> {
                let left = deadline.checked_duration_since(Instant::now())?;
                if left.is_zero() {
                    return None;
                }
                self.connect = self.connect.min(left);
                self.first_byte = self.first_byte.min(left);
                self.between_bytes = self.between_bytes.min(left);
                self.total = self.total.min(left);
                Some(self)
            }
        }

        pub enum Verb {
            Get,
            Post,
        }

        /// An answer: the status and as much of the body as arrived.
        pub struct Answer {
            pub status: u16,
            pub body: Vec<u8>,
            /// The body ended; `false` when it stalled or ran out of time.
            pub complete: bool,
            /// The body was longer than `max_body`.
            pub over_limit: bool,
        }

        fn nanos(duration: Duration) -> u64 {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        }

        /// The `wasi:http` error variant's name, without its type or payload.
        /// The URL carries the bot token, so no error here may include it.
        fn error_name(code: &ErrorCode) -> String {
            let text = format!("{code:?}");
            let name = text.split(['(', ' ', '{']).next().unwrap_or("error");
            name.trim_start_matches("ErrorCode::").to_string()
        }

        fn prepare(
            verb: Verb,
            url: &str,
            headers: &[(&str, &str)],
            limits: &Limits,
        ) -> Result<(OutgoingRequest, RequestOptions), String> {
            let target = split_http_url(url).ok_or("not an http or https URL")?;
            let list: Vec<(String, Vec<u8>)> = headers
                .iter()
                .map(|(name, value)| ((*name).to_string(), value.as_bytes().to_vec()))
                .collect();
            let fields =
                Fields::from_list(&list).map_err(|error| format!("invalid header ({error:?})"))?;
            let request = OutgoingRequest::new(fields);
            let method = match verb {
                Verb::Get => Method::Get,
                Verb::Post => Method::Post,
            };
            let scheme = if target.https {
                Scheme::Https
            } else {
                Scheme::Http
            };
            request
                .set_method(&method)
                .and_then(|()| request.set_scheme(Some(&scheme)))
                .and_then(|()| request.set_authority(Some(&target.authority)))
                .and_then(|()| request.set_path_with_query(Some(&target.path_with_query)))
                .map_err(|()| "the request target was refused".to_string())?;
            let options = RequestOptions::new();
            // A host that does not support a timeout keeps its own default.
            let _ = options.set_connect_timeout(Some(nanos(limits.connect)));
            let _ = options.set_first_byte_timeout(Some(nanos(limits.first_byte)));
            let _ = options.set_between_bytes_timeout(Some(nanos(limits.between_bytes)));
            Ok((request, options))
        }

        /// How long one `poll-message` may wait for receive-side I/O that is
        /// already under way: an answer that has begun to arrive, or a file
        /// or lookup that a received message cannot go on without. The
        /// listener's next call can be half a second away, so finishing here
        /// is what keeps a message from waiting for it. The instance is held
        /// for at most this long.
        pub const BRIEF_WAIT: Duration = Duration::from_millis(300);

        thread_local! {
            /// Until when the running call may wait as [`BRIEF_WAIT`]
            /// describes. Unset outside `poll-message`.
            static PATIENCE: Cell<Option<Instant>> = const { Cell::new(None) };
        }

        /// Gives the running call its patience and takes it away when the
        /// call ends.
        pub struct Patient;

        impl Patient {
            pub fn for_this_call() -> Self {
                PATIENCE.set(Some(Instant::now() + BRIEF_WAIT));
                Self
            }
        }

        impl Drop for Patient {
            fn drop(&mut self) {
                PATIENCE.set(None);
            }
        }

        /// Whether the running call may still wait.
        pub fn patience_left() -> bool {
            PATIENCE.get().is_some_and(|until| Instant::now() < until)
        }

        /// Foreground exports may wait for I/O up to their deadline. A
        /// receive-side export returns control to the listener, after at
        /// most a brief wait.
        struct Wait {
            deadline: Instant,
            alarm: Option<Pollable>,
            /// Something already received is waiting for this answer.
            wanted: bool,
            /// Waits in a row that ended at once.
            quick: Cell<u32>,
        }

        /// Waits in a row that may end at once before the call gives up
        /// waiting on a request.
        const MAX_QUICK_LOOKS: u32 = 16;

        impl Wait {
            /// What to do when `io` is not ready: `None` to look at it again
            /// after a wait, or the result to return now. `arriving` says the
            /// answer has started to come in.
            fn pending<T>(
                &self,
                io: impl FnOnce() -> Pollable,
                arriving: bool,
            ) -> Option<Poll<Result<T, String>>> {
                let now = Instant::now();
                if let Some(alarm) = &self.alarm {
                    let _ = poll(&[&io(), alarm]);
                } else if (self.wanted || arriving) && self.quick.get() < MAX_QUICK_LOOKS {
                    // Never past the request's own deadline, whatever the
                    // call has left.
                    let left = PATIENCE
                        .get()
                        .and_then(|until| until.min(self.deadline).checked_duration_since(now))
                        .filter(|left| !left.is_zero());
                    if let Some(left) = left {
                        let timer = subscribe_duration(nanos(left));
                        let _ = poll(&[&io(), &timer]);
                        // I/O that says it is ready and then has nothing is
                        // looked at a few times, not for the whole wait.
                        if now.elapsed() < Duration::from_millis(1) {
                            self.quick.set(self.quick.get() + 1);
                        } else {
                            self.quick.set(0);
                        }
                        if Instant::now() < self.deadline {
                            return None;
                        }
                    }
                }
                Some(if Instant::now() >= self.deadline {
                    Poll::Ready(Err("request timed out".to_string()))
                } else {
                    Poll::Pending
                })
            }
        }

        /// Construct the request using this frame's credentials. Only its
        /// WASI handles and payload are needed once handle() has dispatched it.
        fn exchange<'a>(
            verb: Verb,
            url: &str,
            headers: &[(&str, &str)],
            payload: Option<Cow<'a, [u8]>>,
            limits: Limits,
            foreground: bool,
            wanted: bool,
        ) -> Result<impl Future<Output = Result<Answer, String>> + 'a, String> {
            let wait = Wait {
                deadline: Instant::now() + limits.total,
                alarm: foreground.then(|| subscribe_duration(nanos(limits.total))),
                wanted,
                quick: Cell::new(0),
            };
            let (request, options) = prepare(verb, url, headers, &limits)?;
            let outgoing = request.body().map_err(|()| "request body unavailable")?;
            let future = outgoing_handler::handle(request, Some(options))
                .map_err(|error| error_name(&error))?;
            Ok(async move {
                let written: Result<(), String> = async {
                    if let Some(bytes) = &payload {
                        let stream = outgoing
                            .write()
                            .map_err(|()| "request stream unavailable")?;
                        let mut rest: &[u8] = bytes;
                        while !rest.is_empty() {
                            let n = poll_fn(|_| loop {
                                match stream.check_write() {
                                    Ok(0) => {
                                        if let Some(outcome) =
                                            wait.pending(|| stream.subscribe(), false)
                                        {
                                            return outcome;
                                        }
                                    }
                                    Ok(n) => return Poll::Ready(Ok(n)),
                                    Err(_) => {
                                        return Poll::Ready(Err(
                                            "writing the request failed".to_string()
                                        ))
                                    }
                                }
                            })
                            .await?;
                            let n = rest.len().min(usize::try_from(n).unwrap_or(usize::MAX));
                            stream
                                .write(&rest[..n])
                                .map_err(|_| "writing the request failed")?;
                            rest = &rest[n..];
                        }
                    }
                    Ok(())
                }
                .await;
                if written.is_ok() {
                    OutgoingBody::finish(outgoing, None).map_err(|error| error_name(&error))?;
                } else {
                    // A connect refusal can close the output stream first.
                    // Obtain the authoritative transport error from the future.
                    drop(outgoing);
                }
                let headers_ready = future.subscribe();
                let response = poll_fn(|_| loop {
                    if headers_ready.ready() {
                        if let Some(result) = future.get() {
                            return Poll::Ready(
                                result.map_err(|()| "response already taken".to_string()),
                            );
                        }
                    }
                    if let Some(outcome) = wait.pending(|| future.subscribe(), false) {
                        return outcome;
                    }
                })
                .await?
                .map_err(|error| error_name(&error))?;
                written?;
                drop(headers_ready);
                let status = response.status();
                let incoming = response
                    .consume()
                    .map_err(|()| "response body unavailable")?;
                let stream = incoming
                    .stream()
                    .map_err(|()| "response stream unavailable")?;
                let mut body = Vec::new();
                let read = poll_fn(|_| {
                    // Bound imports and copying per tick, also for tiny chunks.
                    for _ in 0..64 {
                        match stream.read(64 * 1024) {
                            Ok(chunk) if chunk.is_empty() => {
                                // The headers are in, so the rest is on its way.
                                if let Some(outcome) = wait.pending(|| stream.subscribe(), true) {
                                    return outcome;
                                }
                            }
                            Ok(chunk) if chunk.len() > limits.max_body - body.len() => {
                                return Poll::Ready(Ok(true));
                            }
                            Ok(chunk) => body.extend_from_slice(&chunk),
                            Err(StreamError::Closed) => return Poll::Ready(Ok(false)),
                            Err(_) => {
                                return Poll::Ready(Err("reading the response failed".to_string()))
                            }
                        }
                    }
                    Poll::Pending
                })
                .await;
                drop(stream);
                drop(incoming);
                Ok(Answer {
                    status,
                    body,
                    complete: read.is_ok(),
                    over_limit: read.unwrap_or(false),
                })
            })
        }

        /// Complete a foreground request before returning from the export.
        pub fn request(
            verb: Verb,
            url: &str,
            headers: &[(&str, &str)],
            body: Option<&[u8]>,
            limits: &Limits,
        ) -> Result<Answer, String> {
            let deadline = Instant::now() + limits.total;
            let mut request = pin!(exchange(
                verb,
                url,
                headers,
                body.map(Cow::Borrowed),
                *limits,
                true,
                false
            )?);
            while Instant::now() < deadline {
                if let Poll::Ready(answer) = request
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                {
                    return answer;
                }
            }
            Err("request timed out".to_string())
        }

        /// Keep the absolute lifetime bound across exports, including a
        /// connection that produces a trickle of data or never becomes ready.
        pub fn begin(
            verb: Verb,
            url: &str,
            headers: &[(&str, &str)],
            body: Option<Vec<u8>>,
            limits: Limits,
            wanted: bool,
        ) -> Result<Pending<Answer>, String> {
            let deadline = Instant::now() + limits.total;
            let mut request = Box::pin(exchange(
                verb,
                url,
                headers,
                body.map(Cow::Owned),
                limits,
                false,
                wanted,
            )?);
            Ok(Box::pin(poll_fn(move |cx| {
                if Instant::now() >= deadline {
                    Poll::Ready(Err("receive request timed out".to_string()))
                } else {
                    request.as_mut().poll(cx)
                }
            })))
        }
    }

    /// The Bot API for one call, with the token in hand. Dropped when the
    /// call ends.
    struct Telegram<'a> {
        base: &'a str,
        token: &'a str,
        receive: Rc<ReceiveConnections<http::Answer>>,
        /// No request of this call runs past this.
        deadline: Instant,
    }

    impl Telegram<'_> {
        fn method_url(&self, method: &str) -> String {
            format!("{}/bot{}/{method}", self.base, self.token)
        }

        fn limits(&self, limits: http::Limits) -> Result<http::Limits, String> {
            limits
                .before(self.deadline)
                .ok_or_else(|| "out of time for this call".to_string())
        }

        fn post(
            &self,
            method: &str,
            content_type: &str,
            body: &[u8],
            limits: http::Limits,
        ) -> Result<ApiReply, String> {
            let answer = self.receive.foreground(|| {
                http::request(
                    http::Verb::Post,
                    &self.method_url(method),
                    &[("content-type", content_type), ("user-agent", USER_AGENT)],
                    Some(body),
                    &self.limits(limits)?,
                )
            })?;
            Ok(ApiReply::from_http(
                answer.status,
                &answer.body,
                answer.complete,
                answer.over_limit,
            ))
        }
    }

    impl BotApi for Telegram<'_> {
        fn now_ms(&self) -> u64 {
            now_ms()
        }

        fn sleep_ms(&mut self, ms: u64) {
            std::thread::sleep(Duration::from_millis(ms));
        }

        fn call(&mut self, method: &str, body: &Value) -> Result<ApiReply, String> {
            self.post(
                method,
                "application/json",
                body.to_string().as_bytes(),
                http::API,
            )
        }

        fn upload(
            &mut self,
            method: &str,
            fields: &[(&str, String)],
            file: &FilePart<'_>,
        ) -> Result<ApiReply, String> {
            let boundary = pick_boundary(seed(), file.data);
            let body = multipart_body(&boundary, fields, file);
            self.post(
                method,
                &multipart_content_type(&boundary),
                &body,
                http::TRANSFER,
            )
        }

        fn begin(&mut self, method: &str, body: &Value) -> Pending<ApiReply> {
            let mut limits = http::API;
            if method == "getUpdates" {
                let wait = Duration::from_secs(body["timeout"].as_u64().unwrap_or_default());
                limits.first_byte += wait;
                limits.total += wait;
            }
            let request = http::begin(
                http::Verb::Post,
                &self.method_url(method),
                &[
                    ("content-type", "application/json"),
                    ("user-agent", USER_AGENT),
                ],
                Some(body.to_string().into_bytes()),
                limits,
                // The two lookups a received message is held for. Nothing
                // else started here is worth holding the call for.
                matches!(method, "getFile" | "getMe"),
            );
            let answer = match request {
                Ok(request) => self.receive.track(request),
                Err(error) => return Box::pin(ready(Err(error))),
            };
            Box::pin(async move {
                let answer = answer.await?;
                if !answer.complete {
                    return Err("reading the response failed".to_string());
                }
                if answer.over_limit {
                    return Err("Bot API response exceeded the size limit".to_string());
                }
                Ok(ApiReply {
                    status: answer.status,
                    body: serde_json::from_slice(&answer.body).unwrap_or(Value::Null),
                })
            })
        }

        fn download(&mut self, file_path: &str, max_bytes: u64) -> Pending<Vec<u8>> {
            let url = format!(
                "{}/file/bot{}/{}",
                self.base,
                self.token,
                encode_file_path(file_path)
            );
            let mut limits = http::TRANSFER;
            limits.max_body = usize::try_from(max_bytes).unwrap_or(usize::MAX);
            let answer = match http::begin(
                http::Verb::Get,
                &url,
                &[("user-agent", USER_AGENT)],
                None,
                limits,
                true,
            ) {
                Ok(request) => self.receive.track(request),
                Err(error) => return Box::pin(ready(Err(error))),
            };
            Box::pin(async move {
                let answer = answer.await?;
                if !(200..300).contains(&answer.status) {
                    return Err(format!("the download answered {}", answer.status));
                }
                if answer.over_limit {
                    return Err(TOO_LARGE.to_string());
                }
                if !answer.complete {
                    return Err("reading the file failed".to_string());
                }
                Ok(answer.body)
            })
        }
    }

    /// The reaction the host sets on a message it has accepted.
    const ACCEPTED_MARK: &str = "👀";

    /// Steps one `poll-message` takes on a message that is waiting for its
    /// files, within the brief wait the call is allowed.
    const MAX_STEPS_PER_CALL: u32 = 8;

    /// Run `work` with the current config and a Bot API client. The token is
    /// read here and dropped when `work` returns.
    fn with_api<R>(
        limit: impl FnOnce(&TelegramConfig) -> Duration,
        work: impl FnOnce(&mut Instance, &TelegramConfig, &mut Telegram<'_>) -> R,
    ) -> Result<R, String> {
        let started = Instant::now();
        let cfg = public_config()?;
        let deadline = started + limit(&cfg);
        let token = bot_token()?;
        let done = with_instance(|instance| {
            let id = bot_id_from_token(&token);
            let credential = instance.account_key.hash_one(token.as_str());
            let account = instance
                .account_key
                .hash_one((cfg.api_base_url.as_str(), id));
            if account != instance.account || (id.is_none() && credential != instance.credential) {
                instance.session = Session::new(BotIdentity {
                    id,
                    username: cfg.bot_username.clone(),
                });
                instance.account = account;
            } else if credential != instance.credential {
                instance.receive.release();
                instance.session.refresh_token();
            }
            instance.credential = credential;
            let mut api = Telegram {
                base: &cfg.api_base_url,
                token: &token,
                deadline,
                receive: instance.receive.clone(),
            };
            let result = work(instance, &cfg, &mut api);
            (result, std::mem::take(&mut instance.session.events))
        });
        drop(token);
        let (result, events) = done.ok_or("telegram: the instance is not configured")?;
        report(events);
        Ok(result)
    }

    /// The ordinary deadline for an outbound call.
    fn outbound<R>(
        work: impl FnOnce(&mut Instance, &TelegramConfig, &mut Telegram<'_>) -> R,
    ) -> Result<R, String> {
        with_api(|_| CALL_LIMIT, work)
    }

    /// Ask Telegram whether it accepts the token. Used only before the first
    /// poll, which is when `zeroclaw channel doctor` asks about health.
    fn token_accepted() -> bool {
        let Ok(cfg) = public_config() else {
            return false;
        };
        let Ok(token) = bot_token() else {
            return false;
        };
        let url = format!("{}/bot{token}/getMe", cfg.api_base_url);
        let answer = http::request(
            http::Verb::Get,
            &url,
            &[("user-agent", USER_AGENT)],
            None,
            &http::PROBE,
        );
        drop(token);
        answer.is_ok_and(|answer| answer.status == 200)
    }

    fn to_wit(inbound: Inbound) -> InboundMessage {
        InboundMessage {
            id: inbound.id,
            sender: inbound.sender,
            reply_target: inbound.reply_target,
            content: inbound.content,
            channel: PLUGIN_NAME.to_string(),
            channel_alias: None,
            timestamp: inbound.timestamp,
            thread_ts: inbound.thread_ts,
            interruption_scope_id: None,
            attachments: inbound
                .attachments
                .into_iter()
                .map(|file| MediaAttachment {
                    file_name: file.file_name,
                    data: file.data,
                    mime_type: file.mime_type,
                })
                .collect(),
            subject: None,
        }
    }

    struct TelegramChannel;

    impl PluginInfo for TelegramChannel {
        fn plugin_name() -> String {
            PLUGIN_NAME.to_string()
        }
        fn plugin_version() -> String {
            env!("CARGO_PKG_VERSION").to_string()
        }
    }

    impl Channel for TelegramChannel {
        fn name() -> String {
            PLUGIN_NAME.to_string()
        }

        /// Check the config and token, and start over with nothing queued.
        /// No network here: the first `poll-message` reaches Telegram.
        fn configure() -> Result<(), String> {
            let cfg = public_config()?;
            let token = bot_token()?;
            let bot_id = bot_id_from_token(&token);
            let account_key = RandomState::new();
            let account = account_key.hash_one((cfg.api_base_url.as_str(), bot_id));
            let credential = account_key.hash_one(token.as_str());
            let instance = Instance {
                session: Session::new(BotIdentity {
                    id: bot_id,
                    username: cfg.bot_username.clone(),
                }),
                account_key,
                account,
                credential,
                receive: Rc::default(),
                boot: Boot {
                    drafts: cfg.stream_mode == StreamMode::Partial,
                    approvals: cfg.approval_prompts,
                    username: cfg.bot_username.clone(),
                },
                config_unavailable: false,
            };
            INSTANCE.with(|cell| *cell.borrow_mut() = Some(instance));
            log(
                LogLevel::Info,
                PluginAction::Start,
                Some(PluginOutcome::Success),
                "telegram: configured",
                json!({
                    "stream_mode": if cfg.stream_mode == StreamMode::Partial { "partial" } else { "off" },
                    "mention_only": cfg.mention_only,
                    "bot_username_set": cfg.bot_username.is_some(),
                    "allowed_users": cfg.allowed_users.len(),
                    "approvers": cfg.approvers.len(),
                    "approval_prompts": cfg.approval_prompts,
                    "download_media": cfg.download_media,
                    "poll_interval_ms": cfg.poll_interval_ms,
                }),
            );
            Ok(())
        }

        fn send(message: SendMessage) -> Result<(), String> {
            let files: Vec<Attachment> = message
                .attachments
                .into_iter()
                .map(|file| Attachment {
                    file_name: file.file_name,
                    mime_type: file.mime_type,
                    data: file.data,
                })
                .collect();
            outbound(|_, cfg, api| {
                outbound::deliver(
                    api,
                    cfg.text_style(),
                    &message.recipient,
                    &message.content,
                    &files,
                )
            })?
        }

        /// A queued message if one is ready; otherwise one bounded step: one
        /// file of the next message, or one `getUpdates` when one is due.
        fn poll_message() -> Option<InboundMessage> {
            let _patient = http::Patient::for_this_call();
            let idle =
                with_instance(|instance| !instance.session.needs_service(now_ms())).unwrap_or(true);
            if idle {
                return None;
            }
            match with_api(
                |_| CALL_LIMIT,
                |instance, cfg, api| {
                    instance.config_unavailable = false;
                    let mut message = instance.session.next_message(api, cfg);
                    // A message that is waiting for its files is worked on
                    // for as long as this call may wait, one step at a time:
                    // the listener's next call can be half a second away.
                    // A failed attempt ends it: the next one is for a later
                    // call, not for the same instant.
                    let failures = instance.session.fetch_failures();
                    let mut steps = 0;
                    while message.is_none()
                        && steps < MAX_STEPS_PER_CALL
                        && instance.session.holds_a_message()
                        && instance.session.fetch_failures() == failures
                        && http::patience_left()
                    {
                        message = instance.session.next_message(api, cfg);
                        steps += 1;
                    }
                    message
                },
            ) {
                Ok(message) => message.map(to_wit),
                Err(error) => {
                    // Reported when it starts, not on every poll.
                    let first = with_instance(|instance| {
                        !std::mem::replace(&mut instance.config_unavailable, true)
                    })
                    .unwrap_or(false);
                    if first {
                        log(
                            LogLevel::Error,
                            PluginAction::Fail,
                            Some(PluginOutcome::Failure),
                            "telegram: polling is paused until config and bot_token are readable",
                            json!({ "detail": error }),
                        );
                    }
                    None
                }
            }
        }

        fn get_channel_capabilities() -> ChannelCapabilities {
            let mut capabilities = ChannelCapabilities::HEALTH_CHECK
                | ChannelCapabilities::START_TYPING
                | ChannelCapabilities::ADD_REACTION
                | ChannelCapabilities::REMOVE_REACTION;
            let (drafts, approvals, named) = with_instance(|instance| {
                (
                    instance.boot.drafts,
                    instance.boot.approvals,
                    instance.boot.username.is_some(),
                )
            })
            .unwrap_or_default();
            if named {
                capabilities |=
                    ChannelCapabilities::SELF_HANDLE | ChannelCapabilities::SELF_ADDRESSED_MENTION;
            }
            if drafts {
                capabilities |= ChannelCapabilities::SUPPORTS_DRAFT_UPDATES
                    | ChannelCapabilities::SEND_DRAFT
                    | ChannelCapabilities::UPDATE_DRAFT
                    | ChannelCapabilities::FINALIZE_DRAFT
                    | ChannelCapabilities::CANCEL_DRAFT;
            }
            if approvals {
                capabilities |= ChannelCapabilities::REQUEST_APPROVAL;
            }
            capabilities
        }

        /// From what the last `getUpdates` showed. Before the first one,
        /// which is when `channel doctor` asks, whatever Telegram says about
        /// the token.
        fn health_check() -> bool {
            let health = with_instance(|instance| {
                if instance.config_unavailable {
                    Health::Unhealthy
                } else {
                    instance.session.health(now_ms())
                }
            });
            match health {
                None | Some(Health::Unhealthy) => false,
                Some(Health::Healthy) => true,
                Some(Health::Unknown) => token_accepted(),
            }
        }

        /// The configured `bot_username`. Senders are reported by username,
        /// so the host's self-loop guard can match it.
        fn self_handle() -> Option<String> {
            with_instance(|instance| instance.boot.username.clone()).flatten()
        }

        fn self_addressed_mention() -> Option<String> {
            Self::self_handle().map(|username| format!("@{username}"))
        }

        fn drop_self_message(_msg: InboundMessage) -> bool {
            false
        }

        fn start_typing(recipient: String) -> Result<(), String> {
            outbound(|_, _, api| outbound::start_typing(api, &recipient))?
        }

        fn stop_typing(_recipient: String) -> Result<(), String> {
            Ok(())
        }

        fn supports_draft_updates() -> bool {
            with_instance(|instance| instance.boot.drafts).unwrap_or(false)
        }

        fn send_draft(message: SendMessage) -> Result<Option<String>, String> {
            outbound(|instance, _, api| {
                outbound::send_draft(
                    api,
                    &mut instance.session.drafts,
                    &message.recipient,
                    &message.content,
                )
            })?
        }

        fn update_draft(recipient: String, message_id: String, text: String) -> Result<(), String> {
            outbound(|instance, cfg, api| {
                outbound::update_draft(
                    api,
                    &mut instance.session.drafts,
                    cfg.draft_update_interval_ms,
                    &recipient,
                    &message_id,
                    &text,
                )
            })?
        }

        fn update_draft_progress(_r: String, _m: String, _t: String) -> Result<(), String> {
            Ok(())
        }

        fn finalize_draft(
            recipient: String,
            message_id: String,
            text: String,
        ) -> Result<(), String> {
            outbound(|instance, cfg, api| {
                outbound::finalize_draft(
                    api,
                    &mut instance.session.drafts,
                    cfg.text_style(),
                    &recipient,
                    &message_id,
                    &text,
                )
            })?
        }

        fn cancel_draft(recipient: String, message_id: String) -> Result<(), String> {
            outbound(|instance, _, api| {
                outbound::cancel_draft(api, &mut instance.session.drafts, &recipient, &message_id)
            })?
        }

        fn supports_multi_message_streaming() -> bool {
            false
        }

        fn multi_message_delay_ms() -> u64 {
            800
        }

        fn add_reaction(
            channel_id: String,
            message_id: String,
            emoji: String,
        ) -> Result<(), String> {
            outbound(|instance, _, api| {
                let reacted = outbound::add_reaction(api, &channel_id, &message_id, &emoji);
                // The host's mark on a message it has accepted. While it
                // streams the reply into a draft it shows no typing itself.
                if emoji == ACCEPTED_MARK && instance.boot.drafts {
                    instance.session.show_typing(&channel_id);
                }
                reacted
            })?
        }

        fn remove_reaction(
            channel_id: String,
            message_id: String,
            _emoji: String,
        ) -> Result<(), String> {
            outbound(|_, _, api| outbound::remove_reaction(api, &channel_id, &message_id))?
        }

        fn pin_message(_c: String, _m: String) -> Result<(), String> {
            Ok(())
        }

        fn unpin_message(_c: String, _m: String) -> Result<(), String> {
            Ok(())
        }

        fn redact_message(_c: String, _m: String, _reason: Option<String>) -> Result<(), String> {
            Ok(())
        }

        /// Ask in the chat, with buttons, and wait for a press. An error
        /// means nobody decided; the host denies the call.
        fn request_approval(
            recipient: String,
            request: ApprovalRequest,
        ) -> Result<Option<ApprovalResponse>, String> {
            let request = Request {
                tool_name: request.tool_name,
                arguments_summary: request.arguments_summary,
                position: request.position.map(|at| (at.index, at.total)),
            };
            let approval_id = format!("{:016x}", seed());
            let decision = with_api(
                |cfg| Duration::from_secs(cfg.approval_timeout_secs) + APPROVAL_MARGIN,
                |instance, cfg, api| {
                    instance
                        .session
                        .request_approval(api, cfg, &recipient, &request, &approval_id)
                },
            )??;
            Ok(Some(match decision {
                Decision::Approve => ApprovalResponse::Approve,
                Decision::Deny => ApprovalResponse::Deny,
                Decision::AlwaysApprove => ApprovalResponse::AlwaysApprove,
            }))
        }

        fn request_choice(
            _question: String,
            _choices: Vec<String>,
            _timeout_secs: u64,
        ) -> Result<Option<String>, String> {
            Ok(None)
        }

        fn supports_free_form_ask() -> bool {
            true
        }

        fn webhook_path() -> Option<String> {
            None
        }

        fn parse_webhook(_request: WebhookRequest) -> Result<WebhookResponse, WebhookRejection> {
            Err(WebhookRejection::BadRequest(
                "this channel does not serve webhooks".to_string(),
            ))
        }
    }

    export!(TelegramChannel);
}
