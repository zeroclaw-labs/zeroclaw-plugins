//! What one instance does between calls: read updates, queue messages for
//! the host, fetch their files, and wait on an approval.
//!
//! The host runs one plugin call at a time and gives each one a deadline, so
//! every method here does a bounded amount of work: one `getUpdates`, or one
//! file, or one approval wait that ends well inside the deadline.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::task::Poll;

use serde_json::{json, Value};

use crate::api::{call_retrying, inspect, ApiReply, BotApi, Pending, ReceiveCall, PREEMPTED};
use crate::approval::{
    check_chat, keyboard, may_decide, parse_callback_data, resolved_text, timed_out_text, Decision,
    Request, ALREADY_RESOLVED, NOT_ACCEPTED, UNKNOWN_ACTION,
};
use crate::outbound::{register_commands, username, Drafts, Fetch, FetchError, Target};
use crate::poll::{Health, Notice, Poller};
use crate::telegram::{
    parse_update, BotIdentity, Callback, Inbound, Inbox, Parsed, TelegramConfig, ALBUM_SETTLE_MS,
};

/// How often the approval export checks its outstanding HTTP operation.
pub const APPROVAL_POLL_MS: u64 = 50;
/// Attempts at one file before the message goes on without it.
pub const MAX_FETCH_ATTEMPTS: u32 = 3;
/// How long to wait before asking Telegram for the bot's username again.
const USERNAME_RETRY_MS: u64 = 60_000;

/// Something worth a log record. The shim writes them; the core stays pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Poll(Notice),
    /// `mention_only` is on and Telegram did not say who the bot is, so group
    /// messages are dropped until it does.
    UsernameUnknown(String),
    CommandsNotRegistered(String),
    /// A message went to the host without one of its files.
    MediaSkipped {
        file_name: String,
        reason: String,
    },
    /// Someone who may not decide pressed an approval button.
    ApprovalNotAccepted,
}

/// An approval prompt that is waiting for a press.
struct Waiting {
    id: String,
    chat_id: i64,
    tool_name: String,
    decision: Option<Decision>,
}

enum Effect {
    Commands(ReceiveCall),
    Toast(ReceiveCall),
}

/// The state one instance keeps between calls.
#[derive(Default)]
pub struct Session {
    pub poller: Poller,
    pub inbox: Inbox,
    pub drafts: Drafts,
    pub bot: BotIdentity,
    /// Records for the shim to write after the call.
    pub events: Vec<Event>,
    updates: Option<Pending<ApiReply>>,
    answer: Option<Result<ApiReply, String>>,
    poll_started_ms: Option<u64>,
    server_wait_ms: u64,
    /// Identity lookup for a received batch that includes a gated group.
    lookup: Option<ReceiveCall>,
    /// Command registration and answers to stale buttons run between exports.
    effects: VecDeque<Effect>,
    fetch: Option<Fetch>,
    commands_done: bool,
    username_retry_at_ms: u64,
    fetch_attempts: u32,
}

impl Session {
    pub fn new(bot: BotIdentity) -> Self {
        Self {
            bot,
            ..Self::default()
        }
    }

    pub fn health(&mut self, now_ms: u64) -> Health {
        let known = self.poller.health(now_ms);
        if known != Health::Unknown || self.poll_started_ms.is_none() {
            return known;
        }
        // The listener asks just after the first export. Take a completed
        // probe if available. A pending probe is not evidence of success.
        self.collect_answer();
        if self
            .answer
            .as_ref()
            .is_some_and(|reply| matches!(reply, Ok(reply) if reply.ok()))
        {
            Health::Healthy
        } else {
            Health::Unhealthy
        }
    }

    /// A token refresh for the same origin and numeric bot keeps the queue
    /// and offset. A pending unrecorded answer can be read again at that offset.
    pub fn refresh_token(&mut self) {
        self.updates = None;
        self.answer = None;
        self.lookup = None;
        self.fetch = None;
        self.poll_started_ms = None;
        self.poller.retry_with_new_token();
    }

    /// Check transport readiness before asking the host for config or secrets.
    /// A slow long poll costs only this check on an idle listener tick.
    pub fn needs_service(&mut self, now_ms: u64) -> bool {
        if !self.effects.is_empty() || !self.inbox.is_empty() || self.answer.is_some() {
            return true;
        }
        if self.updates.is_some() {
            return self.collect_answer();
        }
        self.poller.due(now_ms)
    }

    /// Hand over one message, or advance the I/O needed to make one ready.
    pub fn next_message<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
    ) -> Option<Inbound> {
        self.advance_effect(api);
        if self.inbox.is_empty() {
            if self.effects.is_empty() {
                self.pump(api, cfg, None, None);
            }
            // A message with files waits for the next call to fetch them.
            let wants_files = cfg.download_media;
            return if self.front_is(|front| !wants_files || front.media.is_empty()) {
                self.take()
            } else {
                None
            };
        }
        self.fetch_one(api, cfg);
        if self.front_is(|front| front.media.is_empty()) {
            self.take()
        } else {
            None
        }
    }

    fn front_is(&mut self, test: impl FnOnce(&Inbound) -> bool) -> bool {
        self.inbox.front_mut().is_some_and(|front| test(front))
    }

    fn take(&mut self) -> Option<Inbound> {
        self.fetch_attempts = 0;
        let mut inbound = self.inbox.pop()?;
        inbound.media.clear();
        Some(inbound)
    }

    /// Fetch one file of the message at the front of the queue.
    fn fetch_one<A: BotApi>(&mut self, api: &mut A, cfg: &TelegramConfig) {
        let Some(front) = self.inbox.front_mut() else {
            return;
        };
        if !cfg.download_media {
            self.fetch = None;
            front.media.clear();
            return;
        }
        let Some(media) = front.media.first() else {
            return;
        };
        let fetch = self.fetch.get_or_insert_with(|| Fetch::new(media));
        let Poll::Ready(answer) = fetch.step(api, media, cfg.max_media_bytes()) else {
            return;
        };
        self.fetch = None;
        let given_up = match answer {
            Ok(attachment) => {
                front.attachments.push(attachment);
                front.media.remove(0);
                self.fetch_attempts = 0;
                return;
            }
            Err(FetchError::Permanent(reason)) => reason,
            Err(FetchError::Transient(reason)) if reason == PREEMPTED => return,
            Err(FetchError::Transient(reason)) => {
                self.fetch_attempts += 1;
                if self.fetch_attempts < MAX_FETCH_ATTEMPTS {
                    return;
                }
                reason
            }
        };
        // The message still goes to the host, saying what is missing.
        let media = front.media.remove(0);
        let _ = write!(
            front.content,
            "\n\n({} was not fetched: {given_up})",
            media.file_name
        );
        self.fetch_attempts = 0;
        self.events.push(Event::MediaSkipped {
            file_name: media.file_name,
            reason: given_up,
        });
    }

    /// Ask Telegram for updates if a request is due, and sort what comes
    /// back: messages into the inbox, button presses to their prompt.
    fn pump<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
        mut waiting: Option<&mut Waiting>,
        remaining_ms: Option<u64>,
    ) {
        let now = api.now_ms();
        if self.answer.is_none() {
            if self.updates.is_none() {
                // A prompt shares the update stream. It may skip the normal
                // inter-request gap, but never a Telegram or transport backoff.
                if !self.poller.due(now) || (waiting.is_none() && !self.inbox.has_room()) {
                    return;
                }
                let mut timeout = self.poller.timeout_secs(self.inbox.gathering());
                if let Some(left) = remaining_ms {
                    timeout = timeout.min(left / 1000);
                }
                self.poll_started_ms = Some(now);
                self.server_wait_ms = timeout * 1000;
                self.updates = Some(api.begin("getUpdates", &self.poller.request(timeout)));
            }
            if !self.collect_answer() {
                return;
            }
        }

        if !self.learn_username(api, cfg, now) {
            return;
        }
        let answer = self.answer.take().expect("completed poll");
        if matches!(&answer, Err(error) if error == PREEMPTED) {
            return;
        }
        let now = api.now_ms();
        // A server that answers immediately must not trigger a tight loop.
        // A full-length idle wait has already paid the configured interval.
        let interval_ms = if self.inbox.gathering() {
            cfg.poll_interval_ms.min(ALBUM_SETTLE_MS)
        } else {
            cfg.poll_interval_ms
        };
        let interval_ms = if self
            .poll_started_ms
            .is_some_and(|at| now.saturating_sub(at) >= self.server_wait_ms)
        {
            interval_ms.saturating_sub(self.server_wait_ms)
        } else {
            interval_ms
        };
        let interval_ms = if waiting.is_some() {
            interval_ms.min(1_000)
        } else {
            interval_ms
        };
        let (updates, notice) = self.poller.record(now, &answer, interval_ms);
        self.events.extend(notice.map(Event::Poll));
        let answered = self.poller.trouble().is_none();
        for (_, update) in updates {
            match parse_update(update, cfg, &self.bot) {
                Parsed::Message(message) => self.inbox.accept(*message, now),
                Parsed::Callback(callback) => {
                    self.on_callback(api, cfg, &callback, waiting.as_deref_mut());
                }
                Parsed::NeedsUsername | Parsed::Skip => {}
            }
        }
        if !answered {
            return;
        }
        self.inbox.settle(now);
        if !self.commands_done {
            // Once per instance; a failure is logged and not retried.
            self.commands_done = true;
            if cfg.register_commands {
                self.effects
                    .push_back(Effect::Commands(register_commands()));
            }
        }
        if waiting.is_none() {
            self.advance_effect(api);
        }
    }

    /// Returns false while a batch is waiting for the bot identity.
    fn learn_username(&mut self, api: &mut impl BotApi, cfg: &TelegramConfig, now: u64) -> bool {
        if cfg.bot_username.is_some() && self.bot.username != cfg.bot_username {
            self.bot.username.clone_from(&cfg.bot_username);
        }
        // Discover the username only if an actual update needs it. Keep
        // the very same batch for parsing once the lookup has answered.
        if self.bot.username.is_none() && cfg.mention_only && now >= self.username_retry_at_ms {
            let needs_name = self.lookup.is_some()
                || self
                    .answer
                    .as_ref()
                    .and_then(|a| a.as_ref().ok())
                    .filter(|reply| reply.ok())
                    .and_then(ApiReply::result)
                    .and_then(Value::as_array)
                    .is_some_and(|batch| {
                        batch.iter().any(|u| {
                            matches!(parse_update(u, cfg, &self.bot), Parsed::NeedsUsername)
                        })
                    });
            if needs_name {
                let lookup = self
                    .lookup
                    .get_or_insert_with(|| ReceiveCall::new("getMe", json!({})));
                let Poll::Ready(result) = lookup.step(api) else {
                    return false;
                };
                match result.and_then(username) {
                    Ok(name) => self.bot.username = Some(name),
                    Err(error) => {
                        self.username_retry_at_ms = now.saturating_add(USERNAME_RETRY_MS);
                        self.events.push(Event::UsernameUnknown(error));
                    }
                }
            }
        }
        self.lookup = None;
        true
    }

    fn collect_answer(&mut self) -> bool {
        if let Some(request) = &mut self.updates {
            if let Poll::Ready(answer) = inspect(request) {
                self.updates = None;
                self.answer = Some(answer);
            }
        }
        self.answer.is_some()
    }

    fn advance_effect(&mut self, api: &mut impl BotApi) {
        let Some(effect) = self.effects.front_mut() else {
            return;
        };
        let call = match effect {
            Effect::Commands(call) | Effect::Toast(call) => call,
        };
        let Poll::Ready(result) = call.step(api) else {
            return;
        };
        if matches!(effect, Effect::Commands(_)) {
            let error = match result {
                Ok(reply) if reply.accepted() => None,
                Ok(reply) => Some(reply.summary()),
                Err(error) => Some(error),
            };
            self.events.extend(error.map(Event::CommandsNotRegistered));
        }
        self.effects.pop_front();
    }

    /// Answer a button press. Every press gets an answer, so Telegram stops
    /// showing the button as busy.
    fn on_callback<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
        callback: &Callback,
        waiting: Option<&mut Waiting>,
    ) {
        let in_prompt = waiting.is_some();
        let mut answer = |api: &mut A, text: Option<&str>| {
            let mut body = json!({ "callback_query_id": callback.id });
            if let Some(text) = text {
                body["text"] = json!(text);
            }
            if in_prompt {
                let _ = call_retrying(api, "answerCallbackQuery", &body);
            } else {
                self.effects
                    .push_back(Effect::Toast(ReceiveCall::new("answerCallbackQuery", body)));
            }
        };
        let Some((id, decision)) = parse_callback_data(&callback.data) else {
            answer(api, None);
            return;
        };
        let Some(waiting) =
            waiting.filter(|waiting| waiting.id == id && waiting.decision.is_none())
        else {
            answer(api, Some(ALREADY_RESOLVED));
            return;
        };
        let Some(decision) = decision else {
            answer(api, Some(UNKNOWN_ACTION));
            return;
        };
        if !may_decide(cfg, callback, waiting.chat_id) {
            answer(api, Some(NOT_ACCEPTED));
            self.events.push(Event::ApprovalNotAccepted);
            return;
        }
        waiting.decision = Some(decision);
        answer(api, Some(decision.label()));
        if let Some(message_id) = callback.message_id {
            let _ = call_retrying(
                api,
                "editMessageText",
                &json!({
                    "chat_id": waiting.chat_id,
                    "message_id": message_id,
                    "text": resolved_text(decision, callback, &waiting.tool_name),
                    "reply_markup": { "inline_keyboard": [] },
                }),
            );
        }
    }

    /// Ask the operator to approve a tool call and wait for a press.
    ///
    /// The host calls nothing else on this instance while this runs, so the
    /// press cannot arrive through `poll-message`: this asks Telegram for
    /// updates on the same outstanding request, and queues any messages it sees for
    /// later. It gives up after `approval_timeout_secs` with an error, which
    /// the host treats as "no operator decision" and denies. It never returns
    /// "no answer" as a non-decision, because the host lets some tools run
    /// without approval when a channel says it cannot ask.
    pub fn request_approval<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
        recipient: &str,
        request: &Request,
        approval_id: &str,
    ) -> Result<Decision, String> {
        let target = Target::parse(recipient)?;
        let chat_id: i64 = target
            .chat
            .parse()
            .map_err(|_| "telegram: approvals need a numeric chat id".to_string())?;
        check_chat(cfg, chat_id)?;
        let started = api.now_ms();
        let timeout_ms = cfg.approval_timeout_secs.saturating_mul(1_000);

        let mut body = json!({
            "chat_id": target.chat,
            "text": request.html(),
            "parse_mode": "HTML",
            "reply_markup": keyboard(approval_id),
        });
        if let Some(thread) = target.thread {
            body["message_thread_id"] = json!(thread);
        }
        let unsent = |error: String| format!("telegram sendMessage (approval) failed ({error})");
        let mut reply = call_retrying(api, "sendMessage", &body).map_err(unsent)?;
        if !reply.accepted() && !reply.access_refused() {
            body["text"] = json!(request.plain());
            if let Some(fields) = body.as_object_mut() {
                fields.remove("parse_mode");
            }
            reply = call_retrying(api, "sendMessage", &body).map_err(unsent)?;
        }
        if !reply.accepted() {
            return Err(format!(
                "telegram sendMessage (approval) failed ({})",
                reply.summary()
            ));
        }
        let prompt_message_id = reply
            .result()
            .and_then(|result| result.get("message_id"))
            .and_then(Value::as_i64);

        let mut waiting = Waiting {
            id: approval_id.to_string(),
            chat_id,
            tool_name: request.tool_name.clone(),
            decision: None,
        };
        let deadline = started.saturating_add(timeout_ms);
        self.poller.prompt_posted(api.now_ms());
        loop {
            let remaining = deadline.saturating_sub(api.now_ms());
            if remaining == 0 {
                break;
            }
            self.pump(api, cfg, Some(&mut waiting), Some(remaining));
            if let Some(decision) = waiting.decision {
                return Ok(decision);
            }
            let now = api.now_ms();
            let pause = if self.updates.is_some() || self.answer.is_some() {
                APPROVAL_POLL_MS
            } else {
                self.poller
                    .next_at_ms()
                    .saturating_sub(now)
                    .max(APPROVAL_POLL_MS)
            };
            api.sleep_ms(pause.min(deadline.saturating_sub(now)));
        }
        if let Some(message_id) = prompt_message_id {
            let _ = call_retrying(
                api,
                "editMessageText",
                &json!({
                    "chat_id": chat_id,
                    "message_id": message_id,
                    "text": timed_out_text(&request.tool_name),
                    "reply_markup": { "inline_keyboard": [] },
                }),
            );
        }
        Err(format!(
            "telegram: no approval answer within {} s",
            cfg.approval_timeout_secs
        ))
    }
}
