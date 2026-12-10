//! What one instance does between calls: read updates, queue messages for
//! the host, fetch their files, and wait on an approval.
//!
//! The host runs one plugin call at a time and gives each one a deadline, so
//! every method here does a bounded amount of work: one `getUpdates`, or one
//! file, or one approval wait that ends well inside the deadline.

use std::fmt::Write as _;

use serde_json::{json, Value};

use crate::api::{call_retrying, BotApi};
use crate::approval::{
    check_chat, keyboard, may_decide, parse_callback_data, resolved_text, timed_out_text, Decision,
    Request, ALREADY_RESOLVED, NOT_ACCEPTED, UNKNOWN_ACTION,
};
use crate::outbound::{fetch_media, fetch_username, register_commands, Drafts, FetchError, Target};
use crate::poll::{Health, Notice, Poller};
use crate::telegram::{
    parse_update, BotIdentity, Callback, Inbound, Inbox, Parsed, TelegramConfig, ALBUM_SETTLE_MS,
};

/// How often an approval wait asks Telegram whether a button was pressed.
pub const APPROVAL_POLL_MS: u64 = 1_000;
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

/// The state one instance keeps between calls.
#[derive(Default)]
pub struct Session {
    pub poller: Poller,
    pub inbox: Inbox,
    pub drafts: Drafts,
    pub bot: BotIdentity,
    /// Records for the shim to write after the call.
    pub events: Vec<Event>,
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

    pub fn health(&self, now_ms: u64) -> Health {
        self.poller.health(now_ms)
    }

    /// The next message for the host, doing at most one piece of network
    /// work: one file of the message at the front, or one `getUpdates`.
    pub fn next_message<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
    ) -> Option<Inbound> {
        if self.inbox.is_empty() {
            self.pump(api, cfg, None);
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
            front.media.clear();
            return;
        }
        let Some(media) = front.media.first().cloned() else {
            return;
        };
        let given_up = match fetch_media(api, &media, cfg.max_media_bytes()) {
            Ok(attachment) => {
                front.attachments.push(attachment);
                front.media.remove(0);
                self.fetch_attempts = 0;
                return;
            }
            Err(FetchError::Permanent(reason)) => reason,
            Err(FetchError::Transient(reason)) => {
                self.fetch_attempts += 1;
                if self.fetch_attempts < MAX_FETCH_ATTEMPTS {
                    return;
                }
                reason
            }
        };
        // The message still goes to the host, saying what is missing.
        front.media.remove(0);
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
    ) {
        let now = api.now_ms();
        // During an approval wait the next request is due at once unless
        // polling is failing and backing off.
        let due = if waiting.is_some() {
            self.poller.trouble().is_none() || self.poller.due(now)
        } else {
            self.poller.due(now) && self.inbox.has_room()
        };
        if !due {
            return;
        }
        self.learn_username(api, cfg, now);
        let interval_ms = if self.inbox.gathering() {
            cfg.poll_interval_ms.min(ALBUM_SETTLE_MS)
        } else {
            cfg.poll_interval_ms
        };
        let answer = api.call("getUpdates", &self.poller.request());
        // The gap to the next request counts from when this answer arrived.
        // Every request makes a new connection, which can take a second, so
        // counting from the start would run the requests back to back.
        let now = api.now_ms();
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
                if let Err(error) = register_commands(api) {
                    self.events.push(Event::CommandsNotRegistered(error));
                }
            }
        }
    }

    /// `mention_only` needs the bot's username. Config may give it; otherwise
    /// ask Telegram, at most once a minute until it answers.
    fn learn_username<A: BotApi>(&mut self, api: &mut A, cfg: &TelegramConfig, now: u64) {
        if let Some(configured) = &cfg.bot_username {
            if self.bot.username.as_ref() != Some(configured) {
                self.bot.username = Some(configured.clone());
            }
            return;
        }
        if !cfg.mention_only || self.bot.username.is_some() || now < self.username_retry_at_ms {
            return;
        }
        match fetch_username(api) {
            Ok(username) => self.bot.username = Some(username),
            Err(error) => {
                self.username_retry_at_ms = now.saturating_add(USERNAME_RETRY_MS);
                self.events.push(Event::UsernameUnknown(error));
            }
        }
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
        let answer = |api: &mut A, text: Option<&str>| {
            let mut body = json!({ "callback_query_id": callback.id });
            if let Some(text) = text {
                body["text"] = json!(text);
            }
            let _ = call_retrying(api, "answerCallbackQuery", &body);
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
    /// updates itself, once a second, and queues any messages it sees for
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
        if !reply.accepted() {
            body["text"] = json!(request.plain());
            if let Some(fields) = body.as_object_mut() {
                fields.remove("parse_mode");
            }
            reply = call_retrying(api, "sendMessage", &body).map_err(unsent)?;
            if !reply.accepted() {
                return Err(format!(
                    "telegram sendMessage (approval) failed ({})",
                    reply.summary()
                ));
            }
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
        loop {
            self.pump(api, cfg, Some(&mut waiting));
            if let Some(decision) = waiting.decision {
                return Ok(decision);
            }
            let elapsed = api.now_ms().saturating_sub(started);
            if elapsed >= timeout_ms {
                break;
            }
            api.sleep_ms(APPROVAL_POLL_MS.min(timeout_ms - elapsed));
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
