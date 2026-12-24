//! What one instance does between calls: read updates, queue messages for
//! the host, fetch their files, and wait on an approval.
//!
//! The host runs one plugin call at a time and gives each one a deadline, so
//! the listener advances pending I/O between exports. An approval owns the
//! instance until a decision, its configured timeout, or the host deadline.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::task::Poll;

use serde_json::{json, Value};

use crate::api::{call_retrying, inspect, ApiReply, BotApi, Pending, ReceiveCall, PREEMPTED};
use crate::approval::{
    check_chat, keyboard, may_decide, parse_callback_data, resolved_text, timed_out_text, Decision,
    Request, ALREADY_RESOLVED, NOT_ACCEPTED, UNKNOWN_ACTION,
};
use crate::format::fits_message;
use crate::outbound::{notice_body, register_commands, Drafts, Fetch, FetchError, Target};
use crate::poll::{Health, Notice, Poller, MAX_RATE_LIMIT_WAIT_MS, POLL_LIMIT};
use crate::telegram::{
    parse_update, stranger_notice, BotIdentity, Callback, Inbound, Inbox, MediaKind, Parsed,
    Stranger, TelegramConfig, TextStyle, UpdatePage, ALBUM_SETTLE_MS,
};

/// How often the approval export checks its outstanding HTTP operation.
pub const APPROVAL_POLL_MS: u64 = 50;
/// Maximum files one listener call can finish on a single message.
const MAX_FILES_PER_CALL: usize = 8;
/// Total time one file may hold its message for getFile flood waits.
const MAX_FILE_FLOOD_WAIT_MS: u64 = 10_000;
/// Total time for all file lookups, retries and downloads of the front message.
pub const MESSAGE_FILES_BUDGET_MS: u64 = 50_000;

enum FileStep {
    Advanced,
    Waiting,
}

/// Attempts at one file before the message goes on without it.
pub const MAX_FETCH_ATTEMPTS: u32 = 3;
/// A sender who is not allowed is told so at most this often.
pub const STRANGER_NOTICE_GAP_MS: u64 = 60_000;
/// Chats remembered for that gap. Past this many in a minute, the rest get
/// no notice: a flood of strangers must not become a flood of sends.
pub const MAX_STRANGERS: usize = 8;
/// Outstanding side effects, including four places reserved for the answers
/// and card edits that follow approval decisions.
pub const MAX_EFFECTS: usize = 16;
const APPROVAL_CAPACITY: usize = 4;
const OTHER_CAPACITY: usize = MAX_EFFECTS - APPROVAL_CAPACITY;
const FEEDBACK_WAIT_MS: u64 = 5_000;
const COMMAND_RETRY_MS: u64 = 5_000;
const MAX_COMMAND_ATTEMPTS: u32 = 3;

fn receive_slot_unavailable(error: &str) -> bool {
    matches!(error, PREEMPTED | "ConnectionLimitReached")
}

/// Something worth a log record. The shim writes them; the core stays pure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Poll(Notice),
    CommandsNotRegistered(String),
    /// A message went to the host without one of its files.
    MediaSkipped {
        kind: MediaKind,
        size: Option<u64>,
        reason: String,
    },
    /// Someone who may not decide pressed an approval button.
    ApprovalNotAccepted,
    /// A sender `allowed_users` does not admit wrote in a private chat, and
    /// a notice to them was queued.
    SenderNotAllowed {
        identity: String,
    },
}

/// An approval prompt that is waiting for a press.
struct Waiting {
    id: String,
    chat_id: i64,
    tool_name: String,
    message_id: i64,
    deadline: u64,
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
    updates: Option<Pending<ApiReply>>,
    answer: Option<Result<ApiReply, String>>,
    poll_started_ms: Option<u64>,
    server_wait_ms: u64,
    /// The open request is the zero-wait probe that starts or resumes polling.
    probing: bool,
    /// Private notices and answers to stale button presses.
    effects: VecDeque<ReceiveCall>,
    /// The callback answer and card edit for each decision returned to the host.
    approval_feedback: VecDeque<ReceiveCall>,
    commands: Option<Pending<ApiReply>>,
    command_attempts: u32,
    command_retry_at: Option<u64>,
    commands_need_slot: bool,
    fetch: Option<Fetch>,
    /// Private chats whose sender was recently told they are not allowed.
    strangers: VecDeque<(i64, u64)>,
    commands_done: bool,
    files_deadline_ms: Option<u64>,
    fetch_attempts: u32,
    fetch_retry_at_ms: u64,
    fetch_flood_wait_ms: u64,
    get_file_after_ms: u64,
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
        self.fetch = None;
        self.poll_started_ms = None;
        self.poller.retry_with_new_token();
    }

    /// Check transport readiness before asking the host for config or secrets.
    /// A slow long poll costs only this check on an idle listener tick.
    pub fn needs_service(&mut self, now_ms: u64) -> bool {
        self.collect_answer()
            || !self.effects.is_empty()
            || !self.approval_feedback.is_empty()
            || self.commands.is_some()
            || !self.inbox.is_empty()
            || (self.updates.is_none() && self.poller.due(now_ms))
            || ((self.command_retry_at.is_some_and(|at| at <= now_ms)
                || (self.commands_need_slot && self.updates.is_none()))
                && self.poller.health(now_ms) == Health::Healthy)
            || self.poller.token_check_due(now_ms)
    }

    /// Hand over one message, or advance the I/O needed to make one ready.
    pub fn next_message<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
    ) -> Option<Inbound> {
        let effect_queued = !self.effects.is_empty() || !self.approval_feedback.is_empty();
        if self.inbox.is_empty() {
            // A notice on a slow connection must not stop messages coming in.
            self.pump(api, cfg, None, None);
        }
        let had_message = !self.inbox.is_empty();
        let message = if had_message {
            self.advance_message(api, cfg)
        } else {
            None
        };
        // Intake gets the first chance at a connection. Work enqueued by this
        // batch can start on the next turn, after the next due getUpdates.
        if effect_queued {
            self.advance_effect(api);
        }
        if self.commands.is_some()
            || (!had_message && !self.inbox.gathering() && api.receive_time_left())
        {
            self.advance_commands(api, cfg);
        }
        message
    }

    /// Advance the outstanding operation at the front of the feedback or notice queue.
    fn advance_effect(&mut self, api: &mut impl BotApi) {
        let queue = if self.approval_feedback.is_empty() {
            &mut self.effects
        } else {
            &mut self.approval_feedback
        };
        let finished = queue
            .front_mut()
            .is_some_and(|effect| effect.step(api).is_ready());
        if finished {
            queue.pop_front();
        }
    }

    fn advance_message(&mut self, api: &mut impl BotApi, cfg: &TelegramConfig) -> Option<Inbound> {
        while !cfg.admits_sender(&self.inbox.front_mut()?.sender_identities) {
            self.take()?;
        }
        if self.front_is(|front| !cfg.download_media || front.media.is_empty()) {
            return self.take();
        }
        let mut now = api.now_ms();
        for index in 0..MAX_FILES_PER_CALL {
            if self
                .files_deadline_ms
                .is_some_and(|deadline| now >= deadline)
                || (index > 0 && !api.receive_time_left())
            {
                break;
            }
            let step = self.fetch_one(api, cfg, now);
            if self.front_is(|front| front.media.is_empty()) {
                return self.take();
            }
            now = api.now_ms();
            if matches!(step, FileStep::Waiting) {
                break;
            }
        }
        if self
            .files_deadline_ms
            .is_some_and(|deadline| now >= deadline)
        {
            let front = self.inbox.front_mut().expect("queued message");
            let reason = "its message's files took longer than 50 s";
            for media in front.media.drain(..) {
                let _ = write!(
                    front.content,
                    "\n\n({} was not fetched: {reason})",
                    media.file_name
                );
                self.events.push(Event::MediaSkipped {
                    kind: media.kind,
                    size: media.size,
                    reason: reason.to_string(),
                });
            }
            return self.take();
        }
        None
    }

    fn front_is(&mut self, test: impl FnOnce(&Inbound) -> bool) -> bool {
        self.inbox.front_mut().is_some_and(|front| test(front))
    }

    /// Tell a sender who is not allowed how to be let in: in a private chat
    /// only, and not again within a minute.
    fn turn_away(&mut self, stranger: &Stranger, cfg: &TelegramConfig, now: u64) {
        if !stranger.private || self.effects.len() >= OTHER_CAPACITY {
            return;
        }
        self.strangers
            .retain(|(_, at)| now.saturating_sub(*at) < STRANGER_NOTICE_GAP_MS);
        if self.strangers.len() >= MAX_STRANGERS
            || self
                .strangers
                .iter()
                .any(|(chat, _)| *chat == stranger.chat_id)
        {
            return;
        }
        self.strangers.push_back((stranger.chat_id, now));
        let notice = stranger_notice(cfg, &stranger.identity);
        self.effects.push_back(ReceiveCall::once(
            "sendMessage",
            notice_body(stranger.chat_id, &notice),
        ));
        self.events.push(Event::SenderNotAllowed {
            identity: stranger.identity.clone(),
        });
    }

    fn take(&mut self) -> Option<Inbound> {
        self.finish_file();
        self.files_deadline_ms = None;
        let mut inbound = self.inbox.pop()?;
        for &id in &inbound.update_ids {
            self.poller.complete(id);
        }
        inbound.media.clear();
        Some(inbound)
    }

    fn finish_file(&mut self) {
        self.fetch = None;
        self.fetch_retry_at_ms = 0;
        self.fetch_attempts = 0;
        self.fetch_flood_wait_ms = 0;
    }

    /// Fetch one file of the message at the front of the queue.
    fn fetch_one<A: BotApi>(&mut self, api: &mut A, cfg: &TelegramConfig, now: u64) -> FileStep {
        let lookup_due = now >= self.fetch_retry_at_ms.max(self.get_file_after_ms);
        let front = self.inbox.front_mut().expect("queued message");
        let media = &front.media[0];
        let max_bytes = cfg.max_media_bytes();
        if lookup_due && media.size.is_none_or(|size| size <= max_bytes) {
            self.files_deadline_ms
                .get_or_insert_with(|| now.saturating_add(MESSAGE_FILES_BUDGET_MS));
        }
        let is_photo = media.kind == MediaKind::Photo;
        let fetch = self.fetch.get_or_insert_with(|| Fetch::new(media));
        let answer = match fetch.step(api, media, max_bytes, lookup_due) {
            Poll::Ready(answer) => answer,
            Poll::Pending if now < self.get_file_after_ms && self.fetch_flood_wait_ms == 0 => {
                Err(FetchError::Permanent("getFile cooldown".into()))
            }
            Poll::Pending => return FileStep::Waiting,
        };
        self.fetch = None;
        let (reason, log_reason, retry_at) = match answer {
            Ok(mut attachment) => {
                if is_photo {
                    attachment.name_as_image();
                }
                front.attachments.push(attachment);
                front.media.remove(0);
                self.finish_file();
                return FileStep::Advanced;
            }
            Err(FetchError::Permanent(reason)) => (reason, None, None),
            Err(FetchError::Transient(reason)) => (
                reason,
                None,
                Some(api.now_ms().saturating_add(crate::api::RETRY_PAUSE_MS)),
            ),
            Err(FetchError::Lookup(reply)) => {
                let retry_at = if let Some(secs) = reply.retry_after_secs() {
                    let wait = secs.saturating_mul(1000);
                    self.get_file_after_ms = api
                        .now_ms()
                        .saturating_add(wait.min(MAX_RATE_LIMIT_WAIT_MS));
                    self.fetch_flood_wait_ms = self.fetch_flood_wait_ms.saturating_add(wait);
                    (self.fetch_flood_wait_ms <= MAX_FILE_FLOOD_WAIT_MS)
                        .then_some(self.get_file_after_ms)
                } else if matches!(reply.refusal_code(), Some(400 | 403)) {
                    None
                } else {
                    Some(api.now_ms().saturating_add(crate::api::RETRY_PAUSE_MS))
                };
                // Telegram's description can echo a sender's filename.
                (
                    reply.send_failure(),
                    Some(format!("getFile answered {}", reply.error_code())),
                    retry_at,
                )
            }
        };
        if let Some(at) = retry_at {
            self.fetch_retry_at_ms = at;
            if reason == PREEMPTED {
                return FileStep::Waiting;
            }
            self.fetch_attempts += 1;
            if self.fetch_attempts < MAX_FETCH_ATTEMPTS {
                return FileStep::Waiting;
            }
        }
        // The message still goes to the host, saying what is missing.
        let count = if api.now_ms() < self.get_file_after_ms {
            front.media.len()
        } else {
            1
        };
        for (index, media) in front.media.drain(..count).enumerate() {
            let (message_reason, log_reason) = if index == 0 {
                (reason.as_str(), log_reason.as_deref().unwrap_or(&reason))
            } else {
                ("getFile cooldown", "getFile cooldown")
            };
            let _ = write!(
                front.content,
                "\n\n({} was not fetched: {message_reason})",
                media.file_name
            );
            self.events.push(Event::MediaSkipped {
                kind: media.kind,
                size: media.size,
                reason: log_reason.to_owned(),
            });
        }
        self.finish_file();
        FileStep::Advanced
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
                if !self.poller.due(now) {
                    return;
                }
                self.start_poll(api, now, remaining_ms);
            }
            if !self.collect_answer() {
                return;
            }
        }

        let answer = self.answer.take().expect("completed poll");
        if matches!(&answer, Err(error) if receive_slot_unavailable(error)) {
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
        // A probe that Telegram answered has not waited for anything yet, so
        // the request that does wait follows it at once. If that one comes
        // back empty straight away, the gap above applies to the next.
        let interval_ms = if self.probing && matches!(&answer, Ok(reply) if reply.ok()) {
            0
        } else {
            interval_ms
        };
        // Use the page actually returned. A poll adopted from an approval
        // can still contain older messages handed over while it was in flight.
        let batch = answer
            .as_ref()
            .ok()
            .and_then(ApiReply::result)
            .and_then(Value::as_array);
        let empty_answer = batch.is_some_and(Vec::is_empty);
        let limit = self.poller.limit();
        let page = match batch.filter(|updates| updates.len() >= limit as usize) {
            None => UpdatePage::Partial,
            Some(_) if limit < POLL_LIMIT => UpdatePage::ReducedFull,
            Some(updates) => UpdatePage::Full {
                first_id: updates.iter().filter_map(|u| u["update_id"].as_i64()).min(),
            },
        };
        let previous_offset = self.poller.offset();
        let (updates, notice) = self.poller.record(now, &answer, interval_ms);
        if self.poller.offset() < previous_offset {
            self.inbox.restart_sequence();
        }
        self.events.extend(notice.map(Event::Poll));
        let answered = self.poller.trouble().is_none();
        if self.bot.username != cfg.bot_username {
            self.bot.username.clone_from(&cfg.bot_username);
        }
        for (id, update) in updates {
            match parse_update(update, cfg, &self.bot) {
                Parsed::Message(message) => self.inbox.accept(*message, now),
                Parsed::Callback(callback) => {
                    self.on_callback(api, cfg, &callback, waiting.as_deref_mut());
                    self.poller.complete(id);
                }
                Parsed::NotAllowed(stranger) => {
                    self.poller.complete(id);
                    self.turn_away(&stranger, cfg, now);
                }
                Parsed::Skip => self.poller.complete(id),
            }
        }
        if !answered {
            return;
        }
        for id in self.inbox.settle(now, page) {
            self.poller.complete(id);
        }
        if waiting.is_none() {
            if let Some(quiet_at) = self.inbox.next_album_check() {
                self.poller.wait_for_album(quiet_at);
            } else if empty_answer
                && self.inbox.is_empty()
                && self.poller.due(now)
                && api.receive_time_left()
                && !self.commands_need_slot
                && !self
                    .approval_feedback
                    .front()
                    .is_some_and(ReceiveCall::waiting_for_slot)
            {
                // Start just one successor. Drive its request body now and
                // leave any immediate answer for the next listener call.
                let started = api.now_ms();
                self.start_poll(api, started, None);
                self.collect_answer();
            }
        }
    }

    fn start_poll(&mut self, api: &mut impl BotApi, now: u64, remaining_ms: Option<u64>) {
        let mut timeout = self.poller.timeout_secs(self.inbox.gathering());
        if let Some(left) = remaining_ms {
            timeout = timeout.min(left / 1000);
        }
        self.poll_started_ms = Some(now);
        self.server_wait_ms = timeout * 1000;
        self.probing = self.poller.probes();
        self.updates = Some(api.begin("getUpdates", &self.poller.request(timeout)));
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

    fn advance_commands(&mut self, api: &mut impl BotApi, cfg: &TelegramConfig) {
        if !cfg.register_commands {
            self.commands = None;
            self.command_retry_at = None;
            self.commands_need_slot = false;
            return;
        }
        if self.commands.is_none() {
            let now = api.now_ms();
            if self.commands_done
                || (self.commands_need_slot && self.updates.is_some())
                || self.command_attempts >= MAX_COMMAND_ATTEMPTS
                || self.command_retry_at.is_some_and(|at| now < at)
                || self.poller.health(now) != Health::Healthy
            {
                return;
            }
            self.command_retry_at = None;
        }
        let request = self.commands.get_or_insert_with(|| register_commands(api));
        let Poll::Ready(result) = inspect(request) else {
            return;
        };
        self.commands = None;
        self.commands_need_slot =
            matches!(&result, Err(error) if error == "ConnectionLimitReached");
        if self.commands_need_slot {
            return;
        }
        self.command_attempts += 1;
        let delay = match result {
            Ok(reply) if reply.ok() => {
                self.commands_done = true;
                return;
            }
            Ok(reply) => {
                self.events
                    .push(Event::CommandsNotRegistered(reply.summary()));
                reply
                    .retry_after_secs()
                    .unwrap_or_default()
                    .saturating_mul(1000)
            }
            Err(error) => {
                self.events.push(Event::CommandsNotRegistered(error));
                0
            }
        };
        if self.command_attempts < MAX_COMMAND_ATTEMPTS {
            self.command_retry_at = Some(api.now_ms().saturating_add(delay.max(COMMAND_RETRY_MS)));
        }
    }

    /// Answer a button press so Telegram can clear the busy indicator.
    fn on_callback<A: BotApi>(
        &mut self,
        api: &mut A,
        cfg: &TelegramConfig,
        callback: &Callback,
        waiting: Option<&mut Waiting>,
    ) {
        let in_prompt = waiting
            .as_ref()
            .is_some_and(|w| w.decision.is_none() && api.now_ms() < w.deadline);
        let mut answer = |api: &mut A, text: Option<&str>| {
            let mut body = json!({ "callback_query_id": callback.id });
            if let Some(text) = text {
                body["text"] = json!(text);
            }
            if in_prompt {
                let _ = call_retrying(api, "answerCallbackQuery", &body);
            } else if self.effects.len() < OTHER_CAPACITY {
                self.effects
                    .push_back(ReceiveCall::new("answerCallbackQuery", body));
            }
        };
        let Some((id, decision)) = parse_callback_data(&callback.data) else {
            answer(api, None);
            return;
        };
        let Some(waiting) = waiting.filter(|waiting| waiting.id == id && in_prompt) else {
            answer(api, Some(ALREADY_RESOLVED));
            return;
        };
        let Some(decision) = decision else {
            answer(api, Some(UNKNOWN_ACTION));
            return;
        };
        if callback.message_id != Some(waiting.message_id)
            || !may_decide(cfg, callback, waiting.chat_id)
        {
            answer(api, Some(NOT_ACCEPTED));
            self.events.push(Event::ApprovalNotAccepted);
            return;
        }
        if api.now_ms() >= waiting.deadline {
            return;
        }
        waiting.decision = Some(decision);
        // Only a later export on this store proves that the host received our
        // return. If it times out and discards us, no acceptance was shown.
        self.approval_feedback.push_back(ReceiveCall::feedback(
            "answerCallbackQuery",
            json!({
                "callback_query_id": callback.id, "text": decision.label(),
            }),
        ));
        self.approval_feedback.push_back(ReceiveCall::feedback(
            "editMessageText",
            json!({
                "chat_id": waiting.chat_id, "message_id": waiting.message_id,
                "text": resolved_text(decision, callback, &waiting.tool_name),
                "reply_markup": { "inline_keyboard": [] },
            }),
        ));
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
        let deadline = started.saturating_add(timeout_ms);
        let no_answer = || {
            format!(
                "telegram: no approval answer within {} s",
                cfg.approval_timeout_secs
            )
        };

        // Only one prompt can run on this instance, so two free places here
        // stay available for its decision.
        let feedback_deadline = deadline.min(started.saturating_add(FEEDBACK_WAIT_MS));
        while self.approval_feedback.len() + 2 > APPROVAL_CAPACITY {
            self.advance_effect(api);
            if self.approval_feedback.len() + 2 <= APPROVAL_CAPACITY {
                if api.now_ms() >= deadline {
                    return Err(no_answer());
                }
                break;
            }
            let left = feedback_deadline.saturating_sub(api.now_ms());
            if left == 0 {
                return Err(
                    "telegram: previous approval feedback is pending; prompt not sent".into(),
                );
            }
            api.sleep_ms(left.min(APPROVAL_POLL_MS));
        }

        let prompt = request.html();
        if !fits_message(&prompt, TextStyle::Raw("HTML")) {
            return Err("telegram: tool name is too long for an approval prompt".into());
        }
        let mut body = json!({
            "chat_id": target.chat,
            "text": prompt,
            "parse_mode": "HTML",
            "reply_markup": keyboard(approval_id),
        });
        if let Some(thread) = target.thread {
            body["message_thread_id"] = json!(thread);
        }
        let unsent = |error: String| format!("telegram sendMessage (approval) failed ({error})");
        let mut reply = call_retrying(api, "sendMessage", &body).map_err(unsent)?;
        if reply.formatting_refused() {
            body["text"] = json!(request.plain());
            if let Some(fields) = body.as_object_mut() {
                fields.remove("parse_mode");
            }
            reply = call_retrying(api, "sendMessage", &body).map_err(unsent)?;
        }
        if !reply.ok() {
            return Err(format!(
                "telegram sendMessage (approval) failed ({})",
                reply.send_failure()
            ));
        }
        let prompt_message_id = reply
            .result()
            .and_then(|result| result.get("message_id"))
            .and_then(Value::as_i64)
            .filter(|id| *id > 0)
            .ok_or("telegram sendMessage (approval) returned no prompt message id")?;

        let mut waiting = Waiting {
            id: approval_id.to_string(),
            chat_id,
            tool_name: request.tool_name.clone(),
            message_id: prompt_message_id,
            deadline,
            decision: None,
        };
        self.poller.prompt_posted(api.now_ms());
        loop {
            let remaining = deadline.saturating_sub(api.now_ms());
            if remaining == 0 {
                break;
            }
            if self.poller.page_full() {
                // The button can be beyond a page we cannot safely confirm.
                api.sleep_ms(remaining);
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
        let _ = call_retrying(
            api,
            "editMessageText",
            &json!({
                "chat_id": chat_id,
                "message_id": prompt_message_id,
                "text": timed_out_text(&request.tool_name),
                "reply_markup": { "inline_keyboard": [] },
            }),
        );
        Err(no_answer())
    }
}
