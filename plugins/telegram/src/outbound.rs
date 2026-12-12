//! Everything the plugin sends: replies, files, drafts, typing, reactions.
//!
//! Each function runs against [`BotApi`], so the rules (which request, in
//! which order, what counts as delivered, when to stop) are covered by host
//! tests. They follow ZeroClaw's built-in Telegram channel unless a comment
//! says otherwise.

use std::task::Poll;

use serde_json::{json, Value};

use crate::api::{
    call_retrying, inspect, upload_retrying, within_budget, ApiReply, BotApi, FilePart, Pending,
    ReceiveCall,
};
use crate::format::{
    fits_message, mark_chunk, markdown_to_html, parse_attachment_markers,
    parse_url_only_attachment, split_message, truncate_utf16, FileKind, UrlAttachment,
};
use crate::telegram::{
    parse_message_id, split_recipient, Attachment, MediaRef, TextStyle, MAX_MESSAGE_CHARS,
};

/// No request starts later than this into one call, so the call ends inside
/// the host's deadline (30 s by default).
pub const CALL_BUDGET_MS: u64 = 20_000;
/// Pause between the parts of one reply.
pub const CHUNK_GAP_MS: u64 = 100;
/// How many times one request is sent again after a flood-limit answer.
pub const RATE_LIMIT_RETRIES: u32 = 2;
/// The longest flood-limit wait slept inside a call. A longer one fails the
/// send; either way nothing is sent into an active limit.
pub const MAX_INLINE_WAIT_MS: u64 = 10_000;
/// The text of a draft before the reply has any.
pub const DRAFT_PLACEHOLDER: &str = "...";
/// Draft edit times kept per instance.
const MAX_TRACKED_DRAFTS: usize = 256;
/// The error a download gives for a file over the size it was allowed.
pub const TOO_LARGE: &str = "larger than the limit";
/// The largest file uploaded in one call.
pub const MAX_UPLOAD_BYTES: usize = 20 * 1024 * 1024;

/// A chat, and the forum topic inside it when the recipient names one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target<'a> {
    pub chat: &'a str,
    pub thread: Option<i64>,
}

impl<'a> Target<'a> {
    /// Parse a recipient: `chat_id` or `chat_id:thread_id`.
    pub fn parse(recipient: &'a str) -> Result<Self, String> {
        let (chat, thread) = split_recipient(recipient.trim());
        if chat.is_empty() {
            return Err("telegram: the message has no recipient".to_string());
        }
        Ok(Self {
            chat,
            thread: thread.and_then(|thread| thread.parse().ok()),
        })
    }

    /// A request body addressed to this chat and topic.
    fn body(&self) -> Value {
        let mut body = json!({ "chat_id": self.chat });
        if let Some(thread) = self.thread {
            body["message_thread_id"] = json!(thread);
        }
        body
    }
}

fn text_body(target: &Target<'_>, text: &str, parse_mode: Option<&str>) -> Value {
    let mut body = target.body();
    body["text"] = json!(text);
    if let Some(mode) = parse_mode {
        body["parse_mode"] = json!(mode);
    }
    body
}

/// The message that tells a sender they are not allowed, for a private chat.
pub fn notice_body(chat_id: i64, notice: &str) -> Value {
    json!({
        "chat_id": chat_id.to_string(),
        "text": markdown_to_html(notice),
        "parse_mode": "HTML",
    })
}

enum Posted {
    Sent,
    /// Telegram's flood limit, after the retries that fit in the call.
    RateLimited(ApiReply),
    Failed(ApiReply),
}

/// Send one request, waiting out a short flood limit and sending again.
fn post<A: BotApi>(
    api: &mut A,
    method: &str,
    body: &Value,
    started_ms: u64,
) -> Result<Posted, String> {
    let mut retries = 0;
    loop {
        let reply = call_retrying(api, method, body)
            .map_err(|error| format!("telegram {method} failed ({error})"))?;
        if reply.ok() {
            return Ok(Posted::Sent);
        }
        let Some(wait_secs) = reply
            .retry_after_secs()
            .filter(|_| reply.refusal_code() == Some(429))
        else {
            return Ok(Posted::Failed(reply));
        };
        let wait_ms = wait_secs.saturating_mul(1_000);
        let elapsed = api.now_ms().saturating_sub(started_ms);
        if retries >= RATE_LIMIT_RETRIES
            || wait_ms > MAX_INLINE_WAIT_MS
            || elapsed.saturating_add(wait_ms) >= CALL_BUDGET_MS
        {
            return Ok(Posted::RateLimited(reply));
        }
        api.sleep_ms(wait_ms);
        retries += 1;
    }
}

fn progress(sent: usize, total: usize) -> String {
    if sent == 0 {
        String::new()
    } else {
        format!(" after {sent} of {total} parts were delivered")
    }
}

/// Send `text` as one or more messages.
///
/// Each part is first sent formatted (`style`); if Telegram refuses the
/// formatting it is sent again as plain text. A part counts as delivered on
/// a complete successful Bot API answer.
pub fn send_text<A: BotApi>(
    api: &mut A,
    style: TextStyle<'_>,
    target: &Target<'_>,
    text: &str,
    started_ms: u64,
) -> Result<(), String> {
    if text.trim().is_empty() {
        return Err("telegram: the message is empty".to_string());
    }
    let chunks = if fits_message(text, style) {
        vec![text.to_string()]
    } else {
        split_message(text)
    };
    let total = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        if !within_budget(api, started_ms, CALL_BUDGET_MS) {
            return Err(format!("telegram: out of time{}", progress(index, total)));
        }
        let marked = mark_chunk(chunk, index, total);
        let formatted = match style {
            TextStyle::Markdown => {
                Some(text_body(target, &markdown_to_html(&marked), Some("HTML")))
            }
            TextStyle::Raw(mode) => Some(text_body(target, &marked, Some(mode))),
            TextStyle::Plain => None,
        };
        let mut refused = None;
        let mut sent = false;
        if let Some(body) = formatted {
            match post(api, "sendMessage", &body, started_ms)
                .map_err(|error| format!("{error}{}", progress(index, total)))?
            {
                Posted::Sent => sent = true,
                Posted::RateLimited(reply) => {
                    return Err(format!(
                        "telegram sendMessage rate limited ({}){}",
                        reply.send_failure(),
                        progress(index, total)
                    ));
                }
                Posted::Failed(reply) if !reply.formatting_refused() => {
                    return Err(format!(
                        "telegram sendMessage failed ({}){}",
                        reply.send_failure(),
                        progress(index, total)
                    ));
                }
                Posted::Failed(reply) => refused = Some(reply),
            }
        }
        if !sent {
            if refused.is_some() && !fits_message(&marked, TextStyle::Plain) {
                send_text(api, TextStyle::Plain, target, &marked, started_ms)
                    .map_err(|error| format!("{error}{}", progress(index, total)))?;
                continue;
            }
            match post(
                api,
                "sendMessage",
                &text_body(target, &marked, None),
                started_ms,
            )
            .map_err(|error| format!("{error}{}", progress(index, total)))?
            {
                Posted::Sent => {}
                Posted::RateLimited(reply) => {
                    return Err(format!(
                        "telegram sendMessage rate limited ({}){}",
                        reply.send_failure(),
                        progress(index, total)
                    ));
                }
                Posted::Failed(reply) => {
                    let detail = match refused {
                        Some(first) => {
                            format!(
                                "formatted {}; plain {}",
                                first.summary(),
                                reply.send_failure()
                            )
                        }
                        None => reply.send_failure(),
                    };
                    return Err(format!(
                        "telegram sendMessage failed ({detail}){}",
                        progress(index, total)
                    ));
                }
            }
        }
        if index + 1 < total {
            api.sleep_ms(CHUNK_GAP_MS);
        }
    }
    Ok(())
}

/// Send a file Telegram fetches itself from `attachment.url`. When Telegram
/// cannot, the URL is sent as a text link instead.
fn send_url_attachment<A: BotApi>(
    api: &mut A,
    style: TextStyle<'_>,
    target: &Target<'_>,
    attachment: &UrlAttachment,
    started_ms: u64,
) -> Result<(), String> {
    let mut body = target.body();
    body[attachment.kind.field()] = json!(attachment.url);
    let method = attachment.kind.method();
    let reply = call_retrying(api, method, &body)
        .map_err(|error| format!("telegram {method} failed ({error})"))?;
    if reply.ok() {
        return Ok(());
    }
    if !reply.file_url_refused() {
        return Err(format!(
            "telegram {method} failed ({})",
            reply.send_failure()
        ));
    }
    let link = format!("{}: {}", attachment.kind.label(), attachment.url);
    send_text(api, style, target, &link, started_ms)
}

/// Upload a file's bytes.
fn send_file<A: BotApi>(api: &mut A, target: &Target<'_>, file: &Attachment) -> Result<(), String> {
    if file.data.len() > MAX_UPLOAD_BYTES {
        return Err(format!(
            "telegram: {} is too large to upload ({} bytes, max {MAX_UPLOAD_BYTES})",
            file.file_name,
            file.data.len()
        ));
    }
    let kind = FileKind::from_mime(file.mime_type.as_deref(), &file.file_name);
    let mut fields = vec![("chat_id", target.chat.to_string())];
    if let Some(thread) = target.thread {
        fields.push(("message_thread_id", thread.to_string()));
    }
    let part = FilePart {
        field: kind.field(),
        file_name: &file.file_name,
        mime_type: file.mime_type.as_deref(),
        data: &file.data,
    };
    let reply = upload_retrying(api, kind.method(), &fields, &part)
        .map_err(|error| format!("telegram {} failed ({error})", kind.method()))?;
    if reply.ok() {
        Ok(())
    } else {
        Err(format!(
            "telegram {} failed ({})",
            kind.method(),
            reply.send_failure()
        ))
    }
}

/// A standalone file URL and an explicit attachment marker use the same
/// delivery path, including when they replace a streaming draft.
fn reply_parts(content: &str) -> (String, Vec<UrlAttachment>) {
    let (text, markers) = parse_attachment_markers(content);
    if markers.is_empty() {
        if let Some(file) = parse_url_only_attachment(content) {
            return (String::new(), vec![file]);
        }
    }
    (text, markers)
}

fn send_parts(
    api: &mut impl BotApi,
    style: TextStyle<'_>,
    target: &Target<'_>,
    text: &str,
    urls: &[UrlAttachment],
    started_ms: u64,
) -> Result<(), String> {
    if !text.trim().is_empty() || urls.is_empty() {
        send_text(api, style, target, text, started_ms)?;
    }
    for file in urls {
        send_url_attachment(api, style, target, file, started_ms)?;
    }
    Ok(())
}

/// Deliver one reply: its text, the files its `[KIND:url]` markers name, and
/// the files the host attached.
pub fn deliver<A: BotApi>(
    api: &mut A,
    style: TextStyle<'_>,
    recipient: &str,
    content: &str,
    files: &[Attachment],
) -> Result<(), String> {
    let target = Target::parse(recipient)?;
    let started_ms = api.now_ms();
    let (text, urls) = reply_parts(content);
    if !text.trim().is_empty() || !urls.is_empty() || files.is_empty() {
        send_parts(api, style, &target, &text, &urls, started_ms)?;
    }
    for file in files {
        send_file(api, &target, file)?;
    }
    Ok(())
}

// ── Drafts ───────────────────────────────────────────────────────────────────

/// Message IDs are scoped to a chat. Two drafts there can be edited independently.
#[derive(Debug, Default)]
pub struct Drafts {
    last_edit_ms: Vec<(String, i64, u64)>,
}

impl Drafts {
    fn last(&self, chat: &str, id: i64) -> Option<u64> {
        self.last_edit_ms
            .iter()
            .find(|(known, message, _)| known == chat && *message == id)
            .map(|(_, _, at)| *at)
    }

    fn touch(&mut self, chat: &str, id: i64, now: u64) {
        self.forget(chat, id);
        if self.last_edit_ms.len() >= MAX_TRACKED_DRAFTS {
            self.last_edit_ms.remove(0);
        }
        self.last_edit_ms.push((chat.to_string(), id, now));
    }

    fn forget(&mut self, chat: &str, id: i64) {
        self.last_edit_ms
            .retain(|(known, message, _)| known != chat || *message != id);
    }
}

fn delete_message<A: BotApi>(
    api: &mut A,
    target: &Target<'_>,
    message_id: i64,
) -> Result<(), String> {
    let reply = call_retrying(
        api,
        "deleteMessage",
        &json!({ "chat_id": target.chat, "message_id": message_id }),
    )
    .map_err(|error| format!("telegram deleteMessage failed ({error})"))?;
    if reply.ok() || reply.already_deleted() {
        Ok(())
    } else {
        Err(format!(
            "telegram deleteMessage failed ({})",
            reply.send_failure()
        ))
    }
}

/// Post the message a streamed reply is written into. Returns its id.
pub fn send_draft<A: BotApi>(
    api: &mut A,
    drafts: &mut Drafts,
    recipient: &str,
    content: &str,
) -> Result<Option<String>, String> {
    let target = Target::parse(recipient)?;
    let text = if content.trim().is_empty() {
        DRAFT_PLACEHOLDER
    } else {
        content
    };
    let reply = call_retrying(
        api,
        "sendMessage",
        &text_body(&target, truncate_utf16(text, MAX_MESSAGE_CHARS), None),
    )
    .map_err(|error| format!("telegram sendMessage (draft) failed ({error})"))?;
    if !reply.ok() {
        return Err(format!(
            "telegram sendMessage (draft) failed ({})",
            reply.send_failure()
        ));
    }
    let id = reply
        .result()
        .and_then(|result| result["message_id"].as_i64())
        .ok_or("telegram sendMessage (draft) returned no message id")?;
    drafts.touch(target.chat, id, api.now_ms());
    Ok(Some(id.to_string()))
}

/// Replace a draft's text with the reply so far. The host sends every
/// streamed piece; an edit goes out at most once per `interval_ms` for a
/// draft, and a skipped one loses nothing because the next call carries the
/// whole text again.
pub fn update_draft<A: BotApi>(
    api: &mut A,
    drafts: &mut Drafts,
    interval_ms: u64,
    recipient: &str,
    message_id: &str,
    text: &str,
) -> Result<(), String> {
    let target = Target::parse(recipient)?;
    let now = api.now_ms();
    let Ok(message_id) = message_id.parse::<i64>() else {
        return Ok(());
    };
    if drafts
        .last(target.chat, message_id)
        .is_some_and(|last| now.saturating_sub(last) < interval_ms)
    {
        return Ok(());
    }
    let text = truncate_utf16(text, MAX_MESSAGE_CHARS);
    if text.trim().is_empty() {
        return Ok(());
    }
    let reply = api
        .call(
            "editMessageText",
            &json!({ "chat_id": target.chat, "message_id": message_id, "text": text }),
        )
        .map_err(crate::api::send_transport_error)
        .map_err(|error| format!("telegram editMessageText failed ({error})"))?;
    if reply.ok() {
        drafts.touch(target.chat, message_id, api.now_ms());
    } else if !reply.not_modified() {
        return Err(format!(
            "telegram editMessageText failed ({})",
            reply.send_failure()
        ));
    }
    Ok(())
}

/// Turn a draft into the finished reply.
///
/// The draft is edited in place when the reply fits one message and has no
/// files. Otherwise the draft is deleted and the reply sent fresh. If every
/// edit is refused and the draft cannot be deleted either, nothing more is
/// sent, so the chat never shows the reply twice.
pub fn finalize_draft<A: BotApi>(
    api: &mut A,
    drafts: &mut Drafts,
    style: TextStyle<'_>,
    recipient: &str,
    message_id: &str,
    text: &str,
) -> Result<(), String> {
    let target = Target::parse(recipient)?;
    let started_ms = api.now_ms();
    let (clean, urls) = reply_parts(text);
    let Ok(draft_id) = message_id.parse::<i64>() else {
        return send_parts(api, style, &target, &clean, &urls, started_ms);
    };
    drafts.forget(target.chat, draft_id);
    if !urls.is_empty() || !fits_message(text, style) {
        delete_message(api, &target, draft_id)?;
        return send_parts(api, style, &target, &clean, &urls, started_ms);
    }

    let edit = |api: &mut A, text: &str, mode: Option<&str>| {
        let mut body = json!({ "chat_id": target.chat, "message_id": draft_id, "text": text });
        if let Some(mode) = mode {
            body["parse_mode"] = json!(mode);
        }
        call_retrying(api, "editMessageText", &body)
            .map_err(|error| format!("telegram editMessageText failed ({error})"))
    };
    let mut reply = match style {
        TextStyle::Markdown => edit(api, &markdown_to_html(text), Some("HTML"))?,
        TextStyle::Raw(mode) => edit(api, text, Some(mode))?,
        TextStyle::Plain => edit(api, text, None)?,
    };
    if style != TextStyle::Plain && reply.formatting_refused() {
        if !fits_message(text, TextStyle::Plain) {
            delete_message(api, &target, draft_id)?;
            return send_text(api, TextStyle::Plain, &target, text, started_ms);
        }
        reply = edit(api, text, None)?;
    }
    if reply.ok() || reply.not_modified() {
        return Ok(());
    }
    if !reply.cannot_edit() {
        return Err(format!(
            "telegram editMessageText failed ({})",
            reply.send_failure()
        ));
    }
    delete_message(api, &target, draft_id)?;
    send_text(api, style, &target, text, started_ms)
}

/// Remove a draft that will not be finished.
pub fn cancel_draft<A: BotApi>(
    api: &mut A,
    drafts: &mut Drafts,
    recipient: &str,
    message_id: &str,
) -> Result<(), String> {
    let target = Target::parse(recipient)?;
    if let Ok(message_id) = message_id.parse::<i64>() {
        delete_message(api, &target, message_id)?;
        drafts.forget(target.chat, message_id);
    }
    Ok(())
}

// ── Typing, reactions, commands, identity ────────────────────────────────────

/// Show "typing…" in the chat. It lasts about five seconds; the host calls
/// this again every four while a reply is being written.
pub fn start_typing<A: BotApi>(api: &mut A, recipient: &str) -> Result<(), String> {
    let target = Target::parse(recipient)?;
    let mut body = target.body();
    body["action"] = json!("typing");
    let _ = api.call("sendChatAction", &body);
    Ok(())
}

/// Status marks the host puts on a message that Telegram has no reaction
/// for. Asking would only be refused.
const NOT_TELEGRAM_REACTIONS: &[&str] = &["✅", "⚠️", "⚠", "🚫", "❌"];

fn set_reaction<A: BotApi>(
    api: &mut A,
    channel_id: &str,
    message_id: i64,
    reaction: Value,
) -> Result<(), String> {
    let target = Target::parse(channel_id)?;
    let reply = call_retrying(
        api,
        "setMessageReaction",
        &json!({ "chat_id": target.chat, "message_id": message_id, "reaction": reaction }),
    )
    .map_err(|error| format!("telegram setMessageReaction failed ({error})"))?;
    if reply.ok() {
        Ok(())
    } else {
        Err(format!(
            "telegram setMessageReaction failed ({})",
            reply.send_failure()
        ))
    }
}

/// Put the bot's reaction on a message. A bot holds one reaction per
/// message, so this replaces any earlier one.
pub fn add_reaction<A: BotApi>(
    api: &mut A,
    channel_id: &str,
    message_id: &str,
    emoji: &str,
) -> Result<(), String> {
    let emoji = emoji.trim();
    if emoji.is_empty() || NOT_TELEGRAM_REACTIONS.contains(&emoji) {
        return Err(format!(
            "telegram: {emoji:?} is not a reaction Telegram offers"
        ));
    }
    let message_id = parse_message_id(message_id)
        .ok_or_else(|| "telegram: the message id is not a Telegram message".to_string())?;
    set_reaction(
        api,
        channel_id,
        message_id,
        json!([{ "type": "emoji", "emoji": emoji }]),
    )
}

/// Clear the bot's reaction from a message.
pub fn remove_reaction<A: BotApi>(
    api: &mut A,
    channel_id: &str,
    message_id: &str,
) -> Result<(), String> {
    let Some(message_id) = parse_message_id(message_id) else {
        return Ok(());
    };
    set_reaction(api, channel_id, message_id, json!([]))
}

/// The commands the host handles on every channel.
pub fn register_commands(api: &mut impl BotApi) -> Pending<ApiReply> {
    api.begin(
        "setMyCommands",
        &json!({ "commands": [
            { "command": "new", "description": "Start a new conversation session" },
            { "command": "clear", "description": "Clear this conversation session" },
            { "command": "stop", "description": "Cancel the current in-flight task" },
        ] }),
    )
}

pub fn username(reply: ApiReply) -> Result<String, String> {
    if !reply.ok() {
        return Err(reply.send_failure());
    }
    reply
        .result()
        .and_then(|result| result.get("username"))
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "getMe returned no username".to_string())
}

/// Why a file was not fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// Trying again cannot help: too large, or Telegram no longer has it.
    Permanent(String),
    /// Worth another attempt on a later poll.
    Transient(String),
    /// Telegram's cooldown applies to subsequent getFile requests too.
    RateLimited { reason: String, retry_in_ms: u64 },
}

/// The two requests for one inbound file. Neither holds an export while
/// waiting. Only the front message owns a fetch.
pub enum Fetch {
    Locate(ReceiveCall),
    Download(Pending<Vec<u8>>),
}

impl Fetch {
    pub fn new(media: &MediaRef) -> Self {
        Self::Locate(ReceiveCall::new(
            "getFile",
            json!({ "file_id": media.file_id }),
        ))
    }

    pub fn step(
        &mut self,
        api: &mut impl BotApi,
        media: &MediaRef,
        max_bytes: u64,
        lookup_due: bool,
    ) -> Poll<Result<Attachment, FetchError>> {
        if media.size.is_some_and(|size| size > max_bytes) {
            return Poll::Ready(Err(FetchError::Permanent(format!(
                "larger than the {} MB limit",
                max_bytes / (1024 * 1024)
            ))));
        }
        if let Self::Locate(call) = self {
            if !lookup_due {
                return Poll::Pending;
            }
            let reply = std::task::ready!(call.step(api)).map_err(FetchError::Transient)?;
            let Some(path) = reply
                .result()
                .filter(|_| reply.ok())
                .and_then(|r| r.get("file_path"))
                .and_then(Value::as_str)
                .filter(|path| !path.is_empty())
            else {
                return Poll::Ready(Err(if let Some(secs) = reply.retry_after_secs() {
                    FetchError::RateLimited {
                        reason: reply.send_failure(),
                        retry_in_ms: secs.saturating_mul(1000),
                    }
                } else if matches!(reply.refusal_code(), Some(400 | 403)) {
                    FetchError::Permanent(reply.send_failure())
                } else {
                    FetchError::Transient(reply.send_failure())
                }));
            };
            *self = Self::Download(api.download(path, max_bytes));
        }
        let Self::Download(download) = self else {
            unreachable!()
        };
        let data = std::task::ready!(inspect(download)).map_err(|error| {
            if error == TOO_LARGE {
                FetchError::Permanent(error)
            } else {
                FetchError::Transient(error)
            }
        })?;
        if data.len() as u64 > max_bytes {
            return Poll::Ready(Err(FetchError::Permanent(TOO_LARGE.to_string())));
        }
        Poll::Ready(Ok(Attachment {
            file_name: media.file_name.clone(),
            mime_type: media.mime_type.clone(),
            data,
        }))
    }
}
