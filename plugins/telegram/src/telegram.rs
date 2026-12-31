//! Config and inbound mapping: no wasm, no HTTP, no host deps.
//!
//! This module turns one Telegram `Update` into what the host's inbound
//! message needs, the way ZeroClaw's built-in Telegram channel does: the same
//! message id and reply target, the quoted reply and forward attribution in
//! the content, the `mention_only` gate for groups, and one message per album.
//! It never sees the bot token.

use std::collections::VecDeque;

use serde::Deserialize;
use serde_json::Value;

/// Telegram's message limit, in UTF-16 code units of rendered text.
pub const MAX_MESSAGE_CHARS: usize = 4096;
/// The Bot API serves files up to 20 MB through `getFile`.
pub const MAX_MEDIA_MB: u64 = 20;
/// An album is delivered once no new member has arrived for this long and a
/// later poll has completed.
pub const ALBUM_SETTLE_MS: u64 = 700;
/// Maximum quiet time a full, reduced page can keep an album gathering.
const REDUCED_PAGE_ALBUM_WAIT_MS: u64 = 30_000;
/// Completed polls, counting the one that brought the last member, before a
/// full, reduced page may settle an album. Pages double after each good
/// answer, so six later ones with no failure among them end on a page of at
/// least 32 updates, more than an album holds. A smaller page at that count
/// means requests failed in between.
const REDUCED_PAGE_ALBUM_POLLS: u32 = 7;
/// How replies are streamed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamMode {
    /// One message when the reply is complete.
    #[default]
    Off,
    /// A draft message edited in place while the reply is written.
    Partial,
}

/// Which identity a sender is reported under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SenderIdentity {
    /// The username, or the numeric id for an account without one.
    #[default]
    Username,
    /// Always the numeric id, which an account cannot change.
    Id,
}

/// The instance's public config. The bot token is a secret and never lives
/// here; the shim reads it at the point of use.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct TelegramConfig {
    /// API origin, overridable for a local Bot API server or a test mock.
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,
    /// Usernames or numeric ids this instance listens to, on top of the
    /// host's peer groups. Empty means no plugin-level gate; `["*"]` allows
    /// anyone.
    #[serde(default)]
    pub allowed_users: Vec<String>,
    /// What a sender `allowed_users` does not admit is told in a private
    /// chat, with `{identity}` replaced by their numeric id. Unset: the
    /// built-in channel's notice.
    #[serde(default)]
    pub unauthorized_message: Option<String>,
    /// Unset: replies are converted from Markdown to Telegram HTML, with a
    /// plain-text retry. `"plain"` sends text as is. Any other value is passed
    /// to Telegram as `parse_mode` with the text unchanged.
    #[serde(default)]
    pub parse_mode: Option<String>,
    /// In groups, require a mention or a reply with words. Needs `bot_username`.
    #[serde(default)]
    pub mention_only: bool,
    /// The bot's username, without `@`. Reported to the host as the bot's
    /// handle. Required when `mention_only` is enabled.
    #[serde(default)]
    pub bot_username: Option<String>,
    #[serde(default)]
    pub stream_mode: StreamMode,
    /// Shortest gap between two edits of one chat's draft.
    #[serde(default = "default_draft_interval_ms")]
    pub draft_update_interval_ms: u64,
    /// Show tool approvals as a message with buttons.
    #[serde(default = "default_true")]
    pub approval_prompts: bool,
    /// How long an approval prompt waits for a tap.
    #[serde(default = "default_approval_timeout_secs")]
    pub approval_timeout_secs: u64,
    /// Usernames or numeric ids that may answer an approval prompt.
    #[serde(default)]
    pub approvers: Vec<String>,
    /// Gap between two `getUpdates` requests while nothing is arriving.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    #[serde(default)]
    pub sender_identity: SenderIdentity,
    /// Fetch photos, documents, voice notes and audio and hand their bytes to
    /// the host with the message.
    #[serde(default)]
    pub download_media: bool,
    /// Largest file fetched, in megabytes.
    #[serde(default = "default_max_media_mb")]
    pub max_media_mb: u64,
    /// Register `/new`, `/clear` and `/stop` in the bot's command menu.
    #[serde(default = "default_true")]
    pub register_commands: bool,
}

fn default_api_base_url() -> String {
    "https://api.telegram.org".to_string()
}

fn default_draft_interval_ms() -> u64 {
    1_000
}

fn default_approval_timeout_secs() -> u64 {
    20
}

fn default_poll_interval_ms() -> u64 {
    1_000
}

fn default_max_media_mb() -> u64 {
    MAX_MEDIA_MB
}

fn default_true() -> bool {
    true
}

impl Default for TelegramConfig {
    fn default() -> Self {
        Self {
            api_base_url: default_api_base_url(),
            allowed_users: Vec::new(),
            unauthorized_message: None,
            parse_mode: None,
            mention_only: false,
            bot_username: None,
            stream_mode: StreamMode::Off,
            draft_update_interval_ms: default_draft_interval_ms(),
            approval_prompts: true,
            approval_timeout_secs: default_approval_timeout_secs(),
            approvers: Vec::new(),
            poll_interval_ms: default_poll_interval_ms(),
            sender_identity: SenderIdentity::Username,
            download_media: false,
            max_media_mb: default_max_media_mb(),
            register_commands: true,
        }
    }
}

impl TelegramConfig {
    /// Parse the public config object the host serves through `config.get`.
    /// The host has already checked it against the manifest schema; this
    /// brings numbers into the ranges the plugin works in.
    pub fn from_public_json(json: &str) -> Result<Self, String> {
        let mut cfg: Self = if json.trim().is_empty() {
            Self::default()
        } else {
            serde_json::from_str(json)
                .map_err(|error| format!("telegram: invalid config ({error})"))?
        };
        cfg.api_base_url = cfg.api_base_url.trim().trim_end_matches('/').to_string();
        if !(cfg.api_base_url.starts_with("https://") || cfg.api_base_url.starts_with("http://")) {
            return Err("telegram: api_base_url must start with https:// or http://".to_string());
        }
        cfg.bot_username = cfg
            .bot_username
            .map(|name| name.trim().trim_start_matches('@').to_string())
            .filter(|name| !name.is_empty());
        if cfg.mention_only && cfg.bot_username.is_none() {
            return Err(
                "telegram: mention_only needs bot_username (the bot's username, without @)".into(),
            );
        }
        cfg.parse_mode = cfg
            .parse_mode
            .map(|mode| mode.trim().to_string())
            .filter(|mode| !mode.is_empty());
        cfg.draft_update_interval_ms = cfg.draft_update_interval_ms.clamp(250, 60_000);
        cfg.poll_interval_ms = cfg.poll_interval_ms.clamp(250, 60_000);
        cfg.approval_timeout_secs = cfg.approval_timeout_secs.clamp(5, 600);
        cfg.max_media_mb = cfg.max_media_mb.clamp(1, MAX_MEDIA_MB);
        Ok(cfg)
    }

    pub(crate) fn admits_sender(&self, identities: &[String]) -> bool {
        self.allowed_users.is_empty() || is_user_allowed(identities, &self.allowed_users)
    }

    /// How reply text is formatted.
    pub fn text_style(&self) -> TextStyle<'_> {
        match self.parse_mode.as_deref() {
            None => TextStyle::Markdown,
            Some(mode)
                if mode.eq_ignore_ascii_case("plain") || mode.eq_ignore_ascii_case("none") =>
            {
                TextStyle::Plain
            }
            Some(mode) => TextStyle::Raw(mode),
        }
    }

    /// The largest inbound file fetched, in bytes.
    pub fn max_media_bytes(&self) -> u64 {
        self.max_media_mb * 1024 * 1024
    }
}

/// How reply text reaches Telegram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextStyle<'a> {
    /// Markdown converted to Telegram HTML, then plain text if Telegram
    /// refuses the HTML.
    Markdown,
    /// Text as is, no `parse_mode`.
    Plain,
    /// Text as is with this `parse_mode`, then plain text if refused.
    Raw(&'a str),
}

/// The bot's own identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BotIdentity {
    /// The numeric id, which is the part of the token before the colon.
    pub id: Option<i64>,
    /// The username without `@`, from config.
    pub username: Option<String>,
}

/// The public half of a bot token: the bot's numeric user id.
pub fn bot_id_from_token(token: &str) -> Option<i64> {
    let (id, secret) = token.split_once(':')?;
    if secret.is_empty() {
        return None;
    }
    id.parse::<i64>().ok().filter(|id| *id > 0)
}

/// The kind of file a message carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Photo,
    Document,
    Voice,
    Audio,
}

/// A file Telegram holds for a message, fetched later with `getFile`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaRef {
    pub kind: MediaKind,
    pub file_id: String,
    pub file_name: String,
    pub mime_type: Option<String>,
    /// The size Telegram reports, when it reports one.
    pub size: Option<u64>,
}

/// A fetched file, ready for the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    pub file_name: String,
    pub mime_type: Option<String>,
    pub data: Vec<u8>,
}

/// A Telegram message mapped to the host's inbound-message fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inbound {
    /// Telegram updates covered by handing this message to the host.
    pub update_ids: Vec<i64>,
    pub id: String,
    pub sender: String,
    /// Intake identities used to recheck allowed_users before hand-over.
    pub(crate) sender_identities: Vec<String>,
    pub reply_target: String,
    pub content: String,
    /// Unix milliseconds.
    pub timestamp: u64,
    pub thread_ts: Option<String>,
    /// Files not fetched yet.
    pub media: Vec<MediaRef>,
    /// Files fetched for the host.
    pub attachments: Vec<Attachment>,
}

/// A tap on an inline keyboard button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Callback {
    pub id: String,
    pub data: String,
    pub from_id: Option<i64>,
    pub from_username: Option<String>,
    pub from_first_name: Option<String>,
    /// The chat and message the keyboard is attached to.
    pub chat_id: Option<i64>,
    pub message_id: Option<i64>,
}

/// A message with the parts an album needs kept apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub inbound: Inbound,
    pub chat_id: i64,
    pub message_id: i64,
    /// `media_group_id` when the message is part of an album.
    pub album: Option<String>,
    /// At least one member must pass the mention gate to admit an album.
    pub addressed: bool,
    pub reply_to_bot: bool,
    /// The line that stands for the message's file in the content.
    pub marker: Option<String>,
    pub caption: Option<String>,
    /// Quoted reply and forward attribution, already applied to
    /// `inbound.content` and applied again to an album as a whole.
    pub context: Context,
}

/// What one update is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Parsed {
    Message(Box<Message>),
    Callback(Callback),
    /// A message from someone `allowed_users` does not admit.
    NotAllowed(Stranger),
    /// Nothing this plugin delivers.
    Skip,
}

/// A sender `allowed_users` does not admit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stranger {
    pub chat_id: i64,
    /// Their numeric id when Telegram gave one, else their username.
    pub identity: String,
    /// The message came in a private chat.
    pub private: bool,
}

/// What a sender who is not allowed is told: the operator's own text, or the
/// built-in channel's.
pub fn stranger_notice(cfg: &TelegramConfig, identity: &str) -> String {
    match cfg
        .unauthorized_message
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        Some(custom) => custom.replace("{identity}", identity),
        None => format!(
            "🔐 This bot requires operator approval.\n\nAsk the operator to authorize this \
             Telegram account: {identity}\n\nAfter the operator authorizes it, send your message \
             again."
        ),
    }
}

/// The image type a file's first bytes say it is, with its usual extension.
pub fn sniff_image(data: &[u8]) -> Option<(&'static str, &'static str)> {
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("image/jpeg", "jpg"))
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("image/png", "png"))
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some(("image/gif", "gif"))
    } else if data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP" {
        Some(("image/webp", "webp"))
    } else {
        None
    }
}

impl Attachment {
    /// Give a fetched picture the type and extension its bytes have. Telegram
    /// sends photos as JPEG, but the host refuses a picture whose bytes do
    /// not match the type it was announced with.
    pub fn name_as_image(&mut self) {
        let Some((mime, extension)) = sniff_image(&self.data) else {
            return;
        };
        self.mime_type = Some(mime.to_string());
        if let Some((stem, _)) = self.file_name.rsplit_once('.') {
            self.file_name = format!("{stem}.{extension}");
        }
    }
}

/// The reply quote and forward attribution of a message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Context {
    pub reply: Option<String>,
    pub forward: Option<String>,
}

impl Context {
    /// Apply the context to `content`: the quote goes above it and the
    /// forward attribution in front of everything.
    pub fn apply(&self, content: String) -> String {
        let content = match &self.reply {
            Some(quote) => format!("{quote}\n\n{content}"),
            None => content,
        };
        match &self.forward {
            Some(attribution) => {
                let attribution = attribution.trim_end();
                if content.starts_with("> ") {
                    format!("{attribution}\n\n{content}")
                } else {
                    format!("{attribution} {content}")
                }
            }
            None => content,
        }
    }
}

fn is_username_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

/// Whether `text` addresses the bot as `@username`: a whole username token,
/// ignoring ASCII case, not glued to a longer name on either side.
pub fn contains_bot_mention(text: &str, bot_username: &str) -> bool {
    let bot_username = bot_username.trim_start_matches('@');
    if bot_username.is_empty() {
        return false;
    }
    for (at, ch) in text.char_indices() {
        if ch != '@' {
            continue;
        }
        let before = &text[..at];
        let prefix = before.trim_end_matches(is_username_char);
        let command_len = before.len() - prefix.len();
        if command_len > 0 {
            let is_command = command_len <= 32
                && prefix
                    .strip_suffix('/')
                    .is_some_and(|lead| lead.is_empty() || lead.ends_with(char::is_whitespace));
            if !is_command {
                continue;
            }
        }
        let start = at + 1;
        let end = text[start..]
            .char_indices()
            .find(|(_, ch)| !is_username_char(*ch))
            .map_or(text.len(), |(offset, _)| start + offset);
        if end > start && text[start..end].eq_ignore_ascii_case(bot_username) {
            return true;
        }
    }
    false
}

fn is_group(message: &Value) -> bool {
    message
        .get("chat")
        .and_then(|chat| chat.get("type"))
        .and_then(Value::as_str)
        .is_some_and(|kind| kind == "group" || kind == "supergroup")
}

fn is_reply_to_bot(message: &Value, bot_id: Option<i64>) -> bool {
    let author = message
        .get("reply_to_message")
        .and_then(|reply| reply.get("from"))
        .and_then(|from| from.get("id"))
        .and_then(Value::as_i64);
    author.is_some() && author == bot_id
}

/// The identities a sender can be matched by: username first, then id.
pub fn identities(from: Option<&Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(name) = from
        .and_then(|from| from.get("username"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| {
            !name.is_empty()
                && name.chars().all(is_username_char)
                && !name.eq_ignore_ascii_case("unknown")
        })
    {
        out.push(name.to_string());
    }
    if let Some(id) = from
        .and_then(|from| from.get("id"))
        .and_then(Value::as_i64)
        .filter(|id| *id > 0)
    {
        out.push(id.to_string());
    }
    out
}

/// Whether any of `identities` is on `allowlist`. `*` allows anyone; an
/// entry matches after trimming, dropping a leading `@`, and ignoring case.
pub fn is_user_allowed(identities: &[String], allowlist: &[String]) -> bool {
    if identities.is_empty() {
        return false;
    }
    if allowlist.iter().any(|entry| entry.trim() == "*") {
        return true;
    }
    let norm = |value: &str| value.trim().trim_start_matches('@').to_ascii_lowercase();
    let allowed: Vec<String> = allowlist.iter().map(|entry| norm(entry)).collect();
    identities.iter().any(|id| allowed.contains(&norm(id)))
}

/// The forum topic a message belongs to. Telegram also sets
/// `message_thread_id` on ordinary replies in a supergroup; those stay in the
/// chat's own conversation.
fn topic_thread_id(message: &Value) -> Option<i64> {
    if message.get("is_topic_message").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    message.get("message_thread_id").and_then(Value::as_i64)
}

fn user_label(user: &Value, fallback: &str) -> String {
    if let Some(username) = user.get("username").and_then(Value::as_str) {
        return format!("@{username}");
    }
    let Some(first) = user.get("first_name").and_then(Value::as_str) else {
        return fallback.to_string();
    };
    match user.get("last_name").and_then(Value::as_str) {
        Some(last) => format!("{first} {last}"),
        None => first.to_string(),
    }
}

fn forward_attribution(message: &Value) -> Option<String> {
    let title = |chat: Option<&Value>, fallback: &str| {
        chat.and_then(|chat| chat.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(fallback)
            .to_string()
    };
    let label = if let Some(origin) = message.get("forward_origin") {
        match origin.get("type").and_then(Value::as_str)? {
            "user" => user_label(origin.get("sender_user")?, "unknown"),
            "hidden_user" => origin
                .get("sender_user_name")
                .and_then(Value::as_str)
                .unwrap_or("unknown hidden user")
                .to_string(),
            "chat" => format!("chat: {}", title(origin.get("sender_chat"), "unknown chat")),
            "channel" => format!("channel: {}", title(origin.get("chat"), "unknown channel")),
            _ => "unknown source".to_string(),
        }
    } else if let Some(chat) = message.get("forward_from_chat") {
        format!("channel: {}", title(Some(chat), "unknown channel"))
    } else if let Some(user) = message.get("forward_from") {
        user_label(user, "unknown")
    } else {
        message
            .get("forward_sender_name")
            .and_then(Value::as_str)?
            .to_string()
    };
    Some(format!("[Forwarded from {label}] "))
}

fn reply_quote(message: &Value) -> Option<String> {
    let reply = message.get("reply_to_message")?;
    // In a forum topic every message "replies" to the topic's first message.
    let replied_id = reply.get("message_id").and_then(Value::as_i64);
    let thread_id = message.get("message_thread_id").and_then(Value::as_i64);
    if replied_id.is_some() && replied_id == thread_id {
        return None;
    }
    let from = reply.get("from");
    let sender = from
        .and_then(|from| from.get("username"))
        .and_then(Value::as_str)
        .or_else(|| {
            from.and_then(|from| from.get("first_name"))
                .and_then(Value::as_str)
        })
        .unwrap_or("unknown");
    let text = match reply
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
    {
        Some(text) => text.to_string(),
        None if reply.get("voice").is_some() || reply.get("audio").is_some() => {
            "[Voice message]".to_string()
        }
        None if reply.get("photo").is_some() => "[Photo]".to_string(),
        None if reply.get("document").is_some() => "[Document]".to_string(),
        None if reply.get("video").is_some() => "[Video]".to_string(),
        None if reply.get("sticker").is_some() => "[Sticker]".to_string(),
        None => "[Message]".to_string(),
    };
    let quoted: Vec<String> = text.lines().map(|line| format!("> {line}")).collect();
    Some(format!("> @{sender}:\n{}", quoted.join("\n")))
}

fn base_name(name: &str) -> String {
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name).trim();
    if name.is_empty() {
        "file".to_string()
    } else {
        name.to_string()
    }
}

/// The file a message carries, with the line that stands for it in the
/// content. Photos use the largest size; video, stickers and the rest are not
/// fetched, like the built-in channel.
fn media_of(message: &Value, chat_id: i64, message_id: i64) -> Option<(MediaRef, String)> {
    let text =
        |value: &Value, key: &str| value.get(key).and_then(Value::as_str).map(str::to_string);
    let size = |value: &Value| value.get("file_size").and_then(Value::as_u64);
    if let Some(document) = message.get("document") {
        let name = base_name(&text(document, "file_name").unwrap_or_else(|| "document".into()));
        let media = MediaRef {
            kind: MediaKind::Document,
            file_id: text(document, "file_id")?,
            file_name: name.clone(),
            mime_type: text(document, "mime_type"),
            size: size(document),
        };
        return Some((media, format!("[Document: {name}]")));
    }
    if let Some(photo) = message
        .get("photo")
        .and_then(Value::as_array)
        .and_then(|sizes| sizes.last())
    {
        let media = MediaRef {
            kind: MediaKind::Photo,
            file_id: text(photo, "file_id")?,
            file_name: format!("photo_{chat_id}_{message_id}.jpg"),
            mime_type: Some("image/jpeg".to_string()),
            size: size(photo),
        };
        return Some((media, "[Photo]".to_string()));
    }
    if let Some(voice) = message.get("voice") {
        let media = MediaRef {
            kind: MediaKind::Voice,
            file_id: text(voice, "file_id")?,
            file_name: format!("voice_{chat_id}_{message_id}.ogg"),
            mime_type: text(voice, "mime_type").or_else(|| Some("audio/ogg".to_string())),
            size: size(voice),
        };
        return Some((media, "[Voice message]".to_string()));
    }
    if let Some(audio) = message.get("audio") {
        let name = base_name(
            &text(audio, "file_name")
                .unwrap_or_else(|| format!("audio_{chat_id}_{message_id}.mp3")),
        );
        let media = MediaRef {
            kind: MediaKind::Audio,
            file_id: text(audio, "file_id")?,
            file_name: name.clone(),
            mime_type: text(audio, "mime_type"),
            size: size(audio),
        };
        return Some((media, format!("[Audio: {name}]")));
    }
    None
}

/// Map one Telegram `Update`.
///
/// A message is delivered when it has text, or a photo or document, or, with
/// `download_media` on, a voice note or audio file (without the bytes there is
/// nothing for the host to transcribe, so those are skipped, as the built-in
/// channel skips them when transcription is off). `allowed_users` and
/// `mention_only` are applied here; the host applies its peer groups to what
/// this returns.
pub fn parse_update(update: &Value, cfg: &TelegramConfig, bot: &BotIdentity) -> Parsed {
    if let Some(callback) = update.get("callback_query") {
        return parse_callback(callback).map_or(Parsed::Skip, Parsed::Callback);
    }
    let (Some(update_id), Some(message)) = (update["update_id"].as_i64(), update.get("message"))
    else {
        return Parsed::Skip;
    };
    let (Some(chat_id), Some(message_id)) = (
        message
            .get("chat")
            .and_then(|chat| chat.get("id"))
            .and_then(Value::as_i64),
        message.get("message_id").and_then(Value::as_i64),
    ) else {
        return Parsed::Skip;
    };
    let ids = identities(message.get("from"));
    let sender = match cfg.sender_identity {
        SenderIdentity::Username => ids.first(),
        SenderIdentity::Id => ids.last(),
    };
    let Some(sender) = sender else {
        return Parsed::Skip;
    };
    let text = message
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty());
    let caption = message
        .get("caption")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|caption| !caption.is_empty());
    let media = if text.is_some() {
        None
    } else {
        media_of(message, chat_id, message_id)
    };
    let album = message
        .get("media_group_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    // A video in an album adds only its caption, as in the built-in channel.
    let caption_only = media.is_none()
        && text.is_none()
        && album.is_some()
        && caption.is_some()
        && message.get("video").is_some();
    if text.is_none() && media.is_none() && !caption_only {
        return Parsed::Skip;
    }
    if let Some((media, _)) = &media {
        let audio = matches!(media.kind, MediaKind::Voice | MediaKind::Audio);
        if audio && !cfg.download_media {
            return Parsed::Skip;
        }
    }
    // After the checks above, so only a message this plugin would have
    // delivered earns its sender a notice.
    if !cfg.admits_sender(&ids) {
        // A caption can contribute to an album, but only a supported media
        // member makes the album deliverable and earns the sender a notice.
        if album.is_some() && media.is_none() {
            return Parsed::Skip;
        }
        let chat = message.get("chat");
        let from_id = message
            .get("from")
            .and_then(|from| from.get("id"))
            .and_then(Value::as_i64);
        return Parsed::NotAllowed(Stranger {
            chat_id,
            identity: ids.last().unwrap_or(sender).clone(),
            // Telegram's own word for it, and the chat is the sender's.
            private: chat_id > 0
                && chat
                    .and_then(|chat| chat.get("type"))
                    .and_then(Value::as_str)
                    == Some("private")
                && from_id == Some(chat_id),
        });
    }

    let reply_to_bot = is_reply_to_bot(message, bot.id);
    let words = text.or(caption);
    let addressed = if cfg.mention_only && is_group(message) {
        let mentioned = bot.username.as_deref().is_some_and(|username| {
            words.is_some_and(|words| contains_bot_mention(words, username))
        });
        if album.is_none() && !(mentioned || (reply_to_bot && words.is_some())) {
            return Parsed::Skip;
        }
        mentioned
    } else {
        true
    };

    let thread = topic_thread_id(message);
    let reply_target = match thread {
        Some(thread) => format!("{chat_id}:{thread}"),
        None => chat_id.to_string(),
    };
    let context = Context {
        reply: reply_quote(message),
        forward: forward_attribution(message),
    };
    let (media, marker) = match media {
        Some((media, marker)) => (vec![media], Some(marker)),
        None => (Vec::new(), None),
    };
    let body = match (text, &marker, caption) {
        (Some(text), _, _) => text.to_string(),
        (None, Some(marker), Some(caption)) => format!("{marker}\n\n{caption}"),
        (None, Some(marker), None) => marker.clone(),
        (None, None, Some(caption)) => caption.to_string(),
        (None, None, None) => String::new(),
    };
    let inbound = Inbound {
        id: message_key(chat_id, message_id),
        sender: sender.clone(),
        sender_identities: ids,
        update_ids: vec![update_id],
        reply_target,
        content: context.apply(body),
        timestamp: message
            .get("date")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .saturating_mul(1_000),
        thread_ts: thread.map(|thread| thread.to_string()),
        media,
        attachments: Vec::new(),
    };
    Parsed::Message(Box::new(Message {
        inbound,
        chat_id,
        message_id,
        album,
        addressed,
        reply_to_bot,
        marker,
        caption: caption.map(str::to_string),
        context,
    }))
}

fn parse_callback(callback: &Value) -> Option<Callback> {
    let from = callback.get("from");
    let message = callback.get("message");
    Some(Callback {
        id: callback.get("id").and_then(Value::as_str)?.to_string(),
        data: callback
            .get("data")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        from_id: from.and_then(|from| from.get("id")).and_then(Value::as_i64),
        from_username: from
            .and_then(|from| from.get("username"))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map(str::to_string),
        from_first_name: from
            .and_then(|from| from.get("first_name"))
            .and_then(Value::as_str)
            .map(str::to_string),
        chat_id: message
            .and_then(|message| message.get("chat"))
            .and_then(|chat| chat.get("id"))
            .and_then(Value::as_i64),
        message_id: message
            .and_then(|message| message.get("message_id"))
            .and_then(Value::as_i64),
    })
}

/// The inbound id of a Telegram message, the same one the built-in channel
/// uses.
pub fn message_key(chat_id: i64, message_id: i64) -> String {
    format!("telegram_{chat_id}_{message_id}")
}

/// Split a recipient into `(chat_id, thread_id)`. A `chat:thread` recipient
/// names a forum topic.
pub fn split_recipient(recipient: &str) -> (&str, Option<&str>) {
    match recipient.split_once(':') {
        Some((chat, thread)) => (chat, Some(thread).filter(|thread| !thread.is_empty())),
        None => (recipient, None),
    }
}

/// The Telegram message id inside one of this plugin's inbound ids
/// (`telegram_{chat_id}_{message_id}`), or a bare id.
pub fn parse_message_id(id: &str) -> Option<i64> {
    match id.strip_prefix("telegram_") {
        Some(rest) => rest.rsplit_once('_')?.1.parse().ok(),
        None => id.trim().parse().ok(),
    }
}

/// The ordered updates of a `getUpdates` result, as `(update_id, Update)`.
pub fn extract_updates(result: &Value) -> Vec<(i64, &Value)> {
    result
        .as_array()
        .map(|updates| {
            updates
                .iter()
                .filter_map(|update| {
                    update
                        .get("update_id")
                        .and_then(Value::as_i64)
                        .map(|id| (id, update))
                })
                .collect()
        })
        .unwrap_or_default()
}

// ── The queue between Telegram and the host ──────────────────────────────────

struct AlbumMember {
    message_id: i64,
    reply_to_bot: bool,
    marker: Option<String>,
    caption: Option<String>,
    media: Vec<MediaRef>,
}

struct Album {
    key: String,
    chat_id: i64,
    /// The first member seen; its sender, target and time stand for the album.
    first: Inbound,
    context: Context,
    members: Vec<AlbumMember>,
    addressed: bool,
    last_member_ms: u64,
    /// Polls completed since the last member arrived.
    polls_since: u32,
}

impl Album {
    fn admitted(&self) -> bool {
        let anchor = self
            .members
            .iter()
            .filter(|m| !m.media.is_empty())
            .min_by_key(|m| m.message_id);
        anchor.is_some_and(|first| {
            self.addressed
                || (first.reply_to_bot && self.members.iter().any(|m| m.caption.is_some()))
        })
    }
}

/// How much of the update stream a completed request could show.
#[derive(Clone, Copy)]
pub enum UpdatePage {
    Partial,
    Full { first_id: Option<i64> },
    ReducedFull,
}

/// Messages waiting for the host, and albums still gathering their members.
#[derive(Default)]
pub struct Inbox {
    ready: VecDeque<Inbound>,
    albums: Vec<Album>,
    /// Later messages in a chat whose earlier album is still gathering.
    held: Vec<(i64, Inbound)>,
}

impl Inbox {
    pub fn is_empty(&self) -> bool {
        self.ready.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ready.len()
    }

    /// Whether an album is still gathering.
    pub fn gathering(&self) -> bool {
        !self.albums.is_empty()
    }

    pub fn next_album_check(&self) -> Option<u64> {
        self.albums
            .iter()
            .map(|album| album.last_member_ms.saturating_add(ALBUM_SETTLE_MS))
            .min()
    }

    /// Take in one message. A message outside an album is ready at once; an
    /// album member waits with the rest of its album.
    pub fn accept(&mut self, message: Message, now_ms: u64) {
        let Some(group) = message.album else {
            if self
                .albums
                .iter()
                .any(|album| album.chat_id == message.chat_id)
            {
                self.held.push((message.chat_id, message.inbound));
            } else {
                self.ready.push_back(message.inbound);
            }
            return;
        };
        // Members of one album share the chat, the topic and the sender.
        let key = format!(
            "{}|{}|{group}",
            message.inbound.reply_target, message.inbound.sender
        );
        let member = AlbumMember {
            message_id: message.message_id,
            reply_to_bot: message.reply_to_bot,
            marker: message.marker,
            caption: message.caption,
            media: message.inbound.media.clone(),
        };
        if let Some(album) = self.albums.iter_mut().find(|album| album.key == key) {
            album.first.update_ids.extend(message.inbound.update_ids);
            album.addressed |= message.addressed;
            if album
                .members
                .iter()
                .all(|known| known.message_id != member.message_id)
            {
                album.members.push(member);
                album.last_member_ms = now_ms;
                album.polls_since = 0;
            }
            return;
        }
        self.albums.push(Album {
            key,
            chat_id: message.chat_id,
            first: message.inbound,
            context: message.context,
            members: vec![member],
            addressed: message.addressed,
            last_member_ms: now_ms,
            polls_since: 0,
        });
    }

    /// Note a completed poll and move settled albums to the ready queue.
    pub fn settle(&mut self, now_ms: u64, page: UpdatePage) -> Vec<i64> {
        let mut skipped = Vec::new();
        let mut index = 0;
        while index < self.albums.len() {
            let album = &mut self.albums[index];
            album.polls_since = album.polls_since.saturating_add(1);
            let quiet_ms = now_ms.saturating_sub(album.last_member_ms);
            let quiet = album.polls_since >= 2 && quiet_ms >= ALBUM_SETTLE_MS;
            let settled = match page {
                UpdatePage::Partial => quiet,
                UpdatePage::Full { first_id } => {
                    quiet && first_id.is_none_or(|first| first >= album.first.update_ids[0])
                }
                // Even a page starting at this album may end inside it, and
                // the first pages after an outage are the smallest.
                UpdatePage::ReducedFull => {
                    album.polls_since >= REDUCED_PAGE_ALBUM_POLLS
                        && quiet_ms >= REDUCED_PAGE_ALBUM_WAIT_MS
                }
            };
            if settled {
                let album = self.albums.remove(index);
                if album.admitted() {
                    self.held.push((album.chat_id, finish_album(album)));
                } else {
                    skipped.extend(album.first.update_ids);
                }
            } else {
                index += 1;
            }
        }
        self.held.sort_by_key(|(_, inbound)| inbound.update_ids[0]);
        for (chat, inbound) in std::mem::take(&mut self.held) {
            if self.albums.iter().any(|album| {
                album.chat_id == chat && album.first.update_ids[0] < inbound.update_ids[0]
            }) {
                self.held.push((chat, inbound));
            } else {
                self.ready.push_back(inbound);
            }
        }
        skipped
    }

    /// No more members can arrive for an old album. Keep deliverable work,
    /// but its IDs no longer identify updates that the host can confirm.
    pub fn restart_sequence(&mut self) {
        for album in self.albums.drain(..) {
            if album.admitted() {
                self.held.push((album.chat_id, finish_album(album)));
            }
        }
        self.held.sort_by_key(|(_, inbound)| inbound.update_ids[0]);
        self.ready.extend(self.held.drain(..).map(|(_, msg)| msg));
        for inbound in &mut self.ready {
            inbound.update_ids.clear();
        }
    }

    /// The next message for the host.
    pub fn front_mut(&mut self) -> Option<&mut Inbound> {
        self.ready.front_mut()
    }

    pub fn pop(&mut self) -> Option<Inbound> {
        self.ready.pop_front()
    }
}

/// One message for a whole album: the members' media lines in message order,
/// then each distinct caption, under the id of the lowest message.
fn finish_album(mut album: Album) -> Inbound {
    album.members.sort_by_key(|member| member.message_id);
    let mut inbound = album.first;
    if let Some(lowest) = album.members.first() {
        inbound.id = message_key(album.chat_id, lowest.message_id);
    }
    let mut lines = Vec::new();
    let mut captions: Vec<String> = Vec::new();
    let mut media = Vec::new();
    for member in album.members {
        lines.extend(member.marker);
        if let Some(caption) = member.caption {
            if !captions.contains(&caption) {
                captions.push(caption);
            }
        }
        media.extend(member.media);
    }
    lines.extend(captions);
    inbound.content = album.context.apply(lines.join("\n\n"));
    inbound.media = media;
    inbound
}
