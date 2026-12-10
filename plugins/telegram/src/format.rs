//! Reply text for Telegram: Markdown to Telegram HTML, splitting at the
//! message limit, and the `[KIND:url]` attachment markers.
//!
//! These follow ZeroClaw's built-in Telegram channel so a reply reads the
//! same through either: the same conversion, the same `(continued)` markers,
//! code fences closed and reopened across a split, and tables kept whole or
//! continued under a repeated header.

use std::fmt::Write as _;

use crate::telegram::MAX_MESSAGE_CHARS;

const CONTINUED_PREFIX: &str = "(continued)\n\n";
const CONTINUES_SUFFIX: &str = "\n\n(continues...)";
const FENCE_REOPEN: &str = "```\n";
const FENCE_CLOSE: &str = "```";

// ── HTML ─────────────────────────────────────────────────────────────────────

/// Escape text for Telegram's HTML parse mode.
pub fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Convert the Markdown an agent writes to Telegram HTML.
///
/// Line based, not a full Markdown parser: headers become bold, `**x**` and
/// `__x__` bold, `*x*` italic, `` `x` `` code, `[text](http…)` a link,
/// `~~x~~` strikethrough, fenced blocks `<pre><code>`, and every table a
/// fenced block. Inline marks close on their own line. Everything else is
/// escaped.
pub fn markdown_to_html(text: &str) -> String {
    let text = wrap_tables(text);
    let mut lines: Vec<String> = Vec::new();
    let mut in_fence = false;

    for line in text.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            lines.push(trimmed.to_string());
            continue;
        }
        if in_fence {
            lines.push(escape_html(line));
            continue;
        }
        let stripped = line.trim_start_matches('#');
        if line.starts_with('#') && stripped.starts_with(' ') {
            lines.push(format!("<b>{}</b>", escape_html(stripped.trim())));
            continue;
        }
        lines.push(inline_to_html(line));
    }

    let joined = lines.join("\n");
    let mut out = String::with_capacity(joined.len());
    let mut in_code = false;
    let mut code = String::new();
    for line in joined.split('\n') {
        if line.trim().starts_with("```") {
            if in_code {
                let _ = writeln!(
                    out,
                    "<pre><code>{}</code></pre>",
                    code.trim_end_matches('\n')
                );
                code.clear();
            }
            in_code = !in_code;
        } else if in_code {
            code.push_str(line);
            code.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if in_code && !code.is_empty() {
        let _ = writeln!(out, "<pre><code>{}</code></pre>", code.trim_end());
    }
    out.trim_end_matches('\n').to_string()
}

fn inline_to_html(line: &str) -> String {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        let pair = |a: u8| i + 1 < len && bytes[i] == a && bytes[i + 1] == a;
        if pair(b'*') {
            if let Some(end) = line[i + 2..].find("**") {
                let _ = write!(out, "<b>{}</b>", escape_html(&line[i + 2..i + 2 + end]));
                i += 4 + end;
                continue;
            }
        }
        if pair(b'_') {
            if let Some(end) = line[i + 2..].find("__") {
                let _ = write!(out, "<b>{}</b>", escape_html(&line[i + 2..i + 2 + end]));
                i += 4 + end;
                continue;
            }
        }
        if bytes[i] == b'*' && (i == 0 || bytes[i - 1] != b'*') {
            if let Some(end) = line[i + 1..].find('*').filter(|end| *end > 0) {
                let _ = write!(out, "<i>{}</i>", escape_html(&line[i + 1..i + 1 + end]));
                i += 2 + end;
                continue;
            }
        }
        if bytes[i] == b'`' && (i == 0 || bytes[i - 1] != b'`') {
            if let Some(end) = line[i + 1..].find('`') {
                let _ = write!(
                    out,
                    "<code>{}</code>",
                    escape_html(&line[i + 1..i + 1 + end])
                );
                i += 2 + end;
                continue;
            }
        }
        if bytes[i] == b'[' {
            if let Some(link) = markdown_link(line, i) {
                let _ = write!(
                    out,
                    "<a href=\"{}\">{}</a>",
                    escape_html(link.url),
                    escape_html(link.text)
                );
                i = link.end;
                continue;
            }
        }
        if pair(b'~') {
            if let Some(end) = line[i + 2..].find("~~") {
                let _ = write!(out, "<s>{}</s>", escape_html(&line[i + 2..i + 2 + end]));
                i += 4 + end;
                continue;
            }
        }
        let Some(ch) = line[i..].chars().next() else {
            break;
        };
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    out
}

struct Link<'a> {
    text: &'a str,
    url: &'a str,
    /// Byte index just past the closing parenthesis.
    end: usize,
}

/// `[text](url)` starting at `open`, when `url` is an http or https URL.
fn markdown_link(line: &str, open: usize) -> Option<Link<'_>> {
    let close = open + 1 + line[open + 1..].find(']')?;
    let paren = close + 1;
    if line.as_bytes().get(paren) != Some(&b'(') {
        return None;
    }
    let url_end = paren + 1 + line[paren + 1..].find(')')?;
    let url = &line[paren + 1..url_end];
    if !is_http_url(url) {
        return None;
    }
    Some(Link {
        text: &line[open + 1..close],
        url,
        end: url_end + 1,
    })
}

// ── Tables ───────────────────────────────────────────────────────────────────

fn is_fence_delimiter(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("```") || trimmed.starts_with("~~~")
}

fn table_cells(line: &str) -> Option<Vec<&str>> {
    let trimmed = line.trim();
    if !trimmed.contains('|') {
        return None;
    }
    let body = trimmed.strip_prefix('|').unwrap_or(trimmed);
    let body = body.strip_suffix('|').unwrap_or(body);
    Some(body.split('|').collect())
}

fn is_separator_cell(cell: &str) -> bool {
    let core = cell.trim().trim_matches(':');
    core.len() >= 3 && core.chars().all(|ch| ch == '-')
}

fn is_separator_row(line: &str) -> bool {
    table_cells(line).is_some_and(|cells| cells.iter().all(|cell| is_separator_cell(cell)))
}

fn looks_like_table_row(line: &str) -> bool {
    let trimmed = line.trim();
    !trimmed.is_empty() && trimmed.contains('|') && !is_separator_row(trimmed)
}

/// `(start, end, line without its newline)` for each line of `text`.
fn lines_with_offsets(text: &str) -> Vec<(usize, usize, &str)> {
    let mut offset = 0;
    text.split_inclusive('\n')
        .map(|line| {
            let start = offset;
            offset += line.len();
            (start, offset, line.trim_end_matches(['\r', '\n']))
        })
        .collect()
}

/// Byte ranges of the Markdown tables in `text` that are not inside a fence:
/// a row with `|`, a separator row under it, and the rows that follow.
pub fn table_spans(text: &str) -> Vec<std::ops::Range<usize>> {
    let lines = lines_with_offsets(text);
    let mut spans = Vec::new();
    let mut in_fence = false;
    let mut index = 0;
    while index < lines.len() {
        let (start, _, content) = lines[index];
        if is_fence_delimiter(content) {
            in_fence = !in_fence;
            index += 1;
            continue;
        }
        let is_table = !in_fence
            && index + 1 < lines.len()
            && looks_like_table_row(content)
            && is_separator_row(lines[index + 1].2);
        if !is_table {
            index += 1;
            continue;
        }
        let mut end = lines[index + 1].1;
        let mut next = index + 2;
        while next < lines.len() {
            let row = lines[next].2;
            if is_fence_delimiter(row) || !looks_like_table_row(row) {
                break;
            }
            end = lines[next].1;
            next += 1;
        }
        spans.push(start..end);
        index = next;
    }
    spans
}

/// Put every table in a code fence, so Telegram shows it in a fixed-width
/// font with its columns aligned.
fn wrap_tables(text: &str) -> String {
    let spans = table_spans(text);
    if spans.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len() + spans.len() * 8);
    let mut cursor = 0;
    for span in spans {
        out.push_str(&text[cursor..span.start]);
        let raw = &text[span.clone()];
        let body = raw.trim_end_matches(['\n', '\r']);
        out.push_str(FENCE_REOPEN);
        out.push_str(body);
        out.push('\n');
        out.push_str(FENCE_CLOSE);
        out.push_str(&raw[body.len()..]);
        cursor = span.end;
    }
    out.push_str(&text[cursor..]);
    out
}

// ── Splitting ────────────────────────────────────────────────────────────────

fn chars(text: &str) -> usize {
    text.chars().count()
}

fn byte_index_after_chars(text: &str, count: usize) -> usize {
    text.char_indices()
        .nth(count)
        .map_or(text.len(), |(index, _)| index)
}

/// Whether the text is inside a code fence after `text`, given whether it was
/// inside one before.
fn in_fence_after(text: &str, mut in_fence: bool) -> bool {
    for line in text.split('\n') {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        }
    }
    in_fence
}

fn marker_len(has_previous: bool, has_next: bool) -> usize {
    let prefix = if has_previous {
        chars(CONTINUED_PREFIX)
    } else {
        0
    };
    let suffix = if has_next { chars(CONTINUES_SUFFIX) } else { 0 };
    prefix + suffix
}

/// The length a raw piece has once its fence is reopened and closed.
fn body_len(raw: &str, starts_in_fence: bool, has_next: bool) -> usize {
    let reopen = if starts_in_fence {
        chars(FENCE_REOPEN)
    } else {
        0
    };
    let close = if has_next && in_fence_after(raw, starts_in_fence) {
        chars(FENCE_CLOSE) + usize::from(!raw.ends_with('\n'))
    } else {
        0
    };
    reopen + chars(raw) + close
}

fn send_len(raw: &str, starts_in_fence: bool, has_previous: bool, has_next: bool) -> usize {
    marker_len(has_previous, has_next) + body_len(raw, starts_in_fence, has_next)
}

/// A raw piece with its fence reopened at the top and closed at the bottom
/// when the split falls inside a code block.
fn build_chunk(raw: &str, starts_in_fence: bool, has_next: bool) -> String {
    let mut chunk = String::with_capacity(raw.len() + 8);
    if starts_in_fence {
        chunk.push_str(FENCE_REOPEN);
    }
    chunk.push_str(raw);
    if has_next && in_fence_after(raw, starts_in_fence) {
        if !chunk.ends_with('\n') {
            chunk.push('\n');
        }
        chunk.push_str(FENCE_CLOSE);
    }
    chunk
}

/// The most characters a piece that has a successor can take.
fn max_nonfinal_chars(remaining: &str, starts_in_fence: bool, has_previous: bool) -> usize {
    let reopen = if starts_in_fence {
        chars(FENCE_REOPEN)
    } else {
        0
    };
    let upper = chars(remaining)
        .saturating_sub(1)
        .min(MAX_MESSAGE_CHARS.saturating_sub(marker_len(has_previous, true) + reopen));
    (1..=upper)
        .rev()
        .find(|take| {
            let end = byte_index_after_chars(remaining, *take);
            send_len(&remaining[..end], starts_in_fence, has_previous, true) <= MAX_MESSAGE_CHARS
        })
        .unwrap_or(1)
}

/// Where to end a piece: after the last newline in the second half of the
/// window, else after the last space, else at the hard limit.
fn preferred_split_end(
    remaining: &str,
    hard_split: usize,
    max_take: usize,
    starts_in_fence: bool,
    has_previous: bool,
) -> usize {
    let window = &remaining[..hard_split];
    let fits = |end: usize| {
        end > 0
            && end < remaining.len()
            && send_len(&remaining[..end], starts_in_fence, has_previous, true) <= MAX_MESSAGE_CHARS
    };
    if let Some(position) = window.rfind('\n') {
        if chars(&window[..position]) >= max_take / 2 && fits(position + 1) {
            return position + 1;
        }
    }
    if let Some(position) = window.rfind(' ') {
        if fits(position + 1) {
            return position + 1;
        }
    }
    hard_split
}

/// Split text with no tables into pieces that fit one message each, leaving
/// room for the continuation markers.
fn split_plain(message: &str) -> Vec<String> {
    if chars(message) <= MAX_MESSAGE_CHARS {
        return vec![message.to_string()];
    }
    let mut chunks = Vec::new();
    let mut remaining = message;
    let mut in_fence = false;
    while !remaining.is_empty() {
        let has_previous = !chunks.is_empty();
        if send_len(remaining, in_fence, has_previous, false) <= MAX_MESSAGE_CHARS {
            chunks.push(build_chunk(remaining, in_fence, false));
            break;
        }
        let max_take = max_nonfinal_chars(remaining, in_fence, has_previous);
        let hard_split = byte_index_after_chars(remaining, max_take);
        let end = preferred_split_end(remaining, hard_split, max_take, in_fence, has_previous);
        let raw = &remaining[..end];
        chunks.push(build_chunk(raw, in_fence, true));
        in_fence = in_fence_after(raw, in_fence);
        remaining = &remaining[end..];
    }
    chunks
}

/// Split at `limit`, preferring a newline in the second half of the window.
fn split_for_limit(text: &str, limit: usize) -> Vec<String> {
    let limit = limit.max(1);
    let mut chunks = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        if chars(rest) <= limit {
            chunks.push(rest.to_string());
            break;
        }
        let hard = byte_index_after_chars(rest, limit);
        let end = rest[..hard]
            .rfind('\n')
            .filter(|position| chars(&rest[..*position]) >= limit / 2)
            .map_or(hard, |position| position + 1);
        chunks.push(rest[..end].to_string());
        rest = &rest[end..];
    }
    chunks
}

/// The header row, separator row and data rows of a table.
fn table_header_and_rows(table: &str) -> Option<(&str, &str, Vec<&str>)> {
    let lines: Vec<&str> = table
        .split_inclusive('\n')
        .map(|line| line.trim_end_matches(['\r', '\n']))
        .filter(|line| !line.is_empty())
        .collect();
    if lines.len() < 2 || !looks_like_table_row(lines[0]) || !is_separator_row(lines[1]) {
        return None;
    }
    Some((lines[0], lines[1], lines[2..].to_vec()))
}

/// Keep a table whole when it fits in `limit`. Otherwise break it between
/// rows and repeat the header and separator on each continuation. A single
/// row that still does not fit is split as plain text.
fn split_table(table: &str, limit: usize) -> Vec<String> {
    let limit = limit.max(1);
    if chars(table) <= limit {
        return vec![table.to_string()];
    }
    let Some((header, separator, rows)) = table_header_and_rows(table) else {
        return split_for_limit(table, limit);
    };
    let prefix = format!("{header}\n{separator}\n");
    if chars(&prefix) >= limit {
        return split_for_limit(table, limit);
    }
    let mut chunks = Vec::new();
    let mut current = prefix.clone();
    let mut has_row = false;
    for row in rows {
        let row_line = format!("{row}\n");
        if has_row && chars(&current) + chars(&row_line) > limit {
            chunks.push(std::mem::replace(&mut current, prefix.clone()));
            has_row = false;
        }
        if chars(&current) + chars(&row_line) <= limit {
            current.push_str(&row_line);
            has_row = true;
            continue;
        }
        let oversized = format!("{current}{row_line}");
        chunks.extend(split_for_limit(&oversized, limit));
        current = prefix.clone();
    }
    if has_row || chunks.is_empty() {
        chunks.push(current);
    }
    chunks
}

/// Append `part` to the last chunk when both fit one message and the last
/// chunk does not end inside a code block; otherwise start a new chunk.
fn append_piece(chunks: &mut Vec<String>, part: String, limit: usize) {
    if let Some(last) = chunks.last_mut() {
        if !last.is_empty() && !in_fence_after(last, false) && chars(last) + chars(&part) <= limit {
            last.push_str(&part);
            return;
        }
    }
    chunks.push(part);
}

/// Split a reply into the pieces sent as separate messages. Text at or under
/// the limit is one piece. A Markdown table is never broken inside a row.
pub fn split_message(message: &str) -> Vec<String> {
    let spans = table_spans(message);
    if spans.is_empty() {
        return split_plain(message);
    }
    let limit = MAX_MESSAGE_CHARS
        .saturating_sub(marker_len(true, true))
        .max(1);
    let mut chunks: Vec<String> = Vec::new();
    let mut cursor = 0;
    let add_text = |chunks: &mut Vec<String>, text: &str| {
        if text.is_empty() {
            return;
        }
        let mut parts = split_plain(text).into_iter();
        if let Some(first) = parts.next() {
            append_piece(chunks, first, limit);
        }
        chunks.extend(parts);
    };
    for span in spans {
        add_text(&mut chunks, &message[cursor..span.start]);
        for part in split_table(&message[span.clone()], limit) {
            append_piece(&mut chunks, part, limit);
        }
        cursor = span.end;
    }
    add_text(&mut chunks, &message[cursor..]);
    if chunks.is_empty() {
        chunks.push(String::new());
    }
    chunks
}

/// Mark piece `index` of `total` so a reader knows the reply goes on. The
/// piece is returned unmarked when the markers would push it over the limit.
pub fn mark_chunk(chunk: &str, index: usize, total: usize) -> String {
    if total <= 1 {
        return chunk.to_string();
    }
    let marked = if index == 0 {
        format!("{chunk}{CONTINUES_SUFFIX}")
    } else if index == total - 1 {
        format!("{CONTINUED_PREFIX}{chunk}")
    } else {
        format!("{CONTINUED_PREFIX}{chunk}{CONTINUES_SUFFIX}")
    };
    if chars(&marked) > MAX_MESSAGE_CHARS {
        chunk.to_string()
    } else {
        marked
    }
}

/// Cut `text` to at most `max_bytes`, on a character boundary.
pub fn truncate_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

// ── Attachment markers ───────────────────────────────────────────────────────

/// What Telegram shows a file as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Image,
    Document,
    Video,
    Audio,
    Voice,
}

impl FileKind {
    fn from_marker(marker: &str) -> Option<Self> {
        match marker.trim().to_ascii_uppercase().as_str() {
            "IMAGE" | "PHOTO" => Some(Self::Image),
            "DOCUMENT" | "FILE" => Some(Self::Document),
            "VIDEO" => Some(Self::Video),
            "AUDIO" => Some(Self::Audio),
            "VOICE" => Some(Self::Voice),
            _ => None,
        }
    }

    /// The kind a file name or URL suggests by its extension.
    pub fn from_target(target: &str) -> Option<Self> {
        let path = target.split(['?', '#']).next().unwrap_or(target);
        let name = path.rsplit('/').next().unwrap_or(path);
        let (_, extension) = name.rsplit_once('.')?;
        match extension.to_ascii_lowercase().as_str() {
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" => Some(Self::Image),
            "mp4" | "mov" | "mkv" | "avi" | "webm" => Some(Self::Video),
            "mp3" | "m4a" | "wav" | "flac" => Some(Self::Audio),
            "ogg" | "oga" | "opus" => Some(Self::Voice),
            "pdf" | "txt" | "md" | "csv" | "json" | "zip" | "tar" | "gz" | "doc" | "docx"
            | "xls" | "xlsx" | "ppt" | "pptx" => Some(Self::Document),
            _ => None,
        }
    }

    /// The kind for a file the host hands over, from its MIME type first.
    pub fn from_mime(mime: Option<&str>, file_name: &str) -> Self {
        let mime = mime.unwrap_or_default().to_ascii_lowercase();
        if mime.starts_with("image/") && mime != "image/svg+xml" {
            Self::Image
        } else if mime.starts_with("video/") {
            Self::Video
        } else if mime == "audio/ogg" || mime == "audio/opus" {
            Self::Voice
        } else if mime.starts_with("audio/") {
            Self::Audio
        } else if mime.is_empty() {
            Self::from_target(file_name).unwrap_or(Self::Document)
        } else {
            Self::Document
        }
    }

    /// The Bot API method that sends this kind.
    pub fn method(self) -> &'static str {
        match self {
            Self::Image => "sendPhoto",
            Self::Document => "sendDocument",
            Self::Video => "sendVideo",
            Self::Audio => "sendAudio",
            Self::Voice => "sendVoice",
        }
    }

    /// The request field that carries the file.
    pub fn field(self) -> &'static str {
        match self {
            Self::Image => "photo",
            Self::Document => "document",
            Self::Video => "video",
            Self::Audio => "audio",
            Self::Voice => "voice",
        }
    }

    /// The label of the text link sent when Telegram cannot fetch the file.
    pub fn label(self) -> &'static str {
        match self {
            Self::Image => "Image",
            Self::Document => "Document",
            Self::Video => "Video",
            Self::Audio => "Audio",
            Self::Voice => "Voice",
        }
    }
}

/// A file named by a marker in a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlAttachment {
    pub kind: FileKind,
    pub url: String,
}

pub fn is_http_url(target: &str) -> bool {
    target.starts_with("http://") || target.starts_with("https://")
}

/// The index of the `]` that closes a bracket opened just before `text`.
fn matching_close(text: &str) -> Option<usize> {
    let mut depth = 1usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Take the `[KIND:url]` markers out of a reply. Returns the remaining text
/// and the files, in order.
///
/// `KIND` is `IMAGE`, `PHOTO`, `DOCUMENT`, `FILE`, `VIDEO`, `AUDIO` or
/// `VOICE`. Only an http or https target is a file this plugin can send: it
/// has no filesystem, so a marker that names a path stays in the text as
/// written.
pub fn parse_attachment_markers(message: &str) -> (String, Vec<UrlAttachment>) {
    let mut cleaned = String::with_capacity(message.len());
    let mut attachments = Vec::new();
    let mut cursor = 0;
    while cursor < message.len() {
        let Some(open) = message[cursor..].find('[').map(|offset| cursor + offset) else {
            cleaned.push_str(&message[cursor..]);
            break;
        };
        cleaned.push_str(&message[cursor..open]);
        let Some(close) = matching_close(&message[open + 1..]).map(|offset| open + 1 + offset)
        else {
            cleaned.push_str(&message[open..]);
            break;
        };
        let marker = &message[open + 1..close];
        let parsed = marker.split_once(':').and_then(|(kind, target)| {
            let kind = FileKind::from_marker(kind)?;
            let target = target.trim();
            is_http_url(target).then(|| UrlAttachment {
                kind,
                url: target.to_string(),
            })
        });
        match parsed {
            Some(attachment) => attachments.push(attachment),
            None => cleaned.push_str(&message[open..=close]),
        }
        cursor = close + 1;
    }
    if attachments.is_empty() {
        return (message.to_string(), attachments);
    }
    (cleaned.trim().to_string(), attachments)
}

/// A reply that is nothing but one URL to a file, optionally quoted.
pub fn parse_url_only_attachment(message: &str) -> Option<UrlAttachment> {
    let trimmed = message.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return None;
    }
    let candidate = trimmed.trim_matches(|ch| matches!(ch, '`' | '"' | '\''));
    if candidate.chars().any(char::is_whitespace) || !is_http_url(candidate) {
        return None;
    }
    Some(UrlAttachment {
        kind: FileKind::from_target(candidate)?,
        url: candidate.to_string(),
    })
}
