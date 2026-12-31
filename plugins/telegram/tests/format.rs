//! Host tests for reply formatting: Markdown to Telegram HTML, splitting at
//! the message limit, and attachment markers.

use telegram::format::{
    escape_html, mark_chunk, markdown_to_html, parse_attachment_markers, parse_url_only_attachment,
    split_message, table_spans, truncate_utf16, FileKind, UrlAttachment,
};
use telegram::telegram::MAX_MESSAGE_CHARS;

fn chars(text: &str) -> usize {
    text.chars().count()
}

#[test]
fn inline_markdown_becomes_telegram_html() {
    assert_eq!(
        markdown_to_html("**bold** and __also bold__"),
        "<b>bold</b> and <b>also bold</b>"
    );
    assert_eq!(
        markdown_to_html("an *italic* word"),
        "an <i>italic</i> word"
    );
    assert_eq!(
        markdown_to_html("run `ls -la` now"),
        "run <code>ls -la</code> now"
    );
    assert_eq!(markdown_to_html("~~gone~~"), "<s>gone</s>");
    assert_eq!(
        markdown_to_html("see [the docs](https://example.com/a?b=1&c=2)"),
        "see <a href=\"https://example.com/a?b=1&amp;c=2\">the docs</a>"
    );
    // Only http and https links are links.
    assert_eq!(
        markdown_to_html("[x](javascript:alert(1))"),
        "[x](javascript:alert(1))"
    );
    assert_eq!(markdown_to_html("## Status"), "<b>Status</b>");
    assert_eq!(markdown_to_html("#hashtag stays"), "#hashtag stays");
}

#[test]
fn everything_else_is_escaped() {
    assert_eq!(
        markdown_to_html("a < b && c > \"d\""),
        "a &lt; b &amp;&amp; c &gt; &quot;d&quot;"
    );
    assert_eq!(markdown_to_html("`<tag>`"), "<code>&lt;tag&gt;</code>");
    assert_eq!(escape_html("it's"), "it&#39;s");
    // An unclosed mark is literal text.
    assert_eq!(markdown_to_html("2 * 3 = 6"), "2 * 3 = 6");
    assert_eq!(markdown_to_html("snake_case_name"), "snake_case_name");
}

#[test]
fn a_fenced_block_becomes_pre_code_with_its_content_escaped() {
    let html = markdown_to_html("before\n```rust\nlet x = a < b;\n```\nafter **bold**");
    assert_eq!(
        html,
        "before\n<pre><code>let x = a &lt; b;</code></pre>\nafter <b>bold</b>"
    );
    // An unterminated fence is still closed.
    assert_eq!(
        markdown_to_html("```\ncode"),
        "<pre><code>code</code></pre>"
    );
}

#[test]
fn a_table_is_shown_as_preformatted_text() {
    let table = "| a | b |\n|---|---|\n| 1 | 2 |";
    assert_eq!(table_spans(table), vec![0..table.len()]);
    assert_eq!(
        markdown_to_html(&format!("Totals:\n{table}\ndone")),
        "Totals:\n<pre><code>| a | b |\n|---|---|\n| 1 | 2 |</code></pre>\ndone"
    );
    // A row of pipes with no separator under it is not a table.
    assert!(table_spans("a | b\nc | d").is_empty());
    // A table inside a fence is already code.
    assert!(table_spans("```\n| a |\n|---|\n```").is_empty());
}

#[test]
fn text_at_the_limit_is_one_message() {
    let text = "x".repeat(MAX_MESSAGE_CHARS);
    assert_eq!(split_message(&text), vec![text.clone()]);
    assert_eq!(mark_chunk(&text, 0, 1), text);
}

#[test]
fn long_text_is_split_with_room_for_the_continuation_markers() {
    let line = format!("{}\n", "word ".repeat(15).trim_end());
    let text = line.repeat(200);
    let chunks = split_message(&text);
    assert!(chunks.len() > 1);
    assert_eq!(chunks.concat(), text, "nothing is lost or repeated");
    for (index, chunk) in chunks.iter().enumerate() {
        let marked = mark_chunk(chunk, index, chunks.len());
        assert!(chars(&marked) <= MAX_MESSAGE_CHARS, "part {index} fits");
        assert_eq!(marked.starts_with("(continued)\n\n"), index > 0);
        assert_eq!(
            marked.ends_with("\n\n(continues...)"),
            index + 1 < chunks.len()
        );
    }
    // Parts end on a line break when one is near.
    assert!(chunks[0].ends_with('\n'));
}

#[test]
fn a_long_unbroken_run_is_split_at_the_limit() {
    let text = "é".repeat(MAX_MESSAGE_CHARS + 500);
    let chunks = split_message(&text);
    assert_eq!(chunks.len(), 2);
    assert_eq!(chunks.concat(), text);
    assert!(chars(&mark_chunk(&chunks[0], 0, 2)) <= MAX_MESSAGE_CHARS);
}

#[test]
fn a_split_inside_a_code_block_closes_and_reopens_the_fence() {
    let code_line = "let value = compute(input);\n";
    let text = format!(
        "Here is the code:\n```rust\n{}```\nend",
        code_line.repeat(250)
    );
    let chunks = split_message(&text);
    assert!(chunks.len() > 1);
    assert!(
        chunks[0].ends_with("```"),
        "the first part closes its fence"
    );
    assert!(chunks[1].starts_with("```\n"), "the next part reopens it");
    for (index, chunk) in chunks.iter().enumerate() {
        assert!(chars(&mark_chunk(chunk, index, chunks.len())) <= MAX_MESSAGE_CHARS);
        // Every part is balanced, so each renders as code on its own.
        assert_eq!(chunk.matches("```").count() % 2, 0, "part {index}");
    }
}

#[test]
fn a_table_is_not_broken_inside_a_row_and_repeats_its_header() {
    let header = "| name | value |\n|------|-------|\n";
    let rows: String = (0..400)
        .map(|n| format!("| item number {n} | {n} |\n"))
        .collect();
    let text = format!("Intro\n\n{header}{rows}\nOutro");
    let chunks = split_message(&text);
    assert!(chunks.len() > 1);
    for (index, chunk) in chunks.iter().enumerate() {
        assert!(chars(&mark_chunk(chunk, index, chunks.len())) <= MAX_MESSAGE_CHARS);
    }
    let with_rows: Vec<&String> = chunks
        .iter()
        .filter(|chunk| chunk.contains("| item number"))
        .collect();
    assert!(with_rows.len() > 1);
    for chunk in &with_rows {
        assert!(chunk.contains(header), "each table part carries the header");
        for line in chunk.lines().filter(|line| line.starts_with("| item")) {
            assert!(line.ends_with('|'), "no row is cut: {line}");
        }
    }
    let delivered = chunks.concat();
    for n in [0, 199, 399] {
        assert!(delivered.contains(&format!("| item number {n} | {n} |")));
    }
}

#[test]
fn markers_are_kept_off_a_part_they_would_push_over_the_limit() {
    let chunk = "y".repeat(MAX_MESSAGE_CHARS);
    assert_eq!(mark_chunk(&chunk, 0, 2), chunk);
    assert_eq!(
        mark_chunk("short", 1, 3),
        "(continued)\n\nshort\n\n(continues...)"
    );
    assert_eq!(mark_chunk("short", 2, 3), "(continued)\n\nshort");
}

#[test]
fn truncation_stops_on_a_character_boundary() {
    assert_eq!(truncate_utf16("h🦀llo", 2), "h");
    assert_eq!(truncate_utf16("h🦀llo", 3), "h🦀");
    assert_eq!(truncate_utf16("abc", 10), "abc");
}

#[test]
fn url_markers_are_taken_out_of_the_text() {
    let (text, files) = parse_attachment_markers(
        "Here you go [IMAGE:https://example.com/cat.png] and [document: https://example.com/r.pdf ]",
    );
    assert_eq!(text, "Here you go  and");
    assert_eq!(
        files,
        vec![
            UrlAttachment {
                kind: FileKind::Image,
                url: "https://example.com/cat.png".into()
            },
            UrlAttachment {
                kind: FileKind::Document,
                url: "https://example.com/r.pdf".into()
            },
        ]
    );
}

#[test]
fn a_marker_this_plugin_cannot_send_stays_in_the_text() {
    // No filesystem: a path is not a file the plugin can read.
    let path = "Saved it. [IMAGE:/workspace/out/chart.png]";
    assert_eq!(parse_attachment_markers(path), (path.to_string(), vec![]));
    let unknown = "see [NOTE:https://example.com] and [1]";
    assert_eq!(
        parse_attachment_markers(unknown),
        (unknown.to_string(), vec![])
    );
    let unclosed = "broken [IMAGE:https://example.com/a.png";
    assert_eq!(
        parse_attachment_markers(unclosed),
        (unclosed.to_string(), vec![])
    );
    // Text around a real marker keeps its other brackets.
    let (text, files) = parse_attachment_markers("[1] ref [VIDEO:https://example.com/v.mp4]");
    assert_eq!(text, "[1] ref");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].kind.method(), "sendVideo");
}

#[test]
fn a_reply_that_is_only_a_file_url_is_sent_as_the_file() {
    assert_eq!(
        parse_url_only_attachment(" `https://example.com/a/song.mp3?sig=1` "),
        Some(UrlAttachment {
            kind: FileKind::Audio,
            url: "https://example.com/a/song.mp3?sig=1".into()
        })
    );
    assert_eq!(parse_url_only_attachment("https://example.com/page"), None);
    assert_eq!(
        parse_url_only_attachment("see https://example.com/a.png"),
        None
    );
    assert_eq!(parse_url_only_attachment("/tmp/a.png"), None);
}

#[test]
fn a_file_kind_picks_the_bot_api_method_and_field() {
    let cases = [
        (
            FileKind::from_mime(Some("image/png"), "x"),
            "sendPhoto",
            "photo",
            "Image",
        ),
        (
            FileKind::from_mime(Some("image/svg+xml"), "x.svg"),
            "sendDocument",
            "document",
            "Document",
        ),
        (
            FileKind::from_mime(Some("video/mp4"), "x"),
            "sendVideo",
            "video",
            "Video",
        ),
        (
            FileKind::from_mime(Some("audio/ogg"), "x"),
            "sendVoice",
            "voice",
            "Voice",
        ),
        (
            FileKind::from_mime(Some("audio/mpeg"), "x"),
            "sendAudio",
            "audio",
            "Audio",
        ),
        (
            FileKind::from_mime(None, "notes.pdf"),
            "sendDocument",
            "document",
            "Document",
        ),
        (
            FileKind::from_mime(None, "pic.JPG"),
            "sendPhoto",
            "photo",
            "Image",
        ),
        (
            FileKind::from_mime(None, "unknown.bin"),
            "sendDocument",
            "document",
            "Document",
        ),
    ];
    for (kind, method, field, label) in cases {
        assert_eq!(
            (kind.method(), kind.field(), kind.label()),
            (method, field, label)
        );
    }
    assert_eq!(
        FileKind::from_target("https://x.test/a.opus#t=1"),
        Some(FileKind::Voice)
    );
    assert_eq!(FileKind::from_target("https://x.test/noext"), None);
}
