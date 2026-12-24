//! Host tests for config and inbound mapping: what one Telegram update
//! becomes for the host. Plain `cargo test`, no token, no network, no wasm.

use serde_json::{json, Value};
use telegram::telegram::{
    bot_id_from_token, contains_bot_mention, is_user_allowed, parse_message_id, parse_update,
    split_recipient, BotIdentity, Inbox, Message, Parsed, SenderIdentity, Stranger, StreamMode,
    TelegramConfig, TextStyle, UpdatePage,
};

fn bot() -> BotIdentity {
    BotIdentity {
        id: Some(999),
        username: Some("zc_bot".to_string()),
    }
}

fn private_text(text: &str, user: i64, message_id: i64, username: Option<&str>) -> Value {
    json!({
        "update_id": 100,
        "message": {
            "message_id": message_id,
            "date": 1_700_000_000_u64,
            "chat": { "id": user, "type": "private" },
            "from": { "id": user, "username": username, "is_bot": false, "first_name": "Ana" },
            "text": text,
        }
    })
}

fn group_message(extra: Value) -> Value {
    let mut message = json!({
        "message_id": 7,
        "date": 1_700_000_000_u64,
        "chat": { "id": -1001, "type": "supergroup" },
        "from": { "id": 42, "username": "alice", "is_bot": false },
    });
    if let (Some(target), Some(source)) = (message.as_object_mut(), extra.as_object()) {
        for (key, value) in source {
            target.insert(key.clone(), value.clone());
        }
    }
    json!({ "update_id": 100, "message": message })
}

fn message(update: &Value, cfg: &TelegramConfig) -> Message {
    match parse_update(update, cfg, &bot()) {
        Parsed::Message(message) => *message,
        other => panic!("expected a message, got {other:?}"),
    }
}

#[test]
fn a_text_message_maps_to_the_built_in_channels_fields() {
    let cfg = TelegramConfig::default();
    let parsed = message(&private_text("hello", 555, 7, Some("alice")), &cfg);
    let inbound = parsed.inbound;
    assert_eq!(inbound.id, "telegram_555_7");
    assert_eq!(inbound.sender, "alice");
    assert_eq!(inbound.reply_target, "555");
    assert_eq!(inbound.content, "hello");
    assert_eq!(inbound.timestamp, 1_700_000_000_000);
    assert_eq!(inbound.thread_ts, None);
    assert!(inbound.media.is_empty());
    assert_eq!(parsed.album, None);
}

#[test]
fn the_sender_is_the_username_or_the_id_as_configured() {
    let mut cfg = TelegramConfig::default();
    let without_username = private_text("hi", 42, 1, None);
    assert_eq!(message(&without_username, &cfg).inbound.sender, "42");
    cfg.sender_identity = SenderIdentity::Id;
    let with_username = private_text("hi", 42, 1, Some("alice"));
    assert_eq!(message(&with_username, &cfg).inbound.sender, "42");
}

#[test]
fn only_a_forum_topic_scopes_the_reply_target() {
    let cfg = TelegramConfig::default();
    let topic = group_message(json!({
        "text": "in a topic", "message_thread_id": 12, "is_topic_message": true,
    }));
    let inbound = message(&topic, &cfg).inbound;
    assert_eq!(inbound.reply_target, "-1001:12");
    assert_eq!(inbound.thread_ts.as_deref(), Some("12"));

    // An ordinary reply thread in a supergroup stays in the chat's history.
    let thread = group_message(json!({ "text": "a reply", "message_thread_id": 12 }));
    let inbound = message(&thread, &cfg).inbound;
    assert_eq!(inbound.reply_target, "-1001");
    assert_eq!(inbound.thread_ts, None);
}

#[test]
fn a_reply_is_quoted_and_a_forward_is_attributed() {
    let cfg = TelegramConfig::default();
    let reply = group_message(json!({
        "text": "what about this?",
        "reply_to_message": {
            "message_id": 3,
            "from": { "id": 9, "username": "bob" },
            "text": "line one\nline two",
        },
    }));
    assert_eq!(
        message(&reply, &cfg).inbound.content,
        "> @bob:\n> line one\n> line two\n\nwhat about this?"
    );

    let photo_reply = group_message(json!({
        "text": "nice",
        "reply_to_message": { "message_id": 3, "from": { "first_name": "Bo" }, "photo": [] },
    }));
    assert_eq!(
        message(&photo_reply, &cfg).inbound.content,
        "> @Bo:\n> [Photo]\n\nnice"
    );

    let forward = group_message(json!({
        "text": "fyi",
        "forward_origin": { "type": "user", "sender_user": { "first_name": "Cy", "last_name": "Li" } },
    }));
    assert_eq!(
        message(&forward, &cfg).inbound.content,
        "[Forwarded from Cy Li] fyi"
    );

    let both = group_message(json!({
        "text": "see",
        "forward_origin": { "type": "channel", "chat": { "title": "News" } },
        "reply_to_message": { "message_id": 3, "from": { "username": "bob" }, "text": "old" },
    }));
    assert_eq!(
        message(&both, &cfg).inbound.content,
        "[Forwarded from channel: News]\n\n> @bob:\n> old\n\nsee"
    );
}

#[test]
fn the_topic_root_is_not_quoted_as_a_reply() {
    let cfg = TelegramConfig::default();
    let update = group_message(json!({
        "text": "hello topic",
        "message_thread_id": 12,
        "is_topic_message": true,
        "reply_to_message": { "message_id": 12, "from": { "username": "bob" }, "text": "topic created" },
    }));
    assert_eq!(message(&update, &cfg).inbound.content, "hello topic");
}

#[test]
fn photos_and_documents_are_delivered_with_a_line_that_names_them() {
    let cfg = TelegramConfig::default();
    let photo = group_message(json!({
        "caption": "look",
        "photo": [
            { "file_id": "small", "file_size": 10 },
            { "file_id": "large", "file_size": 2000 },
        ],
    }));
    let parsed = message(&photo, &cfg);
    assert_eq!(parsed.inbound.content, "[Photo]\n\nlook");
    assert_eq!(parsed.inbound.media.len(), 1);
    assert_eq!(parsed.inbound.media[0].file_id, "large");
    assert_eq!(parsed.inbound.media[0].file_name, "photo_-1001_7.jpg");
    assert_eq!(parsed.inbound.media[0].size, Some(2000));

    let document = group_message(json!({
        "document": { "file_id": "d1", "file_name": "../q3/report.pdf", "mime_type": "application/pdf" },
    }));
    let parsed = message(&document, &cfg);
    assert_eq!(parsed.inbound.content, "[Document: report.pdf]");
    assert_eq!(parsed.inbound.media[0].file_name, "report.pdf");
    assert_eq!(
        parsed.inbound.media[0].mime_type.as_deref(),
        Some("application/pdf")
    );
}

#[test]
fn voice_is_delivered_only_when_its_bytes_can_be_fetched() {
    let voice = group_message(json!({ "voice": { "file_id": "v1", "duration": 3 } }));
    let mut cfg = TelegramConfig::default();
    assert_eq!(parse_update(&voice, &cfg, &bot()), Parsed::Skip);
    cfg.download_media = true;
    let parsed = message(&voice, &cfg);
    assert_eq!(parsed.inbound.content, "[Voice message]");
    assert_eq!(
        parsed.inbound.media[0].mime_type.as_deref(),
        Some("audio/ogg")
    );
}

#[test]
fn updates_the_plugin_does_not_deliver_are_skipped() {
    let cfg = TelegramConfig::default();
    let sticker = group_message(json!({ "sticker": { "file_id": "s" } }));
    assert_eq!(parse_update(&sticker, &cfg, &bot()), Parsed::Skip);
    let video = group_message(json!({ "video": { "file_id": "v" }, "caption": "clip" }));
    assert_eq!(parse_update(&video, &cfg, &bot()), Parsed::Skip);
    let edited = json!({ "update_id": 1, "edited_message": { "message_id": 1, "text": "x" } });
    assert_eq!(parse_update(&edited, &cfg, &bot()), Parsed::Skip);
    let blank = private_text("   ", 5, 1, None);
    assert_eq!(parse_update(&blank, &cfg, &bot()), Parsed::Skip);
}

#[test]
fn allowed_users_gates_by_username_or_id() {
    let cfg = TelegramConfig {
        allowed_users: vec!["@Alice".to_string(), "77".to_string()],
        ..TelegramConfig::default()
    };
    assert!(matches!(
        parse_update(&private_text("hi", 5, 1, Some("alice")), &cfg, &bot()),
        Parsed::Message(_)
    ));
    assert!(matches!(
        parse_update(&private_text("hi", 77, 1, Some("carol")), &cfg, &bot()),
        Parsed::Message(_)
    ));
    // Someone else is not delivered. The result says who and where, so they
    // can be told how to be let in.
    assert_eq!(
        parse_update(&private_text("hi", 5, 1, Some("mallory")), &cfg, &bot()),
        Parsed::NotAllowed(Stranger {
            chat_id: 5,
            identity: "5".to_string(),
            private: true,
        })
    );
    assert!(is_user_allowed(&["anyone".to_string()], &["*".to_string()]));
    assert!(!is_user_allowed(&["anyone".to_string()], &[]));
}

#[test]
fn mention_only_admits_a_mention_or_a_reply_to_the_bot_in_groups() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let unaddressed = group_message(json!({ "text": "talking among ourselves" }));
    assert_eq!(parse_update(&unaddressed, &cfg, &bot()), Parsed::Skip);

    let mention = group_message(json!({ "text": "hey @ZC_Bot, status?" }));
    // The mention stays in the text, as in the built-in channel.
    assert_eq!(
        message(&mention, &cfg).inbound.content,
        "hey @ZC_Bot, status?"
    );

    let reply = group_message(json!({
        "text": "and then?",
        "reply_to_message": { "message_id": 3, "from": { "id": 999, "username": "zc_bot" }, "text": "done" },
    }));
    assert!(matches!(
        parse_update(&reply, &cfg, &bot()),
        Parsed::Message(_)
    ));

    // Media needs a caption that addresses the bot.
    let bare_photo = group_message(json!({ "photo": [{ "file_id": "p" }] }));
    assert_eq!(parse_update(&bare_photo, &cfg, &bot()), Parsed::Skip);
    let captioned =
        group_message(json!({ "photo": [{ "file_id": "p" }], "caption": "@zc_bot what is this" }));
    assert!(matches!(
        parse_update(&captioned, &cfg, &bot()),
        Parsed::Message(_)
    ));

    // A private chat is never gated.
    assert!(matches!(
        parse_update(&private_text("hello", 5, 1, None), &cfg, &bot()),
        Parsed::Message(_)
    ));
}

#[test]
fn a_mention_is_a_whole_username() {
    assert!(contains_bot_mention("ping @zc_bot", "zc_bot"));
    assert!(contains_bot_mention("@ZC_BOT: hi", "@zc_bot"));
    assert!(!contains_bot_mention("ping @zc_bot2", "zc_bot"));
    assert!(!contains_bot_mention("mail me@zc_bot", "zc_bot"));
    assert!(!contains_bot_mention("no mention", "zc_bot"));
    assert!(!contains_bot_mention("@zc_bot", ""));
}

#[test]
fn a_button_press_is_parsed_with_who_pressed_it_and_where() {
    let update = json!({
        "update_id": 5,
        "callback_query": {
            "id": "cb1",
            "data": "approval:abc:approve",
            "from": { "id": 42, "username": "alice", "first_name": "Ana" },
            "message": { "message_id": 88, "chat": { "id": 42, "type": "private" } },
        }
    });
    let Parsed::Callback(callback) = parse_update(&update, &TelegramConfig::default(), &bot())
    else {
        panic!("expected a callback");
    };
    assert_eq!(callback.id, "cb1");
    assert_eq!(callback.data, "approval:abc:approve");
    assert_eq!(callback.from_id, Some(42));
    assert_eq!(callback.from_username.as_deref(), Some("alice"));
    assert_eq!(callback.chat_id, Some(42));
    assert_eq!(callback.message_id, Some(88));
}

#[test]
fn an_album_becomes_one_message_after_it_settles() {
    let cfg = TelegramConfig::default();
    let member = |message_id: i64, file: &str, caption: Option<&str>| {
        let mut extra = json!({
            "message_id": message_id,
            "media_group_id": "g1",
            "photo": [{ "file_id": file }],
        });
        if let Some(caption) = caption {
            extra["caption"] = json!(caption);
        }
        message(&group_message(extra), &cfg)
    };
    let mut inbox = Inbox::default();
    // Members can arrive out of order.
    inbox.accept(member(11, "b", None), 1_000);
    inbox.accept(member(10, "a", Some("holiday")), 1_050);
    inbox.accept(member(10, "a", Some("holiday")), 1_060);
    assert!(inbox.is_empty());
    assert!(inbox.gathering());

    assert!(inbox.settle(1_100, UpdatePage::Partial).is_empty()); // the poll that brought the members
    assert!(inbox.settle(1_400, UpdatePage::Partial).is_empty()); // a later poll, but too soon
    assert!(inbox.is_empty());
    assert!(inbox.settle(1_800, UpdatePage::Partial).is_empty());
    assert!(!inbox.gathering());
    let album = inbox.pop().expect("the album is ready");
    assert_eq!(album.id, "telegram_-1001_10");
    assert_eq!(album.content, "[Photo]\n\n[Photo]\n\nholiday");
    let files: Vec<&str> = album.media.iter().map(|m| m.file_id.as_str()).collect();
    assert_eq!(files, vec!["a", "b"]);
}

#[test]
fn a_message_outside_an_album_is_ready_at_once() {
    let cfg = TelegramConfig::default();
    let mut inbox = Inbox::default();
    inbox.accept(message(&private_text("one", 5, 1, None), &cfg), 0);
    inbox.accept(message(&private_text("two", 5, 2, None), &cfg), 0);
    assert_eq!(inbox.len(), 2);
    assert_eq!(
        inbox.front_mut().map(|m| m.content.clone()).as_deref(),
        Some("one")
    );
    assert_eq!(inbox.pop().map(|m| m.content).as_deref(), Some("one"));
    assert_eq!(inbox.pop().map(|m| m.content).as_deref(), Some("two"));
}

#[test]
fn config_has_the_built_in_channels_defaults_and_bounded_numbers() {
    let cfg = TelegramConfig::from_public_json("{}").expect("an empty object is valid");
    assert_eq!(cfg, TelegramConfig::default());
    assert_eq!(cfg.api_base_url, "https://api.telegram.org");
    assert_eq!(cfg.stream_mode, StreamMode::Off);
    assert_eq!(cfg.draft_update_interval_ms, 1_000);
    assert!(cfg.approval_prompts);
    assert_eq!(cfg.text_style(), TextStyle::Markdown);
    assert_eq!(cfg.max_media_bytes(), 20 * 1024 * 1024);

    let cfg = TelegramConfig::from_public_json(
        r#"{"api_base_url":"http://127.0.0.1:8081/","bot_username":"@zc_bot","stream_mode":"partial",
            "parse_mode":"plain","poll_interval_ms":1,"approval_timeout_secs":100000,"max_media_mb":500,
            "draft_update_interval_ms":0,"sender_identity":"id"}"#,
    )
    .expect("valid");
    assert_eq!(cfg.api_base_url, "http://127.0.0.1:8081");
    assert_eq!(cfg.bot_username.as_deref(), Some("zc_bot"));
    assert_eq!(cfg.stream_mode, StreamMode::Partial);
    assert_eq!(cfg.text_style(), TextStyle::Plain);
    assert_eq!(cfg.poll_interval_ms, 250);
    assert_eq!(cfg.approval_timeout_secs, 600);
    assert_eq!(cfg.max_media_mb, 20);
    assert_eq!(cfg.draft_update_interval_ms, 250);
    assert_eq!(cfg.sender_identity, SenderIdentity::Id);

    let raw = TelegramConfig::from_public_json(r#"{"parse_mode":"MarkdownV2"}"#).expect("valid");
    assert_eq!(raw.text_style(), TextStyle::Raw("MarkdownV2"));
    assert!(TelegramConfig::from_public_json(r#"{"api_base_url":"ftp://x"}"#).is_err());
    assert!(TelegramConfig::from_public_json("not json").is_err());
}

#[test]
fn mention_only_requires_a_configured_username() {
    for config in [
        r#"{"mention_only":true}"#,
        r#"{"mention_only":true,"bot_username":""}"#,
        r#"{"mention_only":true,"bot_username":"   "}"#,
    ] {
        assert_eq!(
            TelegramConfig::from_public_json(config).unwrap_err(),
            "telegram: mention_only needs bot_username (the bot's username, without @)"
        );
    }
    let cfg = TelegramConfig::from_public_json(r#"{"mention_only":true,"bot_username":"zc_bot"}"#)
        .expect("configured username");
    assert!(cfg.mention_only);
    assert_eq!(cfg.bot_username.as_deref(), Some("zc_bot"));
}

#[test]
fn the_config_type_has_no_place_for_the_token() {
    // The host never puts a secret in the public object; if one arrived it
    // would have nowhere to go.
    let cfg = TelegramConfig::from_public_json(r#"{"bot_token":"123:secret"}"#).expect("valid");
    assert!(!format!("{cfg:?}").contains("secret"));
}

#[test]
fn the_bot_id_is_the_public_half_of_the_token() {
    assert_eq!(bot_id_from_token("123456:ABC-def"), Some(123_456));
    assert_eq!(bot_id_from_token("123456:"), None);
    assert_eq!(bot_id_from_token("no-colon"), None);
    assert_eq!(bot_id_from_token("abc:def"), None);
}

#[test]
fn recipients_and_message_ids_split_the_way_they_were_built() {
    assert_eq!(split_recipient("555"), ("555", None));
    assert_eq!(split_recipient("-100123:42"), ("-100123", Some("42")));
    assert_eq!(split_recipient("555:"), ("555", None));
    assert_eq!(parse_message_id("telegram_-1001_77"), Some(77));
    assert_eq!(parse_message_id("telegram_555_7"), Some(7));
    assert_eq!(parse_message_id("88"), Some(88));
    assert_eq!(parse_message_id("telegram_555"), None);
    assert_eq!(parse_message_id("discord_1_2"), None);
}

#[test]
fn a_command_suffix_mentions_its_bot() {
    for command in ["/new@my_bot", "/stop@MY_BOT now", "hi /clear@my_bot"] {
        assert!(contains_bot_mention(command, "my_bot"));
    }
    for other in ["/new@my_bot2", "mail@my_bot", "a/new@my_bot", "/a-b@my_bot"] {
        assert!(!contains_bot_mention(other, "my_bot"));
    }
    let longest = "A0_b".repeat(8);
    assert!(contains_bot_mention(
        &format!("/{longest}@my_bot"),
        "my_bot"
    ));
    assert!(!contains_bot_mention(
        &format!("/{longest}x@my_bot"),
        "my_bot"
    ));
}
