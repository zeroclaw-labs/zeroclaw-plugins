//! Host tests for everything that talks to the Bot API: polling and backoff,
//! the queue to the host, sending, drafts, reactions and approvals. The API
//! is a script with its own clock, so no test needs a network or waits.

use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, ready};
use std::rc::Rc;
use std::task::Poll;

use serde_json::{json, Value};
use telegram::api::{
    encode_file_path, inspect, multipart_body, multipart_content_type, not_sent, pick_boundary,
    split_http_url, ApiReply, BotApi, FilePart, Pending, ReceiveConnections, PREEMPTED,
    RETRY_PAUSE_MS,
};
use telegram::approval::{Decision, Request};
use telegram::outbound::{
    add_reaction, cancel_draft, deliver, finalize_draft, remove_reaction, send_draft, start_typing,
    update_draft, Drafts, CALL_BUDGET_MS, TOO_LARGE,
};
use telegram::poll::{
    Health, Notice, Poller, Trouble, BACKOFF_CEILING_MS, CONFLICT_RETRY_MS, HEALTH_STALE_MS,
    IDLE_TIMEOUT_SECS, PARK_FIRST_PROBE_MS, PARK_MAX_PROBE_MS,
};
use telegram::session::{Event, Session, MAX_FETCH_ATTEMPTS};
use telegram::telegram::{Attachment, BotIdentity, TelegramConfig, TextStyle};

type Answer = Result<ApiReply, String>;
/// One upload: the method, its form fields, and `field:file name`.
type Upload = (String, Vec<(String, String)>, String);

fn ok(result: Value) -> Answer {
    Ok(ApiReply {
        status: 200,
        body: json!({ "ok": true, "result": result }),
    })
}

fn refused(code: u16, description: &str) -> Answer {
    Ok(ApiReply {
        status: code,
        body: json!({ "ok": false, "error_code": code, "description": description }),
    })
}

fn flood(retry_after: u64) -> Answer {
    Ok(ApiReply {
        status: 429,
        body: json!({
            "ok": false, "error_code": 429, "description": "Too Many Requests",
            "parameters": { "retry_after": retry_after },
        }),
    })
}

/// A scripted Bot API. Each method answers from its own queue, then with a
/// plain success. Time moves only when a call is made or a sleep is asked.
#[derive(Default)]
struct Script {
    now: u64,
    call_ms: u64,
    answers: HashMap<String, VecDeque<Answer>>,
    clock: Rc<Cell<u64>>,
    delays: HashMap<String, VecDeque<u64>>,
    /// `(time, method, body)` for every call.
    calls: Vec<(u64, String, Value)>,
    uploads: Vec<Upload>,
    downloads: VecDeque<Result<Vec<u8>, String>>,
    slept_ms: u64,
}

impl Script {
    fn answer(&mut self, method: &str, answer: Answer) -> &mut Self {
        self.answers
            .entry(method.to_string())
            .or_default()
            .push_back(answer);
        self
    }

    fn updates(&mut self, updates: Value) -> &mut Self {
        self.answer("getUpdates", ok(updates))
    }

    /// Delay completion, keeping the request on the wire across host calls.
    fn delay(&mut self, method: &str, ms: u64) {
        self.delays
            .entry(method.to_string())
            .or_default()
            .push_back(ms);
    }

    fn pending<T: 'static>(&mut self, method: &str, answer: Result<T, String>) -> Pending<T> {
        let delay = self
            .delays
            .get_mut(method)
            .and_then(VecDeque::pop_front)
            .unwrap_or_default();
        if delay == 0 {
            return Box::pin(ready(answer));
        }
        let at = self.now + delay;
        let clock = self.clock.clone();
        let mut answer = Some(answer);
        Box::pin(poll_fn(move |_| {
            if clock.get() < at {
                Poll::Pending
            } else {
                Poll::Ready(answer.take().expect("request consumed once"))
            }
        }))
    }

    fn methods(&self) -> Vec<&str> {
        self.calls
            .iter()
            .map(|(_, method, _)| method.as_str())
            .collect()
    }

    fn bodies(&self, method: &str) -> Vec<&Value> {
        self.calls
            .iter()
            .filter(|(_, called, _)| called == method)
            .map(|(_, _, body)| body)
            .collect()
    }

    fn count(&self, method: &str) -> usize {
        self.bodies(method).len()
    }
}

impl BotApi for Script {
    fn now_ms(&self) -> u64 {
        self.clock.set(self.now);
        self.now
    }

    fn sleep_ms(&mut self, ms: u64) {
        self.now += ms;
        self.slept_ms += ms;
        self.clock.set(self.now);
    }

    fn call(&mut self, method: &str, body: &Value) -> Answer {
        self.calls
            .push((self.now, method.to_string(), body.clone()));
        self.now += self.call_ms;
        let scripted = self.answers.get_mut(method).and_then(VecDeque::pop_front);
        scripted.unwrap_or_else(|| match method {
            "getUpdates" => ok(json!([])),
            "sendMessage" => ok(json!({ "message_id": 500 + self.calls.len() })),
            "getFile" => ok(json!({ "file_path": "photos/file 1.jpg" })),
            _ => ok(json!(true)),
        })
    }

    fn begin(&mut self, method: &str, body: &Value) -> Pending<ApiReply> {
        let answer = self.call(method, body);
        self.pending(method, answer)
    }

    fn upload(&mut self, method: &str, fields: &[(&str, String)], file: &FilePart<'_>) -> Answer {
        let fields = fields
            .iter()
            .map(|(name, value)| ((*name).to_string(), value.clone()))
            .collect();
        self.uploads.push((
            method.to_string(),
            fields,
            format!("{}:{}", file.field, file.file_name),
        ));
        self.answers
            .get_mut(method)
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| ok(json!(true)))
    }

    fn download(&mut self, _file_path: &str, _max_bytes: u64) -> Pending<Vec<u8>> {
        let answer = self
            .downloads
            .pop_front()
            .unwrap_or_else(|| Ok(b"bytes".to_vec()));
        self.pending("download", answer)
    }
}

fn text_update(update_id: i64, user: i64, message_id: i64, text: &str) -> Value {
    json!({
        "update_id": update_id,
        "message": {
            "message_id": message_id, "date": 1_700_000_000_u64,
            "chat": { "id": user, "type": "private" },
            "from": { "id": user, "username": format!("user{user}"), "first_name": "Ana" },
            "text": text,
        }
    })
}

fn press(update_id: i64, data: &str, user: i64, chat: i64) -> Value {
    json!({
        "update_id": update_id,
        "callback_query": {
            "id": format!("cb{update_id}"), "data": data,
            "from": { "id": user, "username": format!("user{user}"), "first_name": "Ana" },
            "message": { "message_id": 900, "chat": { "id": chat } },
        }
    })
}

fn session() -> Session {
    Session::new(BotIdentity {
        id: Some(999),
        username: None,
    })
}

// ── polling ──────────────────────────────────────────────────────────────────

#[test]
fn immediate_empty_answers_are_spaced_by_the_interval() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    for step in 0..40 {
        api.now = step * 100; // the host asks ten times a second
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    // 4 s of asking at the default 1 s interval: 0, 1000, 2000, 3000.
    assert_eq!(api.count("getUpdates"), 4);
    assert_eq!(
        api.bodies("getUpdates")[0],
        &json!({ "offset": 0, "limit": 100, "timeout": 0, "allowed_updates": ["message", "callback_query"] })
    );
}

#[test]
fn a_batch_is_handed_over_one_message_per_call_and_then_acknowledged() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    api.updates(json!([
        text_update(40, 5, 1, "one"),
        text_update(41, 5, 2, "two")
    ]));
    let mut session = session();
    let first = session.next_message(&mut api, &cfg).expect("first");
    assert_eq!(
        (first.id.as_str(), first.content.as_str()),
        ("telegram_5_1", "one")
    );
    assert_eq!(api.count("getUpdates"), 1);
    let second = session
        .next_message(&mut api, &cfg)
        .expect("second, with no request");
    assert_eq!(second.content, "two");
    assert_eq!(api.count("getUpdates"), 1);
    // The next request confirms the batch, and follows at once.
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates")[1]["offset"], json!(42));
}

#[test]
fn the_commands_are_registered_once_after_the_first_good_poll() {
    let mut cfg = TelegramConfig::default();
    let mut api = Script::default();
    api.answer("getUpdates", Err("ConnectionRefused".to_string()));
    let mut session = session();
    session.next_message(&mut api, &cfg);
    assert_eq!(api.count("setMyCommands"), 0);
    api.now = 60_000;
    session.next_message(&mut api, &cfg);
    api.now = 120_000;
    session.next_message(&mut api, &cfg);
    assert_eq!(api.count("setMyCommands"), 1);
    let commands: Vec<&str> = api.bodies("setMyCommands")[0]["commands"]
        .as_array()
        .expect("a list")
        .iter()
        .filter_map(|command| command["command"].as_str())
        .collect();
    assert_eq!(commands, vec!["new", "clear", "stop"]);

    cfg.register_commands = false;
    let mut quiet = Script::default();
    Session::default().next_message(&mut quiet, &cfg);
    assert_eq!(quiet.count("setMyCommands"), 0);
}

#[test]
fn a_refused_token_parks_polling_and_is_reported_once() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    for _ in 0..4 {
        api.answer("getUpdates", refused(401, "Unauthorized"));
    }
    let mut session = session();
    // Five minutes of the host asking twice a second.
    for step in 0..600 {
        api.now = step * 500;
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    // At 0, then after 60 s, then 120 s later: three requests, not 587.
    let times: Vec<u64> = api.calls.iter().map(|(at, _, _)| *at).collect();
    assert_eq!(times, vec![0, 60_000, 180_000]);
    assert_eq!(
        session.events,
        vec![Event::Poll(Notice::Failed {
            trouble: Trouble::Unauthorized,
            code: 401,
            detail: "Unauthorized".to_string(),
            retry_in_ms: PARK_FIRST_PROBE_MS,
        })]
    );
    assert_eq!(session.health(api.now), Health::Unhealthy);
    assert!(Trouble::Unauthorized.hint().contains("bot_token"));
}

#[test]
fn the_park_delay_doubles_to_its_ceiling_and_a_good_answer_resets_it() {
    let mut poller = Poller::default();
    let mut now = 0;
    let mut delays = Vec::new();
    for _ in 0..7 {
        let (_, _) = poller.record(now, &refused(404, "Not Found"), 1_000);
        delays.push(poller.next_at_ms() - now);
        now = poller.next_at_ms();
    }
    assert_eq!(
        delays,
        vec![
            60_000,
            120_000,
            240_000,
            480_000,
            960_000,
            PARK_MAX_PROBE_MS,
            PARK_MAX_PROBE_MS
        ]
    );
    let (_, notice) = poller.record(now, &ok(json!([])), 1_000);
    assert_eq!(
        notice,
        Some(Notice::Recovered {
            after: Trouble::Unauthorized
        })
    );
    assert_eq!(poller.health(now), Health::Healthy);
    poller.record(now, &refused(401, "Unauthorized"), 1_000);
    assert_eq!(poller.next_at_ms() - now, PARK_FIRST_PROBE_MS);
}

#[test]
fn transport_and_server_errors_back_off_exponentially() {
    let mut poller = Poller::default();
    assert_eq!(poller.health(0), Health::Unknown);
    let mut now = 0;
    let mut delays = Vec::new();
    let mut notices = 0;
    for attempt in 0..8 {
        let answer = if attempt % 2 == 0 {
            Err("ConnectionTimeout".to_string())
        } else {
            Err("ConnectionRefused".to_string())
        };
        let (updates, notice) = poller.record(now, &answer, 1_000);
        assert!(updates.is_empty());
        notices += usize::from(notice.is_some());
        delays.push(poller.next_at_ms() - now);
        now = poller.next_at_ms();
    }
    assert_eq!(
        delays,
        vec![
            1_000,
            2_000,
            4_000,
            8_000,
            16_000,
            32_000,
            BACKOFF_CEILING_MS,
            BACKOFF_CEILING_MS
        ]
    );
    assert_eq!(notices, 1, "one record for the outage, not one per attempt");
    assert_eq!(poller.trouble(), Some(Trouble::Unreachable));

    // A different failure is a new record.
    let (_, notice) = poller.record(now, &refused(502, "Bad Gateway"), 1_000);
    assert!(matches!(
        notice,
        Some(Notice::Failed {
            trouble: Trouble::Server,
            code: 502,
            ..
        })
    ));
}

#[test]
fn a_conflict_and_a_flood_limit_wait_as_long_as_telegram_needs() {
    let mut poller = Poller::default();
    let (_, notice) = poller.record(
        0,
        &refused(409, "Conflict: terminated by other getUpdates request"),
        1_000,
    );
    assert!(matches!(
        notice,
        Some(Notice::Failed {
            trouble: Trouble::Conflict,
            ..
        })
    ));
    assert_eq!(poller.next_at_ms(), CONFLICT_RETRY_MS);
    assert!(!poller.due(CONFLICT_RETRY_MS - 1));
    assert!(poller.due(CONFLICT_RETRY_MS));

    let mut poller = Poller::default();
    poller.record(0, &flood(17), 1_000);
    assert_eq!(poller.next_at_ms(), 17_000);
    assert_eq!(poller.trouble(), Some(Trouble::RateLimited));

    // A proxy's HTML error page is not a Bot API answer.
    let mut poller = Poller::default();
    let page = Ok(ApiReply {
        status: 200,
        body: Value::Null,
    });
    poller.record(0, &page, 1_000);
    assert_eq!(poller.trouble(), Some(Trouble::Server));
}

#[test]
fn health_comes_from_the_last_poll_and_goes_stale() {
    let mut poller = Poller::default();
    poller.record(1_000, &ok(json!([])), 1_000);
    assert_eq!(poller.health(1_000), Health::Healthy);
    assert_eq!(poller.health(1_000 + HEALTH_STALE_MS - 1), Health::Healthy);
    assert_eq!(poller.health(1_000 + HEALTH_STALE_MS), Health::Unhealthy);
    // One failure of the kind that clears by itself does not count.
    poller.record(2_000, &Err("DnsError".to_string()), 1_000);
    assert_eq!(poller.health(2_000), Health::Healthy);
    poller.record(3_000, &Err("DnsError".to_string()), 1_000);
    assert_eq!(poller.health(3_000), Health::Unhealthy);
    // A refused token counts at once.
    let mut poller = Poller::default();
    poller.record(1_000, &ok(json!([])), 1_000);
    poller.record(2_000, &refused(401, "Unauthorized"), 1_000);
    assert_eq!(poller.health(2_000), Health::Unhealthy);
}

#[test]
fn mention_only_learns_the_username_and_says_so_when_it_cannot() {
    let cfg = TelegramConfig {
        mention_only: true,
        ..TelegramConfig::default()
    };
    let group = |update_id: i64, text: &str| {
        json!({ "update_id": update_id, "message": {
            "message_id": update_id, "date": 1, "chat": { "id": -7, "type": "group" },
            "from": { "id": 42, "username": "alice" }, "text": text,
        }})
    };
    let mut api = Script::default();
    api.answer("getMe", Err("ConnectionTimeout".to_string()));
    api.answer("getMe", Err("ConnectionTimeout".to_string()));
    api.updates(json!([group(1, "@zc_bot hi")]));
    let mut session = session();
    // Unknown username: the message is dropped, as the built-in channel does.
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.methods(), vec!["getUpdates", "getMe"]);
    api.now += RETRY_PAUSE_MS;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(
        session.events,
        vec![Event::UsernameUnknown("ConnectionTimeout".to_string())]
    );

    // Not asked again within the minute.
    api.now = 30_000;
    session.next_message(&mut api, &cfg);
    assert_eq!(api.count("getMe"), 2);

    api.now = 61_000;
    api.answer("getMe", ok(json!({ "id": 999, "username": "zc_bot" })));
    api.updates(json!([
        group(2, "@zc_bot hi again"),
        group(3, "not for the bot")
    ]));
    let delivered = session.next_message(&mut api, &cfg).expect("addressed");
    assert_eq!(delivered.content, "@zc_bot hi again");
    assert!(session.next_message(&mut api, &cfg).is_none());

    // A configured username needs no request at all.
    let configured = TelegramConfig {
        bot_username: Some("zc_bot".to_string()),
        ..cfg
    };
    let mut api = Script::default();
    api.updates(json!([group(4, "@zc_bot ping")]));
    assert!(Session::default()
        .next_message(&mut api, &configured)
        .is_some());
    assert_eq!(api.count("getMe"), 0);
}

// ── inbound files ────────────────────────────────────────────────────────────

fn photo_update(update_id: i64, size: u64) -> Value {
    json!({ "update_id": update_id, "message": {
        "message_id": update_id, "date": 1, "chat": { "id": 5, "type": "private" },
        "from": { "id": 5, "username": "alice" }, "caption": "look",
        "photo": [{ "file_id": "f1", "file_size": size }],
    }})
}

#[test]
fn without_download_media_a_photo_is_delivered_as_its_placeholder() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 100)]));
    let delivered = session().next_message(&mut api, &cfg).expect("delivered");
    assert_eq!(delivered.content, "[Photo]\n\nlook");
    assert!(delivered.attachments.is_empty() && delivered.media.is_empty());
    assert_eq!(api.count("getFile"), 0);
}

#[test]
fn with_download_media_the_file_is_fetched_on_the_next_call() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 100)]));
    api.downloads.push_back(Ok(vec![1, 2, 3]));
    let mut session = session();
    // One piece of network work per call: the poll, then the file.
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.methods(), vec!["getUpdates", "setMyCommands"]);
    let delivered = session
        .next_message(&mut api, &cfg)
        .expect("delivered with its file");
    assert_eq!(api.bodies("getFile"), vec![&json!({ "file_id": "f1" })]);
    assert_eq!(
        delivered.attachments,
        vec![Attachment {
            file_name: "photo_5_1.jpg".to_string(),
            mime_type: Some("image/jpeg".to_string()),
            data: vec![1, 2, 3],
        }]
    );
    assert_eq!(delivered.content, "[Photo]\n\nlook");
}

#[test]
fn a_file_that_cannot_be_fetched_does_not_hold_up_the_message() {
    let cfg = TelegramConfig {
        download_media: true,
        max_media_mb: 1,
        ..TelegramConfig::default()
    };
    // Too large by its declared size: no request, delivered with a note.
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 5 * 1024 * 1024)]));
    let mut session = session();
    session.next_message(&mut api, &cfg);
    let delivered = session.next_message(&mut api, &cfg).expect("delivered");
    assert_eq!(api.count("getFile"), 0);
    assert_eq!(
        delivered.content,
        "[Photo]\n\nlook\n\n(photo_5_1.jpg was not fetched: larger than the 1 MB limit)"
    );
    assert!(matches!(
        session.events.last(),
        Some(Event::MediaSkipped { .. })
    ));

    // A failing download is tried a few times across calls, then given up.
    let mut api = Script::default();
    api.updates(json!([photo_update(2, 100)]));
    for _ in 0..MAX_FETCH_ATTEMPTS {
        api.downloads
            .push_back(Err("ConnectionReadTimeout".to_string()));
    }
    let mut session = Session::default();
    session.next_message(&mut api, &cfg);
    for _ in 1..MAX_FETCH_ATTEMPTS {
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    let delivered = session
        .next_message(&mut api, &cfg)
        .expect("delivered without the file");
    assert!(delivered
        .content
        .ends_with("(photo_5_2.jpg was not fetched: ConnectionReadTimeout)"));
    assert!(delivered.attachments.is_empty());

    // A file over the limit is not retried, and neither is one Telegram
    // refuses to serve.
    let mut api = Script::default();
    api.updates(json!([photo_update(3, 100), photo_update(4, 100)]));
    api.downloads.push_back(Err(TOO_LARGE.to_string()));
    api.answer("getFile", ok(json!({ "file_path": "a.jpg" })));
    api.answer("getFile", refused(400, "Bad Request: file is too big"));
    let mut session = Session::default();
    session.next_message(&mut api, &cfg);
    assert!(session.next_message(&mut api, &cfg).is_some());
    let refused_file = session.next_message(&mut api, &cfg).expect("delivered");
    assert!(refused_file
        .content
        .contains("400: Bad Request: file is too big"));
    assert_eq!(api.count("getFile"), 2);
}

// ── sending ──────────────────────────────────────────────────────────────────

#[test]
fn a_reply_is_sent_as_html_converted_from_markdown() {
    let mut api = Script::default();
    deliver(
        &mut api,
        TextStyle::Markdown,
        "555",
        "**Done** in `3s`",
        &[],
    )
    .expect("sent");
    assert_eq!(
        api.bodies("sendMessage"),
        vec![
            &json!({ "chat_id": "555", "text": "<b>Done</b> in <code>3s</code>", "parse_mode": "HTML" })
        ]
    );
}

#[test]
fn a_reply_to_a_topic_carries_the_thread() {
    let mut api = Script::default();
    deliver(&mut api, TextStyle::Plain, "-1001:12", "hi", &[]).expect("sent");
    assert_eq!(
        api.bodies("sendMessage"),
        vec![&json!({ "chat_id": "-1001", "message_thread_id": 12, "text": "hi" })]
    );
}

#[test]
fn refused_formatting_is_sent_again_as_plain_text() {
    let mut api = Script::default();
    api.answer(
        "sendMessage",
        refused(400, "Bad Request: can't parse entities"),
    );
    deliver(&mut api, TextStyle::Markdown, "555", "a **b", &[]).expect("sent plain");
    let bodies = api.bodies("sendMessage");
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[1], &json!({ "chat_id": "555", "text": "a **b" }));

    // A configured parse_mode passes the text through unchanged.
    let mut api = Script::default();
    deliver(&mut api, TextStyle::Raw("MarkdownV2"), "555", "*x*", &[]).expect("sent");
    assert_eq!(
        api.bodies("sendMessage"),
        vec![&json!({ "chat_id": "555", "text": "*x*", "parse_mode": "MarkdownV2" })]
    );
}

#[test]
fn a_send_that_fails_both_ways_says_why_without_the_token() {
    let mut api = Script::default();
    api.answer(
        "sendMessage",
        refused(400, "Bad Request: can't parse entities"),
    );
    api.answer(
        "sendMessage",
        refused(403, "Forbidden: bot is not a member of the chat"),
    );
    let error = deliver(&mut api, TextStyle::Markdown, "3003", "hello", &[]).expect_err("refused");
    assert_eq!(
        error,
        "telegram sendMessage failed (formatted 400: Bad Request: can't parse entities; plain 403: Forbidden: bot is not a member of the chat)"
    );
    assert_eq!(
        deliver(
            &mut Script::default(),
            TextStyle::Markdown,
            "",
            "hello",
            &[]
        ),
        Err("telegram: the message has no recipient".to_string())
    );
    assert_eq!(
        deliver(&mut Script::default(), TextStyle::Markdown, "5", "  ", &[]),
        Err("telegram: the message is empty".to_string())
    );
}

#[test]
fn a_short_flood_limit_is_waited_out_and_a_long_one_fails_the_send() {
    let mut api = Script::default();
    api.answer("sendMessage", flood(3));
    deliver(&mut api, TextStyle::Plain, "555", "hello", &[]).expect("sent after the wait");
    assert_eq!(api.slept_ms, 3_000);
    assert_eq!(api.count("sendMessage"), 2);

    let mut api = Script::default();
    api.answer("sendMessage", flood(120));
    let error = deliver(&mut api, TextStyle::Plain, "555", "hello", &[]).expect_err("not waited");
    assert!(error.starts_with("telegram sendMessage rate limited (429: Too Many Requests)"));
    assert_eq!(api.slept_ms, 0);
    assert_eq!(
        api.count("sendMessage"),
        1,
        "nothing is sent into the limit"
    );

    // A wait that would fit the call's time but is longer than the plugin
    // sleeps inline fails too.
    let mut api = Script::default();
    api.answer("sendMessage", flood(15));
    assert!(deliver(&mut api, TextStyle::Plain, "555", "hello", &[]).is_err());
    assert_eq!((api.slept_ms, api.count("sendMessage")), (0, 1));
}

#[test]
fn a_long_reply_goes_out_in_marked_parts_and_stops_when_time_runs_out() {
    let text = "line of text\n".repeat(700);
    let mut api = Script::default();
    deliver(&mut api, TextStyle::Plain, "555", &text, &[]).expect("sent");
    let bodies = api.bodies("sendMessage");
    assert_eq!(bodies.len(), 3);
    assert!(bodies[0]["text"]
        .as_str()
        .is_some_and(|t| t.ends_with("(continues...)")));
    assert!(bodies[2]["text"]
        .as_str()
        .is_some_and(|t| t.starts_with("(continued)")));
    assert_eq!(api.slept_ms, 200, "a pause between parts");

    // Each request takes 12 s: the third would start after the budget.
    let mut slow = Script {
        call_ms: 12_000,
        ..Script::default()
    };
    let error = deliver(&mut slow, TextStyle::Plain, "555", &text, &[]).expect_err("out of time");
    assert_eq!(
        error,
        "telegram: out of time after 2 of 3 parts were delivered"
    );
    assert!(slow.now >= CALL_BUDGET_MS);
}

#[test]
fn url_markers_are_sent_as_files_after_the_text() {
    let mut api = Script::default();
    deliver(
        &mut api,
        TextStyle::Plain,
        "555",
        "The chart: [IMAGE:https://example.com/chart.png]",
        &[],
    )
    .expect("sent");
    assert_eq!(api.methods(), vec!["sendMessage", "sendPhoto"]);
    assert_eq!(api.bodies("sendMessage")[0]["text"], json!("The chart:"));
    assert_eq!(
        api.bodies("sendPhoto")[0],
        &json!({ "chat_id": "555", "photo": "https://example.com/chart.png" })
    );

    // A reply that is only a file URL is the file.
    let mut api = Script::default();
    deliver(
        &mut api,
        TextStyle::Plain,
        "555",
        "https://example.com/report.pdf",
        &[],
    )
    .expect("sent");
    assert_eq!(api.methods(), vec!["sendDocument"]);

    // If Telegram cannot fetch it, the link is sent as text.
    let mut api = Script::default();
    api.answer(
        "sendVideo",
        refused(400, "Bad Request: failed to get HTTP URL content"),
    );
    deliver(
        &mut api,
        TextStyle::Plain,
        "555",
        "[VIDEO:https://example.com/v.mp4]",
        &[],
    )
    .expect("sent");
    assert_eq!(api.methods(), vec!["sendVideo", "sendMessage"]);
    assert_eq!(
        api.bodies("sendMessage")[0]["text"],
        json!("Video: https://example.com/v.mp4")
    );
}

#[test]
fn files_from_the_host_are_uploaded() {
    let files = vec![
        Attachment {
            file_name: "chart.png".into(),
            mime_type: Some("image/png".into()),
            data: vec![9; 10],
        },
        Attachment {
            file_name: "notes.txt".into(),
            mime_type: None,
            data: vec![1],
        },
    ];
    let mut api = Script::default();
    deliver(&mut api, TextStyle::Plain, "-1001:12", "", &files).expect("sent");
    assert!(
        api.calls.is_empty(),
        "no text message for an empty reply with files"
    );
    let thread = vec![
        ("chat_id".to_string(), "-1001".to_string()),
        ("message_thread_id".to_string(), "12".to_string()),
    ];
    assert_eq!(
        api.uploads,
        vec![
            (
                "sendPhoto".to_string(),
                thread.clone(),
                "photo:chart.png".to_string()
            ),
            (
                "sendDocument".to_string(),
                thread,
                "document:notes.txt".to_string()
            ),
        ]
    );

    let mut api = Script::default();
    api.answer("sendPhoto", refused(413, "Request Entity Too Large"));
    assert_eq!(
        deliver(&mut api, TextStyle::Plain, "5", "see", &files[..1]),
        Err("telegram sendPhoto failed (413: Request Entity Too Large)".to_string())
    );
}

#[test]
fn a_multipart_body_carries_the_fields_and_the_file() {
    let data = b"zeroclaw-telegram-0000000000000007 in the data";
    let boundary = pick_boundary(7, data);
    assert_ne!(boundary, "zeroclaw-telegram-0000000000000007");
    assert_eq!(
        multipart_content_type("b1"),
        "multipart/form-data; boundary=b1"
    );
    let file = FilePart {
        field: "document",
        file_name: "a\"b\r\n.txt",
        mime_type: None,
        data: b"DATA",
    };
    let body = multipart_body("b1", &[("chat_id", "555".to_string())], &file);
    assert_eq!(
        String::from_utf8(body).expect("text"),
        "--b1\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n555\r\n\
         --b1\r\nContent-Disposition: form-data; name=\"document\"; filename=\"ab.txt\"\r\n\
         Content-Type: application/octet-stream\r\n\r\nDATA\r\n--b1--\r\n"
    );
}

#[test]
fn urls_are_split_for_wasi_http_and_file_paths_are_encoded() {
    let target = split_http_url("https://api.telegram.org/bot1:x/getMe").expect("valid");
    assert!(target.https);
    assert_eq!(target.authority, "api.telegram.org");
    assert_eq!(target.path_with_query, "/bot1:x/getMe");
    let local = split_http_url("http://127.0.0.1:8081").expect("valid");
    assert_eq!((local.https, local.path_with_query.as_str()), (false, "/"));
    assert!(split_http_url("ftp://example.com").is_none());
    assert!(split_http_url("https://user@example.com/").is_none());
    assert_eq!(encode_file_path("photos/file 1.jpg"), "photos/file%201.jpg");
}

// ── typing, reactions ────────────────────────────────────────────────────────

#[test]
fn typing_goes_to_the_chat_and_its_topic() {
    let mut api = Script::default();
    start_typing(&mut api, "-1001:12").expect("ok");
    assert_eq!(
        api.bodies("sendChatAction"),
        vec![&json!({ "chat_id": "-1001", "message_thread_id": 12, "action": "typing" })]
    );
    // A failure to show typing is never an error.
    let mut api = Script::default();
    api.answer("sendChatAction", Err("ConnectionTimeout".to_string()));
    assert_eq!(start_typing(&mut api, "5"), Ok(()));
}

#[test]
fn reactions_are_set_and_cleared_on_the_inbound_message() {
    let mut api = Script::default();
    add_reaction(&mut api, "-1001:12", "telegram_-1001_77", "👀").expect("set");
    remove_reaction(&mut api, "-1001:12", "telegram_-1001_77").expect("cleared");
    assert_eq!(
        api.bodies("setMessageReaction"),
        vec![
            &json!({ "chat_id": "-1001", "message_id": 77, "reaction": [{ "type": "emoji", "emoji": "👀" }] }),
            &json!({ "chat_id": "-1001", "message_id": 77, "reaction": [] }),
        ]
    );
}

#[test]
fn a_mark_telegram_has_no_reaction_for_is_refused_without_a_request() {
    let mut api = Script::default();
    assert!(add_reaction(&mut api, "5", "telegram_5_1", "✅").is_err());
    assert!(add_reaction(&mut api, "5", "telegram_5_1", "⚠️").is_err());
    assert!(add_reaction(&mut api, "5", "not-a-message", "👍").is_err());
    assert_eq!(remove_reaction(&mut api, "5", "not-a-message"), Ok(()));
    assert!(api.calls.is_empty());

    api.answer(
        "setMessageReaction",
        refused(400, "Bad Request: REACTION_INVALID"),
    );
    assert_eq!(
        add_reaction(&mut api, "5", "telegram_5_1", "🦀"),
        Err("telegram setMessageReaction failed (400: Bad Request: REACTION_INVALID)".to_string())
    );
}

// ── drafts ───────────────────────────────────────────────────────────────────

#[test]
fn a_draft_is_posted_then_edited_no_more_often_than_the_interval() {
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    api.answer("sendMessage", ok(json!({ "message_id": 321 })));
    let id = send_draft(&mut api, &mut drafts, "555", "").expect("posted");
    assert_eq!(id.as_deref(), Some("321"));
    assert_eq!(
        api.bodies("sendMessage")[0],
        &json!({ "chat_id": "555", "text": "..." })
    );

    // The host sends every streamed piece; most are skipped.
    for step in 1..=25 {
        api.now = step * 100;
        update_draft(
            &mut api,
            &mut drafts,
            1_000,
            "555",
            "321",
            &format!("text {step}"),
        )
        .expect("ok");
    }
    let edits = api.bodies("editMessageText");
    assert_eq!(edits.len(), 2);
    assert_eq!(
        edits[0],
        &json!({ "chat_id": "555", "message_id": 321, "text": "text 10" })
    );
    assert_eq!(edits[1]["text"], json!("text 20"));

    // A refused edit is not an error and does not reset the clock.
    api.now = 10_000;
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message is not modified"),
    );
    assert_eq!(
        update_draft(&mut api, &mut drafts, 1_000, "555", "321", "same"),
        Ok(())
    );
    update_draft(&mut api, &mut drafts, 1_000, "555", "321", "next").expect("ok");
    assert_eq!(api.count("editMessageText"), 4);
    // An id that is not a Telegram message id is ignored.
    assert_eq!(
        update_draft(&mut api, &mut drafts, 0, "555", "abc", "x"),
        Ok(())
    );
    assert_eq!(api.count("editMessageText"), 4);
}

#[test]
fn a_finished_reply_replaces_the_draft_in_place() {
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Markdown,
        "555",
        "321",
        "**Done**",
    )
    .expect("ok");
    assert_eq!(
        api.calls
            .iter()
            .map(|(_, method, body)| (method.as_str(), body.clone()))
            .collect::<Vec<_>>(),
        vec![(
            "editMessageText",
            json!({ "chat_id": "555", "message_id": 321, "text": "<b>Done</b>", "parse_mode": "HTML" })
        )]
    );

    // "Not modified" means the draft already shows the reply.
    let mut api = Script::default();
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message is not modified"),
    );
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Markdown,
        "555",
        "321",
        "same",
    )
    .expect("ok");
    assert_eq!(api.methods(), vec!["editMessageText"]);

    // Refused HTML: the same edit as plain text.
    let mut api = Script::default();
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: can't parse entities"),
    );
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Markdown,
        "555",
        "321",
        "a **b",
    )
    .expect("ok");
    assert_eq!(api.methods(), vec!["editMessageText", "editMessageText"]);
    assert_eq!(
        api.bodies("editMessageText")[1],
        &json!({ "chat_id": "555", "message_id": 321, "text": "a **b" })
    );
}

#[test]
fn a_reply_that_cannot_stay_in_the_draft_replaces_it() {
    let mut drafts = Drafts::default();
    // Too long for one message: delete the draft, send the parts.
    let long = "line of text\n".repeat(400);
    let mut api = Script::default();
    finalize_draft(&mut api, &mut drafts, TextStyle::Plain, "555", "321", &long).expect("ok");
    assert_eq!(
        api.methods(),
        vec!["deleteMessage", "sendMessage", "sendMessage"]
    );
    assert_eq!(
        api.bodies("deleteMessage")[0],
        &json!({ "chat_id": "555", "message_id": 321 })
    );

    // With a file: delete the draft, send text and file.
    let mut api = Script::default();
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Plain,
        "555",
        "321",
        "Here: [IMAGE:https://example.com/a.png]",
    )
    .expect("ok");
    assert_eq!(
        api.methods(),
        vec!["deleteMessage", "sendMessage", "sendPhoto"]
    );

    // Every edit refused: delete and send fresh.
    let mut api = Script::default();
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message to edit not found"),
    );
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message to edit not found"),
    );
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Markdown,
        "555",
        "321",
        "final",
    )
    .expect("ok");
    assert_eq!(
        api.methods(),
        vec![
            "editMessageText",
            "editMessageText",
            "deleteMessage",
            "sendMessage"
        ]
    );

    // If the draft cannot be deleted either, nothing more is sent: the chat
    // must not show the reply twice.
    let mut api = Script::default();
    api.answer("editMessageText", refused(500, "Internal Server Error"));
    api.answer(
        "deleteMessage",
        refused(400, "Bad Request: message can't be deleted"),
    );
    finalize_draft(
        &mut api,
        &mut drafts,
        TextStyle::Plain,
        "555",
        "321",
        "final",
    )
    .expect("ok");
    assert_eq!(api.methods(), vec!["editMessageText", "deleteMessage"]);
}

#[test]
fn a_cancelled_draft_is_deleted() {
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    cancel_draft(&mut api, &mut drafts, "555:9", "321").expect("ok");
    assert_eq!(
        api.bodies("deleteMessage"),
        vec![&json!({ "chat_id": "555", "message_id": 321 })]
    );
    assert_eq!(
        cancel_draft(&mut api, &mut drafts, "555", "not-an-id"),
        Ok(())
    );
    assert_eq!(api.count("deleteMessage"), 1);
}

// ── approvals ────────────────────────────────────────────────────────────────

fn shell_request() -> Request {
    Request {
        tool_name: "shell".to_string(),
        arguments_summary: "rm -rf <build>".to_string(),
        position: Some((2, 3)),
    }
}

#[test]
fn an_approval_is_asked_with_buttons_and_answered_by_a_press() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    api.answer("sendMessage", ok(json!({ "message_id": 900 })));
    api.updates(json!([]));
    api.updates(json!([
        text_update(7, 5, 3, "meanwhile"),
        press(8, "approval:id1:always", 5, 5)
    ]));
    let mut session = session();
    let decision = session.request_approval(&mut api, &cfg, "5", &shell_request(), "id1");
    assert_eq!(decision, Ok(Decision::AlwaysApprove));

    let prompt = api.bodies("sendMessage")[0];
    assert_eq!(
        prompt["text"],
        json!("🔧 <b>Tool approval required</b>\n\nTool call 2 of 3\nTool: <code>shell</code>\nrm -rf &lt;build&gt;\n\nTap a button below:")
    );
    assert_eq!(prompt["parse_mode"], json!("HTML"));
    assert_eq!(
        prompt["reply_markup"],
        json!({ "inline_keyboard": [[
            { "text": "✅ Approve", "callback_data": "approval:id1:approve" },
            { "text": "❌ Deny", "callback_data": "approval:id1:deny" },
            { "text": "✅✅ Always", "callback_data": "approval:id1:always" },
        ]] })
    );
    assert_eq!(
        api.bodies("answerCallbackQuery"),
        vec![&json!({ "callback_query_id": "cb8", "text": "✅✅ Always approved" })]
    );
    assert_eq!(
        api.bodies("editMessageText"),
        vec![&json!({
            "chat_id": 5, "message_id": 900, "text": "✅✅ Always approved by Ana: shell",
            "reply_markup": { "inline_keyboard": [] },
        })]
    );
    // An immediate empty answer keeps the one-second request spacing.
    assert_eq!(api.slept_ms, 1_000);
    assert_eq!(api.bodies("getUpdates")[1]["timeout"], 19);
    // A message that arrived during the wait is delivered afterwards.
    let queued = session
        .next_message(&mut api, &cfg)
        .expect("queued during the wait");
    assert_eq!(queued.content, "meanwhile");
}

#[test]
fn a_press_by_someone_else_or_on_an_old_prompt_decides_nothing() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([
        press(1, "approval:id1:approve", 66, 5), // not this chat's user
        press(2, "approval:old:approve", 5, 5),  // another prompt
        press(3, "approval:id1:approve", 5, 77), // pressed in another chat
        press(4, "approval:id1:maybe", 5, 5),    // unknown action
        press(5, "something-else", 5, 5),
    ]));
    let mut session = session();
    let outcome = session.request_approval(&mut api, &cfg, "5", &shell_request(), "id1");
    assert_eq!(
        outcome,
        Err("telegram: no approval answer within 5 s".to_string())
    );
    let toasts: Vec<Option<&str>> = api
        .bodies("answerCallbackQuery")
        .iter()
        .map(|body| body["text"].as_str())
        .collect();
    assert_eq!(
        toasts,
        vec![
            Some("⚠️ Approval not accepted"),
            Some("⏳ Approval already resolved"),
            Some("⚠️ Approval not accepted"),
            Some("⚠️ Unknown action"),
            None,
        ]
    );
    assert_eq!(
        session
            .events
            .iter()
            .filter(|event| **event == Event::ApprovalNotAccepted)
            .count(),
        2
    );
    // On timeout the buttons are taken off the prompt.
    let last_edit = api
        .bodies("editMessageText")
        .pop()
        .expect("the prompt was edited");
    assert_eq!(last_edit["text"], json!("⏳ Approval timed out: shell"));
    assert_eq!(last_edit["reply_markup"], json!({ "inline_keyboard": [] }));
    assert_eq!(
        api.count("getUpdates"),
        6,
        "follow up a batch promptly and space immediate empty answers"
    );
}

#[test]
fn a_group_needs_a_list_of_who_may_decide() {
    let request = shell_request();
    let mut api = Script::default();
    let outcome = session().request_approval(
        &mut api,
        &TelegramConfig::default(),
        "-1001",
        &request,
        "id1",
    );
    assert!(outcome.is_err_and(|error| error.contains("approvers")));
    assert!(
        api.calls.is_empty(),
        "no prompt is sent that nobody could answer"
    );

    let cfg = TelegramConfig {
        approvers: vec!["@Bob".to_string()],
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([press(1, "approval:id1:approve", 42, -1001)]));
    api.updates(json!([{
        "update_id": 2,
        "callback_query": {
            "id": "cb2", "data": "approval:id1:deny",
            "from": { "id": 7, "username": "bob" },
            "message": { "message_id": 900, "chat": { "id": -1001 } },
        }
    }]));
    let outcome = session().request_approval(&mut api, &cfg, "-1001:12", &request, "id1");
    assert_eq!(outcome, Ok(Decision::Deny));
    assert_eq!(api.bodies("sendMessage")[0]["message_thread_id"], json!(12));
    assert_eq!(
        api.bodies("editMessageText")[0]["text"],
        json!("❌ Denied by Operator: shell")
    );

    // allowed_users names people too; the wildcard does not.
    let wildcard = TelegramConfig {
        allowed_users: vec!["*".to_string()],
        ..TelegramConfig::default()
    };
    assert!(session()
        .request_approval(&mut Script::default(), &wildcard, "-1001", &request, "x")
        .is_err());
}

#[test]
fn a_prompt_telegram_refuses_as_html_is_sent_plain_and_a_refused_prompt_is_an_error() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.answer(
        "sendMessage",
        refused(400, "Bad Request: can't parse entities"),
    );
    api.updates(json!([press(1, "approval:id1:approve", 5, 5)]));
    let outcome = session().request_approval(&mut api, &cfg, "5", &shell_request(), "id1");
    assert_eq!(outcome, Ok(Decision::Approve));
    let plain = api.bodies("sendMessage")[1];
    assert_eq!(
        plain["text"],
        json!("🔧 Tool approval required\n\nTool call 2 of 3\nTool: shell\nrm -rf <build>\n\nTap a button below:")
    );
    assert!(plain.get("parse_mode").is_none());

    let mut api = Script::default();
    api.answer(
        "sendMessage",
        refused(403, "Forbidden: bot was blocked by the user"),
    );
    let outcome = session().request_approval(&mut api, &cfg, "5", &shell_request(), "id1");
    assert_eq!(
        outcome,
        Err(
            "telegram sendMessage (approval) failed (403: Forbidden: bot was blocked by the user)"
                .to_string()
        )
    );
    assert_eq!(api.count("sendMessage"), 1);
    assert_eq!(api.count("getUpdates"), 0);
}

#[test]
fn a_stale_button_pressed_during_normal_polling_is_answered() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    api.updates(json!([
        press(1, "approval:gone:approve", 5, 5),
        text_update(2, 5, 9, "hi")
    ]));
    let mut session = session();
    let delivered = session
        .next_message(&mut api, &cfg)
        .expect("the message still arrives");
    assert_eq!(delivered.content, "hi");
    assert_eq!(
        api.bodies("answerCallbackQuery"),
        vec![&json!({ "callback_query_id": "cb1", "text": "⏳ Approval already resolved" })]
    );
}

// ── what a real network showed ───────────────────────────────────────────────

#[test]
fn a_request_that_never_reached_telegram_is_sent_once_more() {
    // Every request opens its own connection, and now and then one stalls.
    let mut api = Script::default();
    api.answer("sendMessage", Err("ConnectionTimeout".to_string()));
    deliver(&mut api, TextStyle::Plain, "555", "hello", &[]).expect("sent on the second try");
    assert_eq!(api.count("sendMessage"), 2);
    assert_eq!(api.slept_ms, RETRY_PAUSE_MS);

    // Twice in a row is an error that says what failed.
    let mut api = Script::default();
    api.answer("sendMessage", Err("ConnectionTimeout".to_string()));
    api.answer("sendMessage", Err("ConnectionRefused".to_string()));
    assert_eq!(
        deliver(&mut api, TextStyle::Plain, "555", "hello", &[]),
        Err("telegram sendMessage failed (ConnectionRefused)".to_string())
    );

    // A request that may have arrived is never sent again: the reply could
    // show twice.
    let mut api = Script::default();
    api.answer("sendMessage", Err("ConnectionReadTimeout".to_string()));
    assert_eq!(
        deliver(&mut api, TextStyle::Plain, "555", "hello", &[]),
        Err("telegram sendMessage failed (ConnectionReadTimeout)".to_string())
    );
    assert_eq!(api.count("sendMessage"), 1);
    assert!(not_sent("DnsError") && not_sent("TlsProtocolError"));
    assert!(!not_sent("ConnectionReadTimeout") && !not_sent("InternalError"));
}

#[test]
fn a_reply_cut_short_by_the_network_says_how_far_it_got() {
    let text = "line of text\n".repeat(700);
    let mut api = Script::default();
    api.answer("sendMessage", ok(json!({ "message_id": 1 })));
    api.answer("sendMessage", Err("ConnectionTimeout".to_string()));
    api.answer("sendMessage", Err("ConnectionTimeout".to_string()));
    assert_eq!(
        deliver(&mut api, TextStyle::Plain, "555", &text, &[]),
        Err(
            "telegram sendMessage failed (ConnectionTimeout) after 1 of 3 parts were delivered"
                .to_string()
        )
    );
}

#[test]
fn a_lone_poll_failure_is_retried_quietly() {
    let mut poller = Poller::default();
    assert_eq!(poller.record(0, &ok(json!([])), 1_000).1, None);
    // One connect timeout: no record, still healthy, tried again in a second.
    let (_, notice) = poller.record(1_000, &Err("ConnectionTimeout".to_string()), 1_000);
    assert_eq!(notice, None);
    assert_eq!(poller.health(1_000), Health::Healthy);
    assert_eq!(poller.next_at_ms(), 2_000);
    // It worked again: nothing to say.
    assert_eq!(poller.record(2_000, &ok(json!([])), 1_000).1, None);

    // Two in a row is an outage: reported once, and once when it ends.
    poller.record(3_000, &Err("ConnectionTimeout".to_string()), 1_000);
    let (_, notice) = poller.record(4_000, &Err("ConnectionTimeout".to_string()), 1_000);
    assert!(matches!(
        notice,
        Some(Notice::Failed {
            trouble: Trouble::Unreachable,
            ..
        })
    ));
    assert_eq!(poller.health(4_000), Health::Unhealthy);
    assert_eq!(
        poller.record(6_000, &Err("DnsError".to_string()), 1_000).1,
        None
    );
    let (_, notice) = poller.record(10_000, &ok(json!([])), 1_000);
    assert_eq!(
        notice,
        Some(Notice::Recovered {
            after: Trouble::Unreachable
        })
    );
    assert_eq!(poller.health(10_000), Health::Healthy);
    assert!(Trouble::Unreachable.is_transient() && !Trouble::Unauthorized.is_transient());
}

#[test]
fn slow_requests_do_not_run_back_to_back() {
    // Each request takes 800 ms, as it does over a real connection. The gap
    // counts from the answer, so there is one request every 1.8 s, not one a
    // second with the instance busy most of the time.
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script {
        call_ms: 800,
        ..Script::default()
    };
    let mut session = session();
    for step in 0..100 {
        api.now = step * 100;
        session.next_message(&mut api, &cfg);
    }
    let starts: Vec<u64> = api.calls.iter().map(|(at, _, _)| *at).collect();
    assert_eq!(starts, vec![0, 1_800, 3_600, 5_400, 7_200, 9_000]);
}

#[test]
fn a_long_poll_leaves_the_instance_free_for_both_chats_and_health() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([
        text_update(1, 5, 1, "one"),
        text_update(2, 7, 2, "two")
    ]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().reply_target,
        "5"
    );
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().reply_target,
        "7"
    );
    api.delay("getUpdates", 30_000);
    api.updates(json!([text_update(3, 7, 3, "three")]));
    assert!(session.next_message(&mut api, &cfg).is_none());
    for at in (0..30_000).step_by(500) {
        api.now = at;
        assert!(!session.needs_service(api.now_ms()));
        assert_eq!(session.health(at), Health::Healthy);
    }
    // Neither turn had to signal completion. A late or unsolicited send
    // goes through with the same request still on the wire.
    for chat in ["7", "5", "9"] {
        deliver(&mut api, TextStyle::Plain, chat, "reply", &[]).unwrap();
    }
    assert_eq!(api.count("getUpdates"), 2);
    assert_eq!(api.bodies("getUpdates")[1]["timeout"], IDLE_TIMEOUT_SECS);
    assert_eq!(api.bodies("getUpdates")[1]["offset"], 3);
    assert_eq!(api.slept_ms, 0);
    api.now = 30_000;
    assert!(session.needs_service(api.now_ms()));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "three"
    );
}

#[test]
fn a_stalled_probe_backs_off_from_the_error_and_rebuild_starts_fresh() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut first = session();
    api.delay("getUpdates", 12_000);
    api.answer("getUpdates", Err("receive request timed out".into()));
    assert!(first.next_message(&mut api, &cfg).is_none());
    assert_eq!(first.health(0), Health::Unhealthy);
    api.now = 12_000;
    assert!(first.next_message(&mut api, &cfg).is_none());
    assert_eq!(first.poller.next_at_ms(), 13_000);
    api.now = 13_000;
    api.updates(json!([
        text_update(40, 5, 1, "one"),
        text_update(41, 5, 2, "two")
    ]));
    assert_eq!(first.next_message(&mut api, &cfg).unwrap().content, "one");
    drop(first);
    let mut rebuilt = session();
    api.updates(json!([
        text_update(40, 5, 1, "one"),
        text_update(41, 5, 2, "two")
    ]));
    assert_eq!(rebuilt.next_message(&mut api, &cfg).unwrap().content, "one");
    assert_eq!(api.bodies("getUpdates")[2]["offset"], 0);
    assert_eq!(api.bodies("getUpdates")[2]["timeout"], 0);
    assert_eq!(rebuilt.next_message(&mut api, &cfg).unwrap().content, "two");
}

#[test]
fn a_prompt_adopts_the_outstanding_poll_and_keeps_the_next_chats_message() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    session.next_message(&mut api, &cfg);
    api.now = 1000;
    api.delay("getUpdates", 350);
    api.updates(json!([
        text_update(1, 7, 12, "meanwhile"),
        press(2, "approval:id:approve", 5, 5)
    ]));
    session.next_message(&mut api, &cfg);
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    assert_eq!(api.now, 1350);
    assert_eq!(api.count("getUpdates"), 2);
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "meanwhile"
    );
}

#[test]
fn a_pending_poll_can_outlive_a_prompt_and_a_backoff_cannot_be_bypassed() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    session.next_message(&mut api, &cfg);
    api.now = 1000;
    api.delay("getUpdates", 10_000);
    api.answer("getUpdates", flood(17));
    session.next_message(&mut api, &cfg);
    assert!(session
        .request_approval(&mut api, &cfg, "5", &shell_request(), "id")
        .is_err());
    assert_eq!(api.now, 6000);
    assert_eq!(api.count("getUpdates"), 2);
    api.now = 11_000;
    session.next_message(&mut api, &cfg);
    assert!(session
        .request_approval(&mut api, &cfg, "5", &shell_request(), "next")
        .is_err());
    assert_eq!(api.count("getUpdates"), 2);
    assert_eq!(session.poller.next_at_ms(), 28_000);
}

#[test]
fn gathering_an_album_shortens_only_the_followup_requests() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    let mut a = photo_update(1, 10);
    a["message"]["media_group_id"] = json!("album");
    let mut b = a.clone();
    b["update_id"] = json!(2);
    b["message"]["message_id"] = json!(2);
    api.updates(json!([a])).updates(json!([b]));
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 200;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.delay("getUpdates", 1000);
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 1200;
    let message = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(message.content.matches("[Photo]").count(), 2);
    session.next_message(&mut api, &cfg);
    let waits: Vec<_> = api
        .bodies("getUpdates")
        .iter()
        .map(|body| body["timeout"].as_u64().unwrap())
        .collect();
    assert_eq!(waits, [0, 1, 1, IDLE_TIMEOUT_SECS]);
}

#[test]
fn file_and_command_io_yield_while_another_chat_sends() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([photo_update(1, 10)]));
    api.delay("setMyCommands", 1000);
    api.delay("download", 2000);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert!(session.next_message(&mut api, &cfg).is_none());
    deliver(&mut api, TextStyle::Plain, "7", "reply", &[]).unwrap();
    api.now = 1000;
    api.now_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 2000;
    api.now_ms();
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    assert_eq!(api.count("getFile"), 1);
    assert_eq!(api.count("setMyCommands"), 1);
    assert_eq!(api.slept_ms, 0);
}

#[test]
fn reclaiming_a_connection_retries_the_same_offset_without_an_outage() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([text_update(12, 5, 99, "hello")]));
    session.next_message(&mut api, &cfg);
    api.answer("getUpdates", Err(PREEMPTED.into()));
    session.next_message(&mut api, &cfg);
    session.next_message(&mut api, &cfg);
    assert_eq!(api.bodies("getUpdates")[1], api.bodies("getUpdates")[2]);
    assert!(session.events.is_empty());
    assert_eq!(session.health(0), Health::Healthy);
}

#[test]
fn a_blocked_or_unauthorized_send_does_not_repeat_without_formatting() {
    for code in [401, 403] {
        let mut api = Script::default();
        api.answer("sendMessage", refused(code, "access refused"));
        assert!(deliver(&mut api, TextStyle::Markdown, "5", "no access", &[]).is_err());
        assert_eq!(api.count("sendMessage"), 1);
    }
}

#[test]
fn only_an_unsent_slot_refusal_releases_background_connections() {
    let connections = ReceiveConnections::<ApiReply>::default();
    let mut api = Script::default();
    api.delay("getUpdates", 30_000);
    let mut poll = connections.track(api.begin("getUpdates", &json!({})));
    assert!(inspect(&mut poll).is_pending());
    api.answer("sendMessage", Err("ConnectionReadTimeout".into()));
    assert!(connections
        .foreground(|| api.call("sendMessage", &json!({})))
        .is_err());
    assert_eq!(api.count("sendMessage"), 1);
    assert!(inspect(&mut poll).is_pending());
    api.answer("sendMessage", Err("ConnectionLimitReached".into()));
    assert!(connections
        .foreground(|| api.call("sendMessage", &json!({})))
        .is_ok());
    assert_eq!(api.count("sendMessage"), 3);
    assert_eq!(inspect(&mut poll), Poll::Ready(Err(PREEMPTED.into())));
    assert!(!connections.release());
}

#[test]
fn refreshing_the_same_bots_token_keeps_the_batch_and_clears_the_park() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([
        text_update(1, 5, 1, "one"),
        text_update(2, 7, 2, "two")
    ]));
    assert_eq!(session.next_message(&mut api, &cfg).unwrap().content, "one");
    session.refresh_token();
    assert_eq!(session.next_message(&mut api, &cfg).unwrap().content, "two");
    api.answer("getUpdates", refused(401, "Unauthorized"));
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(session.poller.next_at_ms(), PARK_FIRST_PROBE_MS);
    session.refresh_token();
    api.updates(json!([text_update(3, 5, 3, "three")]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "three"
    );
    assert_eq!(api.bodies("getUpdates")[2]["offset"], 3);
    assert_eq!(session.health(0), Health::Healthy);
}

#[test]
fn a_private_chat_in_mention_only_mode_needs_no_identity_lookup() {
    let cfg = TelegramConfig {
        mention_only: true,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([text_update(1, 5, 1, "hi")]));
    api.delay("getUpdates", 50);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 50;
    assert_eq!(session.health(api.now_ms()), Health::Healthy);
    assert_eq!(session.next_message(&mut api, &cfg).unwrap().content, "hi");
    assert_eq!(api.count("getMe"), 0);
}

#[test]
fn a_burst_during_approval_keeps_its_messages_and_can_still_reach_the_button() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    for batch in 0..3 {
        let updates: Vec<_> = (1..=100)
            .map(|i| {
                let id = batch * 100 + i;
                text_update(id, 7, id, "meanwhile")
            })
            .collect();
        api.updates(json!(updates));
    }
    api.updates(json!([press(301, "approval:id:approve", 5, 5)]));
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    assert_eq!(api.count("getUpdates"), 4);
    assert_eq!(session.inbox.len(), 300);
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().id,
        "telegram_7_1"
    );
    assert_eq!(api.count("getUpdates"), 4);
}

#[test]
fn an_idle_minute_costs_one_startup_probe_and_two_long_polls() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    for ms in [0, 30_000, 30_000] {
        api.delay("getUpdates", ms);
    }
    for ms in (0..60_000).step_by(500) {
        api.now = ms;
        if session.needs_service(api.now_ms()) {
            assert!(session.next_message(&mut api, &cfg).is_none());
        }
        assert_eq!(session.health(ms), Health::Healthy);
    }
    let waits: Vec<_> = api
        .bodies("getUpdates")
        .iter()
        .map(|b| b["timeout"].as_u64().unwrap())
        .collect();
    assert_eq!(waits, [0, IDLE_TIMEOUT_SECS, IDLE_TIMEOUT_SECS]);
    assert_eq!(api.count("getMe"), 0);
}
