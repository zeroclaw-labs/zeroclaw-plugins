//! Host tests for everything that talks to the Bot API: polling and backoff,
//! the queue to the host, sending, drafts, reactions and approvals. The API
//! is a script with its own clock, so no test needs a network or waits.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::future::{poll_fn, ready};
use std::rc::Rc;
use std::task::Poll;

use serde_json::{json, Value};
use telegram::api::{
    encode_file_path, inspect, multipart_body, multipart_content_type, not_sent, pick_boundary,
    split_http_url, ApiReply, BotApi, FilePart, Pending, ReceiveCall, ReceiveConnections,
    PREEMPTED, RETRY_PAUSE_MS,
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
use telegram::session::{Event, Session, MAX_FETCH_ATTEMPTS, STRANGER_NOTICE_GAP_MS};
use telegram::telegram::{
    sniff_image, Attachment, BotIdentity, MediaKind, StreamMode, TelegramConfig, TextStyle,
};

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
    receive_until_ms: Option<u64>,
    answers: HashMap<String, VecDeque<Answer>>,
    clock: Rc<Cell<u64>>,
    clock_reads: Cell<usize>,
    delays: HashMap<String, VecDeque<u64>>,
    /// `(time, method, body)` for every call.
    calls: Vec<(u64, String, Value)>,
    uploads: Vec<Upload>,
    /// Telegram retains these until a request actually confirms them.
    backlog: Vec<Value>,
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
    fn receive_time_left(&self) -> bool {
        self.receive_until_ms.is_none_or(|until| self.now < until)
    }

    fn now_ms(&self) -> u64 {
        self.clock_reads.set(self.clock_reads.get() + 1);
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
            "getUpdates" => {
                let offset = body["offset"].as_i64().unwrap();
                self.backlog
                    .retain(|update| update["update_id"].as_i64().unwrap() >= offset);
                ok(json!(self
                    .backlog
                    .iter()
                    .take(body["limit"].as_u64().unwrap() as usize)
                    .collect::<Vec<_>>()))
            }
            "sendMessage" if body.get("reply_markup").is_some() => ok(json!({ "message_id": 900 })),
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

/// Receive requests compete for a lease after resolution. Only the winner
/// reaches the scripted server, and dropping its future releases the slot.
#[derive(Default)]
struct OneSlot {
    script: Rc<RefCell<Script>>,
    slot: Rc<()>,
    refusals: Rc<RefCell<Vec<String>>>,
    resolve_ms: u64,
}

impl OneSlot {
    fn start<T: 'static>(
        &self,
        method: String,
        send: impl FnOnce(&mut Script) -> Pending<T> + 'static,
    ) -> Pending<T> {
        let script = self.script.clone();
        let refusals = self.refusals.clone();
        let slot = Rc::downgrade(&self.slot);
        let resolved_at = self.now_ms() + self.resolve_ms;
        Box::pin(async move {
            poll_fn(|_| {
                if script.borrow().now >= resolved_at {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            if slot.strong_count() > 1 {
                refusals.borrow_mut().push(method);
                return Err("ConnectionLimitReached".into());
            }
            let _lease = slot.upgrade().unwrap();
            let request = send(&mut script.borrow_mut());
            request.await
        })
    }

    fn at(&self, now: u64) {
        let mut script = self.script.borrow_mut();
        script.now = now;
        script.clock.set(now);
    }
}

impl BotApi for OneSlot {
    fn now_ms(&self) -> u64 {
        self.script.borrow().now_ms()
    }
    fn receive_time_left(&self) -> bool {
        self.script.borrow().receive_time_left()
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.script.borrow_mut().sleep_ms(ms);
    }
    fn call(&mut self, method: &str, body: &Value) -> Answer {
        self.script.borrow_mut().call(method, body)
    }
    fn upload(&mut self, method: &str, fields: &[(&str, String)], file: &FilePart<'_>) -> Answer {
        self.script.borrow_mut().upload(method, fields, file)
    }
    fn begin(&mut self, method: &str, body: &Value) -> Pending<ApiReply> {
        let method = method.to_owned();
        let body = body.clone();
        self.start(method.clone(), move |api| api.begin(&method, &body))
    }
    fn download(&mut self, file_path: &str, max_bytes: u64) -> Pending<Vec<u8>> {
        let path = file_path.to_owned();
        self.start("download".into(), move |api| api.download(&path, max_bytes))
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
    // 4 s of asking. The probe at 0 is followed at once by the first request
    // that waits. Further empty answers are spaced by the configured second.
    assert_eq!(api.count("getUpdates"), 5);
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
            BACKOFF_CEILING_MS,
            BACKOFF_CEILING_MS,
            BACKOFF_CEILING_MS,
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
fn a_mention_only_batch_handles_private_text_group_mentions_and_buttons_together() {
    let mut cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        register_commands: false,
        ..TelegramConfig::default()
    };
    let group = |id, text| {
        let mut update = text_update(id, 42, id, text);
        update["message"]["chat"] = json!({"id": -7, "type": "group"});
        update
    };
    let mut api = Script::default();
    api.updates(json!([
        text_update(1, 7, 1, "private"),
        press(2, "approval:gone:approve", 7, 7),
        group(3, "@zc_bot ping"),
    ]));
    let mut session = session();
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "private"
    );
    assert_eq!(session.poller.offset(), 3); // the button was handled in the same pass
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "@zc_bot ping"
    );
    assert_eq!(api.methods(), ["getUpdates", "answerCallbackQuery"]);
    assert_eq!(
        api.bodies("answerCallbackQuery")[0]["callback_query_id"],
        "cb2"
    );

    cfg.bot_username = Some("new_bot".into());
    api.updates(json!([group(4, "@zc_bot ping"), group(5, "/new@new_bot")]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().update_ids,
        [5]
    );
    assert_eq!(session.poller.offset(), 6);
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
fn a_ready_file_is_delivered_in_the_same_call() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 100)]));
    api.downloads.push_back(Ok(vec![1, 2, 3]));
    let mut session = session();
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
    for attempt in 1..MAX_FETCH_ATTEMPTS {
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(api.count("getFile"), attempt as usize);
        api.now += RETRY_PAUSE_MS;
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
    assert!(session.next_message(&mut api, &cfg).is_some());
    let refused_file = session.next_message(&mut api, &cfg).expect("delivered");
    assert!(refused_file
        .content
        .contains("400: Bad Request: file is too big"));
    assert_eq!(api.count("getFile"), 2);
}

#[test]
fn skipped_file_events_keep_names_and_telegram_descriptions_out_of_the_log() {
    let cfg = TelegramConfig {
        download_media: true,
        max_media_mb: 1,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let name = "mailto:receipts@example.org";
    let mut doc = text_update(1, 5, 1, "");
    doc["message"]["document"] = json!({"file_id":"d","file_name":name,"file_size":2_000_000});
    let audio = |id, name: &str| {
        let mut track = text_update(id, 5, id, "");
        track["message"]["audio"] = json!({"file_id":format!("a{id}"),"file_name":name});
        track["message"]["media_group_id"] = json!("tracks");
        track
    };
    let mut api = Script::default();
    api.updates(json!([doc, audio(2, "private.mp3"), audio(3, "other.mp3")]));
    let mut refusal = flood(90).unwrap();
    refusal.body["description"] = json!("private.mp3 is unavailable");
    api.answer("getFile", Ok(refusal));
    let mut session = session();
    let doc = session.next_message(&mut api, &cfg).unwrap();
    assert!(doc.content.contains(&format!("({name} was not fetched:")));
    api.now = 700;
    let album = session.next_message(&mut api, &cfg).unwrap();
    assert!(album.content.contains("(private.mp3 was not fetched: 429"));
    assert!(album
        .content
        .contains("(other.mp3 was not fetched: getFile cooldown)"));
    assert_eq!(
        session.events,
        [
            Event::MediaSkipped {
                kind: MediaKind::Document,
                size: Some(2_000_000),
                reason: "larger than the 1 MB limit".into()
            },
            Event::MediaSkipped {
                kind: MediaKind::Audio,
                size: None,
                reason: "getFile answered 429".into()
            },
            Event::MediaSkipped {
                kind: MediaKind::Audio,
                size: None,
                reason: "getFile cooldown".into()
            },
        ]
    );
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
fn a_flood_limited_draft_keeps_its_visible_text_and_waits_before_editing_again() {
    for (retry_after, wait_ms) in [(3, 3_000), (90, 60_000)] {
        let mut api = Script::default();
        let mut drafts = Drafts::default();
        api.answer("sendMessage", ok(json!({"message_id": 321})));
        send_draft(&mut api, &mut drafts, "5", "visible").unwrap();

        api.now = 1_000;
        api.call_ms = 20;
        api.answer("editMessageText", flood(retry_after));
        update_draft(&mut api, &mut drafts, 1_000, "5", "321", "next").unwrap();
        let resume_at = 1_020 + wait_ms;
        for (at, text) in [(1_020, "next"), (resume_at - 1, "newer")] {
            api.now = at;
            update_draft(&mut api, &mut drafts, 1_000, "5", "321", text).unwrap();
        }
        assert_eq!(api.count("editMessageText"), 1);

        // The same message id in another chat has its own timer.
        api.call_ms = 0;
        update_draft(&mut api, &mut drafts, 1_000, "6", "321", "other chat").unwrap();
        assert_eq!(api.count("editMessageText"), 2);

        api.now = resume_at;
        update_draft(&mut api, &mut drafts, 1_000, "5", "321", "visible").unwrap();
        assert_eq!(api.count("editMessageText"), 2);
        update_draft(&mut api, &mut drafts, 1_000, "5", "321", "next").unwrap();
        let edits = api.bodies("editMessageText");
        assert_eq!(edits.len(), 3);
        assert_eq!(
            edits[2],
            &json!({ "chat_id": "5", "message_id": 321, "text": "next" })
        );
        assert_eq!(api.slept_ms, 0);
    }
}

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

    // Telegram already has the text. The next change waits the normal interval.
    api.now = 10_000;
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message is not modified"),
    );
    assert_eq!(
        update_draft(&mut api, &mut drafts, 1_000, "555", "321", "same"),
        Ok(())
    );
    api.now += 999;
    update_draft(&mut api, &mut drafts, 1_000, "555", "321", "next").expect("ok");
    assert_eq!(api.count("editMessageText"), 3);
    api.now += 1;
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

    // A missing draft needs a fresh send. Changing the formatting cannot restore it.
    let mut api = Script::default();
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
    .unwrap();
    assert_eq!(
        api.methods(),
        vec!["editMessageText", "deleteMessage", "sendMessage"]
    );

    // If the draft cannot be deleted either, nothing more is sent: the chat
    // must not show the reply twice.
    let mut api = Script::default();
    api.answer(
        "editMessageText",
        refused(400, "Bad Request: message can't be edited"),
    );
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
    .expect_err("the final text was never delivered");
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
fn approval_prompts_only_shorten_a_summary_that_exceeds_the_utf16_budget() {
    let mut request = shell_request();
    let plain_header = "🔧 Tool approval required\n\nTool call 2 of 3\nTool: shell\n";
    let html_header =
        "🔧 <b>Tool approval required</b>\n\nTool call 2 of 3\nTool: <code>shell</code>\n";
    let footer = "\n\nTap a button below:";
    assert_eq!(
        request.plain(),
        format!("{plain_header}rm -rf <build>{footer}")
    );
    assert_eq!(
        request.html(),
        format!("{html_header}rm -rf &lt;build&gt;{footer}")
    );

    let available = 4_096 - plain_header.encode_utf16().count() - footer.encode_utf16().count();
    request.arguments_summary = "a".repeat(available);
    assert_eq!(
        request.plain(),
        format!("{plain_header}{}{footer}", request.arguments_summary)
    );

    request.arguments_summary = "<🦀".repeat(5_000);
    let plain = request.plain();
    assert!((4_095..=4_096).contains(&plain.encode_utf16().count()));
    let summary = plain
        .strip_prefix(plain_header)
        .unwrap()
        .strip_suffix(footer)
        .unwrap();
    let prefix = summary.strip_suffix('…').unwrap();
    assert!(request.arguments_summary.starts_with(prefix));
    assert_eq!(
        request.html(),
        format!("{html_header}{}{footer}", summary.replace('<', "&lt;"))
    );
}

#[test]
fn an_approval_with_a_tool_name_that_cannot_fit_fails_before_posting() {
    let mut request = shell_request();
    request.tool_name = "x".repeat(4_096);
    let mut api = Script::default();
    assert_eq!(
        session().request_approval(&mut api, &TelegramConfig::default(), "5", &request, "id"),
        Err("telegram: tool name is too long for an approval prompt".into())
    );
    assert!(api.calls.is_empty());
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

    assert_eq!(api.count("editMessageText"), 0);
    assert_eq!(api.count("answerCallbackQuery"), 0);
    // A message that arrived during the wait is delivered afterwards.
    let queued = session
        .next_message(&mut api, &cfg)
        .expect("queued during the wait");
    assert_eq!(queued.content, "meanwhile");
    session.next_message(&mut api, &cfg);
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
    // The probe is followed at once by the request that waits for the press.
    assert_eq!(api.slept_ms, 50);
    assert_eq!(api.bodies("getUpdates")[1]["timeout"], 19);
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
    let mut session = session();
    let outcome = session.request_approval(&mut api, &cfg, "-1001:12", &request, "id1");
    session.next_message(&mut api, &cfg);
    session.next_message(&mut api, &cfg);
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
    assert!(Session::default()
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
    session.next_message(&mut api, &cfg);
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
        Err("telegram sendMessage failed (ConnectionReadTimeout, delivery unknown; request not repeated)".to_string())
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
    // Each request takes 800 ms, as it does over a real connection, and is
    // answered empty. The first request that waits follows the probe at once.
    // After that the gap counts from the answer, so there is one request
    // every 1.8 s, not one a second with the instance busy most of the time.
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    for _ in 0..10 {
        api.delay("getUpdates", 800);
    }
    let mut session = session();
    for step in 0..100 {
        api.now = step * 100;
        session.next_message(&mut api, &cfg);
    }
    let starts: Vec<u64> = api.calls.iter().map(|(at, _, _)| *at).collect();
    assert_eq!(starts, vec![0, 800, 2_600, 4_400, 6_200, 8_000, 9_800]);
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
    api.updates(json!([]));
    api.delay("getUpdates", 0);
    api.delay("getUpdates", 1350);
    api.updates(json!([
        text_update(1, 7, 12, "meanwhile"),
        press(2, "approval:id:approve", 5, 5)
    ]));
    session.next_message(&mut api, &cfg);
    api.now = 1000;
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
    api.updates(json!([]));
    api.delay("getUpdates", 0);
    api.delay("getUpdates", 11_000);
    api.answer("getUpdates", flood(17));
    session.next_message(&mut api, &cfg);
    api.now = 1000;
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
    assert_eq!(api.count("getUpdates"), 1);
    api.now = 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 1400;
    api.delay("getUpdates", 1000);
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 2400;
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
    assert_eq!(api.count("setMyCommands"), 0);
    session.next_message(&mut api, &cfg);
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
    let mut poll =
        connections.track(api.begin("getUpdates", &json!({ "offset": 0, "limit": 100 })));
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
        bot_username: Some("zc_bot".into()),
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
fn an_approval_behind_a_full_page_times_out_without_losing_the_backlog() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut api = Script {
        backlog: (1..=300)
            .map(|id| text_update(id, 7, id, "meanwhile"))
            .collect(),
        ..Script::default()
    };
    api.backlog.push(press(301, "approval:id:approve", 5, 5));
    let mut session = session();
    assert!(session
        .request_approval(&mut api, &cfg, "5", &shell_request(), "id")
        .is_err());
    assert_eq!(api.count("getUpdates"), 1);
    assert_eq!(session.inbox.len(), 100);
    for id in 1..=300 {
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().id,
            format!("telegram_7_{id}")
        );
    }
    assert_eq!(api.count("getUpdates"), 3);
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

#[test]
fn rebuild_replays_an_album_while_its_file_and_an_approval_are_pending() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut album = photo_update(40, 10);
    album["message"]["media_group_id"] = json!("g");
    let mut api = Script {
        backlog: vec![
            json!({"update_id": 39}),
            album,
            text_update(45, 7, 2, "other chat"),
        ],
        ..Script::default()
    };
    let mut first = session();
    assert_eq!(
        first.next_message(&mut api, &cfg).unwrap().content,
        "other chat"
    );
    api.now = 700;
    api.delay("download", 2000);
    assert!(first.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 1);
    api.backlog.push(press(47, "approval:id:approve", 5, 5));
    assert_eq!(
        first.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    assert_eq!(
        api.bodies("getUpdates")
            .iter()
            .map(|b| b["offset"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [0, 40, 40]
    );
    drop(first);

    // The same server has already discarded everything below the offsets it saw.
    let mut rebuilt = session();
    assert_eq!(
        rebuilt.next_message(&mut api, &cfg).unwrap().content,
        "other chat"
    );
    api.now += 700;
    let photo = rebuilt
        .next_message(&mut api, &cfg)
        .expect("file handed over after rebuild");
    assert_eq!(photo.id, "telegram_5_40");
    assert_eq!(photo.attachments[0].data.as_slice(), b"bytes");
    api.now += 1000;
    rebuilt.next_message(&mut api, &cfg);
    assert_eq!(api.bodies("getUpdates").last().unwrap()["offset"], 48);
    assert!(api.backlog.is_empty());
}

#[test]
fn a_mention_admits_the_whole_album_and_its_chat_waits_in_order() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut a = photo_update(1, 10);
    a["message"]["media_group_id"] = json!("g");
    a["message"]["chat"] = json!({"id": -5, "type": "supergroup"});
    a["message"].as_object_mut().unwrap().remove("caption");
    let mut b = a.clone();
    b["update_id"] = json!(4);
    b["message"]["message_id"] = json!(4);
    b["message"]["caption"] = json!("@zc_bot look");
    let mut later = text_update(2, 5, 2, "@zc_bot later");
    later["message"]["chat"] = a["message"]["chat"].clone();
    let mut api = Script {
        backlog: vec![a, later, text_update(3, 7, 3, "another chat")],
        ..Script::default()
    };
    let mut session = session();
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "another chat"
    );
    api.backlog.push(b);
    api.now = 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 1400;
    let album = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(album.content, "[Photo]\n\n[Photo]\n\n@zc_bot look");
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "@zc_bot later"
    );
    assert_eq!(session.poller.offset(), 5);
}

#[test]
fn an_unaddressed_album_releases_its_offset_after_settlement() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut a = photo_update(31, 10);
    a["message"]["media_group_id"] = json!("g");
    a["message"]["chat"] = json!({"id": -5, "type": "group"});
    let mut api = Script::default();
    api.backlog.push(a);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(session.poller.offset(), 0);
    api.now = 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(session.poller.offset(), 32);
}

#[test]
fn a_poll_that_finishes_at_or_after_the_decision_deadline_cannot_approve() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    for call_ms in [2500, 2501, 5001] {
        let mut api = Script {
            call_ms,
            ..Script::default()
        };
        api.backlog.push(press(1, "approval:id:approve", 5, 5));
        let result = session().request_approval(&mut api, &cfg, "5", &shell_request(), "id");
        assert!(result.is_err());
        assert_eq!(api.bodies("editMessageText").len(), 1);
        assert_eq!(
            api.bodies("editMessageText")[0]["text"],
            "⏳ Approval timed out: shell"
        );
        assert!(!api
            .bodies("answerCallbackQuery")
            .iter()
            .any(|b| b["text"] == "✅ Approved"));
    }
}

#[test]
fn a_group_decision_requires_a_named_person_on_the_posted_message() {
    let mut cfg = TelegramConfig {
        approvers: vec!["*".into()],
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    assert!(session()
        .request_approval(&mut api, &cfg, "-5", &shell_request(), "id")
        .is_err());
    assert!(api.calls.is_empty());

    cfg.approvers.push("@user7".into());
    for result in [json!({}), json!({"message_id": 0})] {
        let mut missing = Script::default();
        missing.answer("sendMessage", ok(result));
        assert!(session()
            .request_approval(&mut missing, &cfg, "-5", &shell_request(), "id")
            .is_err());
        assert_eq!(missing.count("getUpdates"), 0);
    }
    let mut wrong_card = press(2, "approval:id:always", 7, -5);
    wrong_card["callback_query"]["message"]["message_id"] = json!(899);
    api.backlog = vec![
        press(1, "approval:id:always", 8, -5),
        wrong_card,
        press(3, "approval:id:deny", 7, -5),
    ];
    assert_eq!(
        session().request_approval(&mut api, &cfg, "-5", &shell_request(), "id"),
        Ok(Decision::Deny)
    );
    assert_eq!(api.count("answerCallbackQuery"), 2);
    assert!(api
        .bodies("answerCallbackQuery")
        .iter()
        .all(|b| b["text"] == "⚠️ Approval not accepted"));
}

#[test]
fn command_registration_yields_to_messages_and_retries_with_a_cap() {
    let cfg = TelegramConfig::default();
    for recover in [true, false] {
        let mut api = Script::default();
        let mut session = session();
        api.updates(json!([text_update(1, 5, 1, "first")]));
        api.answer("setMyCommands", refused(503, "unavailable"));
        if !recover {
            for _ in 0..3 {
                api.answer("setMyCommands", refused(503, "unavailable"));
            }
        }
        api.delay("setMyCommands", 2000);
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "first"
        );
        assert_eq!(api.count("setMyCommands"), 0);
        session.next_message(&mut api, &cfg);
        api.now = 1000;
        api.updates(json!([text_update(2, 5, 2, "during registration")]));
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "during registration"
        );
        for at in [2000, 6999, 7000, 12_000, 17_000, 22_000] {
            api.now = at;
            session.next_message(&mut api, &cfg);
            if at == 6999 {
                assert_eq!(api.count("setMyCommands"), 1);
            }
        }
        assert_eq!(api.count("setMyCommands"), if recover { 2 } else { 3 });
    }
}

#[test]
fn only_complete_success_envelopes_confirm_delivery() {
    let valid = br#"{"ok":true,"result":{"message_id":3}}"#;
    for (bytes, complete, over_limit, unknown) in [
        (valid.as_slice(), false, false, true),
        (valid.as_slice(), true, true, true),
        (b"not JSON".as_slice(), true, false, true),
        (
            br#"{"ok":false,"error_code":403,"description":"blocked"}"#.as_slice(),
            true,
            false,
            false,
        ),
    ] {
        let mut api = Script::default();
        let reply = ApiReply::from_http(200, bytes, complete, over_limit);
        api.answer("sendMessage", Ok(reply.clone()));
        let error = deliver(&mut api, TextStyle::Markdown, "5", "hello", &[]).unwrap_err();
        assert_eq!(error.contains("delivery unknown"), unknown);
        assert_eq!(api.count("sendMessage"), 1);
        api.answer("editMessageText", Ok(reply.clone()));
        assert!(finalize_draft(
            &mut api,
            &mut Drafts::default(),
            TextStyle::Markdown,
            "5",
            "3",
            "final"
        )
        .is_err());
        assert_eq!(api.count("editMessageText"), 1);
        assert_eq!(api.count("deleteMessage"), 0);
        api.answer("sendDocument", Ok(reply));
        let file = Attachment {
            file_name: "data.txt".into(),
            mime_type: None,
            data: vec![1],
        };
        assert!(deliver(&mut api, TextStyle::Plain, "5", "", &[file]).is_err());
        assert_eq!(api.uploads.len(), 1);
    }
}

#[test]
fn drafts_have_independent_clocks_and_report_refused_deletes() {
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    for (id, recipient) in [(22, "-5:1"), (23, "-5:2"), (24, "-5:2")] {
        api.answer("sendMessage", ok(json!({ "message_id": id })));
        send_draft(&mut api, &mut drafts, recipient, "").unwrap();
    }
    api.now = 1000;
    for (id, recipient) in [
        ("22", "-5:1"),
        ("23", "-5:2"),
        ("24", "-5:2"),
        ("24", "-5:2"),
    ] {
        update_draft(&mut api, &mut drafts, 1000, recipient, id, "so far").unwrap();
    }
    assert_eq!(api.count("editMessageText"), 3);
    api.answer("deleteMessage", refused(403, "bot is blocked"));
    assert!(cancel_draft(&mut api, &mut drafts, "-5:1", "22")
        .unwrap_err()
        .contains("403"));
    api.answer(
        "deleteMessage",
        refused(400, "Bad Request: message to delete not found"),
    );
    cancel_draft(&mut api, &mut drafts, "-5:1", "22").unwrap();
}

#[test]
fn drafts_and_sends_share_the_rendered_utf16_limit() {
    for (style, text) in [
        (TextStyle::Plain, "字".repeat(4096)),
        (TextStyle::Markdown, format!("**{}**", "🦀".repeat(2048))),
        (
            TextStyle::Raw("HTML"),
            format!("<b>{}</b>", "&amp;".repeat(4096)),
        ),
        (
            TextStyle::Raw("MarkdownV2"),
            format!("[{}](https://example.org)", "字".repeat(4096)),
        ),
    ] {
        let mut api = Script::default();
        finalize_draft(&mut api, &mut Drafts::default(), style, "5", "22", &text).unwrap();
        deliver(&mut api, style, "5", &text, &[]).unwrap();
        assert_eq!(api.methods(), ["editMessageText", "sendMessage"]);
    }
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    let long = "🦀".repeat(2049);
    send_draft(&mut api, &mut drafts, "5", &long).unwrap();
    update_draft(&mut api, &mut drafts, 0, "5", "22", &long).unwrap();
    finalize_draft(&mut api, &mut drafts, TextStyle::Plain, "5", "22", &long).unwrap();
    assert_eq!(
        api.methods(),
        [
            "sendMessage",
            "editMessageText",
            "deleteMessage",
            "sendMessage",
            "sendMessage"
        ]
    );
    assert_eq!(
        api.bodies("editMessageText")[0]["text"]
            .as_str()
            .unwrap()
            .encode_utf16()
            .count(),
        4096
    );
    for body in api.bodies("sendMessage") {
        assert!(body["text"].as_str().unwrap().encode_utf16().count() <= 4096);
    }
}

#[test]
fn a_file_url_in_a_final_draft_is_sent_as_a_file() {
    let mut api = Script::default();
    finalize_draft(
        &mut api,
        &mut Drafts::default(),
        TextStyle::Plain,
        "5",
        "22",
        "https://example.org/report.pdf",
    )
    .unwrap();
    assert_eq!(api.methods(), ["deleteMessage", "sendDocument"]);
}

#[test]
fn a_missing_sender_is_skipped_even_with_wildcard_admission() {
    for allowed_users in [vec![], vec!["*".into()]] {
        let mut api = Script::default();
        for (i, from) in [
            Value::Null,
            json!({}),
            json!({"username":"   "}),
            json!({"username":"unknown"}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut update = text_update(i as i64 + 1, 5, 1, "unattributed");
            update["message"]["from"] = from;
            api.backlog.push(update);
        }
        api.backlog.push(text_update(5, 5, 2, "identified"));
        let cfg = TelegramConfig {
            allowed_users,
            ..TelegramConfig::default()
        };
        let mut session = session();
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "identified"
        );
        assert_eq!(session.poller.offset(), 6);
    }
}

#[test]
fn a_fallback_requires_a_definitive_refusal_of_the_requested_format_or_file() {
    for failure in [
        refused(400, "chat not found"),
        refused(502, "bad gateway"),
        flood(60),
        Err("ConnectionReadTimeout".into()),
    ] {
        let mut api = Script::default();
        api.answer("sendMessage", failure.clone());
        assert!(deliver(&mut api, TextStyle::Markdown, "5", "**hello**", &[]).is_err());
        assert_eq!(api.count("sendMessage"), 1);
        api.answer("sendMessage", failure.clone());
        assert!(session()
            .request_approval(
                &mut api,
                &TelegramConfig::default(),
                "5",
                &shell_request(),
                "id"
            )
            .is_err());
        assert_eq!(api.count("sendMessage"), 2);
        api.answer("sendDocument", failure);
        assert!(deliver(
            &mut api,
            TextStyle::Plain,
            "5",
            "https://example.org/report.pdf",
            &[]
        )
        .is_err());
        assert_eq!(api.count("sendDocument"), 1);
        assert_eq!(api.count("sendMessage"), 2);
    }
}

#[test]
fn an_unstructured_get_file_refusal_retries_and_keeps_the_file() {
    for status in [400, 403] {
        let cfg = TelegramConfig {
            download_media: true,
            ..TelegramConfig::default()
        };
        let mut api = Script::default();
        api.updates(json!([photo_update(3, 10)]));
        api.answer(
            "getFile",
            Ok(ApiReply::from_http(status, b"proxy error", true, false)),
        );
        api.answer(
            "getFile",
            Ok(ApiReply {
                status,
                body: json!({"result": {"file_path": "untrusted"}}),
            }),
        );
        let mut session = session();
        for _ in 0..2 {
            assert!(session.next_message(&mut api, &cfg).is_none());
            api.now += RETRY_PAUSE_MS;
        }
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().attachments[0]
                .data
                .as_slice(),
            b"bytes"
        );
        assert_eq!(api.count("getFile"), 3);
    }
}

#[test]
fn a_full_page_keeps_a_later_album_open_until_its_siblings_are_visible() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let photo = |id, group| {
        let mut photo = photo_update(id, 10);
        photo["message"]["media_group_id"] = json!(group);
        photo
    };
    api.backlog.push(photo(1, "first"));
    api.backlog
        .extend((2..100).map(|id| json!({"update_id": id})));
    api.backlog.extend([photo(100, "next"), photo(101, "next")]);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 700;
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().id,
        "telegram_5_1"
    );
    api.now = 1400;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["offset"], 100);
    api.now = 2100;
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().update_ids,
        [100, 101]
    );
}

#[test]
fn an_album_reply_uses_its_shared_caption_and_needs_a_supported_member() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    for has_photo in [true, false] {
        let mut a = photo_update(1, 10);
        a["message"]["media_group_id"] = json!("g");
        a["message"]["chat"] = json!({"id": -5, "type": "group"});
        a["message"]["reply_to_message"] = json!({"from": {"id": 999}});
        let mut b = a.clone();
        b["update_id"] = json!(2);
        b["message"]["message_id"] = json!(2);
        b["message"]["caption"] = json!("shared words");
        b["message"].as_object_mut().unwrap().remove("photo");
        b["message"]
            .as_object_mut()
            .unwrap()
            .remove("reply_to_message");
        b["message"]["video"] = json!({"file_id": "v"});
        if has_photo {
            a["message"].as_object_mut().unwrap().remove("caption");
        } else {
            a["message"].as_object_mut().unwrap().remove("photo");
            a["message"]["video"] = json!({"file_id":"v1"});
            a["message"]["caption"] = json!("@zc_bot");
        }
        let mut api = Script {
            backlog: vec![a, b],
            ..Script::default()
        };
        let mut session = session();
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now = 700;
        let album = session.next_message(&mut api, &cfg);
        assert_eq!(album.is_some(), has_photo);
        assert_eq!(session.poller.offset(), 3);
    }
}

// ── what the comparison with the built-in channel showed ─────────────────────

#[test]
fn a_sender_who_is_not_allowed_is_told_once_in_a_private_chat() {
    let cfg = TelegramConfig {
        allowed_users: vec!["alice".to_string()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    // Twice from one stranger in private, once in a group, once from Alice.
    api.updates(json!([
        text_update(1, 2002, 1, "let me in"),
        text_update(2, 2002, 2, "hello?"),
        {"update_id": 3, "message": {"message_id": 3, "date": 0, "text": "anyone",
            "from": {"id": 2003}, "chat": {"id": -100500, "type": "supergroup"}}},
        // "Private" is Telegram's word for the chat, not a guess from its id.
        {"update_id": 5, "message": {"message_id": 5, "date": 0, "text": "odd",
            "from": {"id": 2004}, "chat": {"id": 2004, "type": "group"}}},
        {"update_id": 4, "message": {"message_id": 4, "date": 0, "text": "hi",
            "from": {"id": 7, "username": "alice"}, "chat": {"id": 7, "type": "private"}}},
    ]));
    let mut handed = Vec::new();
    for step in 0..8 {
        api.now = step * 100;
        handed.extend(session.next_message(&mut api, &cfg).map(|m| m.content));
    }
    assert_eq!(handed, vec!["hi"]);
    let notices = api.bodies("sendMessage");
    assert_eq!(notices.len(), 1, "one notice, not one per message");
    assert_eq!(notices[0]["chat_id"], "2002");
    assert_eq!(notices[0]["parse_mode"], "HTML");
    assert_eq!(
        notices[0]["text"],
        "🔐 This bot requires operator approval.\n\nAsk the operator to authorize this Telegram \
         account: 2002\n\nAfter the operator authorizes it, send your message again."
    );
    assert_eq!(
        session
            .events
            .iter()
            .filter(
                |event| matches!(event, Event::SenderNotAllowed { identity } if identity == "2002")
            )
            .count(),
        1
    );

    // A minute later the same person is told again, in the operator's words.
    let cfg = TelegramConfig {
        unauthorized_message: Some("Ask Jo to add {identity}.".to_string()),
        ..cfg
    };
    api.now = STRANGER_NOTICE_GAP_MS + 1_000;
    api.updates(json!([text_update(6, 2002, 6, "still here")]));
    for step in 0..6 {
        api.now += step * 100;
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    assert_eq!(api.bodies("sendMessage")[1]["text"], "Ask Jo to add 2002.");
}

#[test]
fn removing_a_queued_sender_confirms_their_text_or_photo_without_contacting_them() {
    for photo in [false, true] {
        let mut cfg = TelegramConfig {
            allowed_users: vec!["7".into(), "5".into()],
            register_commands: false,
            download_media: true,
            ..TelegramConfig::default()
        };
        let second = if photo {
            photo_update(2, 100)
        } else {
            text_update(2, 5, 2, "revoked")
        };
        let mut api = Script::default();
        api.backlog.extend([text_update(1, 7, 1, "first"), second]);
        let mut session = session();
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "first"
        );
        assert_eq!(session.inbox.len(), 1);
        cfg.allowed_users.pop();
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(session.poller.offset(), 3);
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(api.bodies("getUpdates")[1]["offset"], 3);
        assert_eq!(api.methods(), ["getUpdates", "getUpdates"]);
        assert!(session.events.is_empty());
    }
}

#[test]
fn a_revoked_album_releases_the_next_queued_sender_in_the_same_call() {
    let mut cfg = TelegramConfig {
        allowed_users: vec!["*".into()],
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut later = text_update(3, 7, 3, "still allowed");
    later["message"]["chat"] = json!({"id": -5, "type": "group"});
    let mut api = Script::default();
    api.backlog.extend([album_photo(1), album_photo(2), later]);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    cfg.allowed_users = vec!["7".into()];
    api.now = 700;
    let message = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(message.sender, "user7");
    assert_eq!(message.content, "still allowed");
    assert_eq!(session.poller.offset(), 4);
    assert_eq!(api.methods(), ["getUpdates", "getUpdates"]);
    assert!(session.events.is_empty());
}

#[test]
fn without_allowed_users_nobody_is_turned_away_here() {
    // The host's peer groups are the gate then, and the plugin cannot see them.
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([text_update(1, 2002, 1, "let me in")]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "let me in"
    );
    assert_eq!(api.count("sendMessage"), 0);
}

#[test]
fn receiving_and_reacting_in_partial_mode_do_not_send_typing() {
    let streaming = TelegramConfig {
        stream_mode: StreamMode::Partial,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([
        {"update_id": 1, "message": {"message_id": 1, "date": 0, "text": "in a topic",
            "is_topic_message": true, "message_thread_id": 77,
            "from": {"id": 5}, "chat": {"id": -100700, "type": "supergroup"}}},
    ]));
    assert_eq!(
        session.next_message(&mut api, &streaming).unwrap().content,
        "in a topic"
    );
    // Handing a message over shows nothing: the host may still turn its
    // sender away, and a stranger must not be shown that the bot is typing.
    for _ in 0..3 {
        api.now += 50;
        session.next_message(&mut api, &streaming);
    }
    assert_eq!(api.count("sendChatAction"), 0);

    for message in ["telegram_-100700_1", "telegram_-100700_1", "invalid"] {
        assert_eq!(
            add_reaction(&mut api, "-100700:77", message, "👀").is_ok(),
            message != "invalid"
        );
        session.next_message(&mut api, &streaming);
    }
    assert_eq!(api.count("setMessageReaction"), 2);
    assert_eq!(api.count("sendChatAction"), 0);
}

#[test]
fn what_a_person_is_shown_is_not_sent_again_after_an_interruption() {
    // A notice that was cut off may have arrived.
    let mut api = Script::default();
    api.answer("sendMessage", Err(PREEMPTED.into()));
    let mut notice = ReceiveCall::once("sendMessage", json!({ "chat_id": "1", "text": "x" }));
    assert_eq!(notice.step(&mut api), Poll::Ready(Err(PREEMPTED.into())));
    assert_eq!(api.count("sendMessage"), 1);

    // A lookup changes nothing at Telegram, so it is simply asked again.
    api.answer("getFile", Err(PREEMPTED.into()));
    let mut lookup = ReceiveCall::new("getFile", json!({"file_id": "photo"}));
    assert!(lookup.step(&mut api).is_pending());
    assert!(lookup.step(&mut api).is_ready());
    assert_eq!(api.count("getFile"), 2);
}

#[test]
fn a_notice_still_going_out_does_not_hold_up_messages_coming_in() {
    let cfg = TelegramConfig {
        allowed_users: vec!["alice".to_string()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.delay("sendMessage", 60_000); // the notice crawls
    api.updates(json!([text_update(1, 2002, 1, "let me in")]));
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now += 1_100;
    api.updates(json!([
        {"update_id": 2, "message": {"message_id": 2, "date": 0, "text": "hi",
            "from": {"id": 7, "username": "alice"}, "chat": {"id": 7, "type": "private"}}},
    ]));
    let mut handed = Vec::new();
    for _ in 0..4 {
        api.now += 100;
        handed.extend(session.next_message(&mut api, &cfg).map(|m| m.content));
    }
    assert_eq!(handed, vec!["hi"]);
    assert_eq!(api.count("sendMessage"), 1);
}

#[test]
fn a_fetched_photo_is_named_for_what_its_bytes_are() {
    let mut png = Attachment {
        file_name: "photo_5_1.jpg".to_string(),
        mime_type: Some("image/jpeg".to_string()),
        data: b"\x89PNG\r\n\x1a\n rest of the file".to_vec(),
    };
    png.name_as_image();
    assert_eq!(
        (png.file_name.as_str(), png.mime_type.as_deref()),
        ("photo_5_1.png", Some("image/png"))
    );
    assert_eq!(
        sniff_image(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some(("image/jpeg", "jpg"))
    );
    assert_eq!(sniff_image(b"GIF89a..."), Some(("image/gif", "gif")));
    assert_eq!(
        sniff_image(b"RIFF\0\0\0\0WEBPVP8 "),
        Some(("image/webp", "webp"))
    );
    // Bytes that say nothing leave the name and type as Telegram gave them.
    let mut other = Attachment {
        file_name: "photo_5_2.jpg".to_string(),
        mime_type: Some("image/jpeg".to_string()),
        data: b"not a picture".to_vec(),
    };
    other.name_as_image();
    assert_eq!(other.file_name, "photo_5_2.jpg");
    assert_eq!(sniff_image(b"RIFF"), None);
}

#[test]
fn the_first_long_poll_follows_the_probe_at_once() {
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.delay("getUpdates", 0);
    api.delay("getUpdates", 30_000);
    api.delay("getUpdates", 30_000);
    assert!(session.next_message(&mut api, &cfg).is_none());
    let polls = api.bodies("getUpdates");
    assert_eq!(polls.len(), 2);
    assert_eq!(
        (polls[0]["timeout"].as_u64(), polls[1]["timeout"].as_u64()),
        (Some(0), Some(30))
    );
    api.now = 30_000;
    assert!(session.needs_service(api.now_ms()));
    assert!(session.next_message(&mut api, &cfg).is_none());
    let starts: Vec<_> = api.calls.iter().map(|(at, _, _)| *at).collect();
    assert_eq!(starts, [0, 0, 30_000]);
}

#[test]
fn an_empty_probe_defers_its_successor_when_the_call_time_is_spent() {
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script {
        call_ms: 25,
        receive_until_ms: Some(25),
        ..Script::default()
    };
    let mut session = session();
    session.next_message(&mut api, &cfg);
    assert_eq!(api.count("getUpdates"), 1);
    assert!(session.poller.due(api.now));
    api.receive_until_ms = Some(api.now + 25);
    session.next_message(&mut api, &cfg);
    assert_eq!(api.bodies("getUpdates")[1]["timeout"], IDLE_TIMEOUT_SECS);
}

#[test]
fn notices_and_stale_buttons_leave_room_for_approval_feedback() {
    let cfg = TelegramConfig {
        allowed_users: vec!["5".into()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    let mut batch: Vec<_> = (1..=6)
        .map(|id| text_update(id, id + 20, id, "hi"))
        .collect();
    batch.extend((7..=30).map(|id| press(id, "approval:old:deny", 5, 5)));
    // These notices arrive after stale presses filled the ordinary queue.
    batch.extend((31..=32).map(|id| text_update(id, id + 20, id, "hi")));
    api.updates(json!(batch))
        .updates(json!([press(33, "approval:active:approve", 5, 5)]));
    session.next_message(&mut api, &cfg);
    assert_eq!(
        session
            .events
            .iter()
            .filter(|e| matches!(e, Event::SenderNotAllowed { .. }))
            .count(),
        6
    );
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "active"),
        Ok(Decision::Approve)
    );
    let before = api.calls.len();
    for _ in 0..40 {
        session.next_message(&mut api, &cfg);
    }
    let effects: Vec<_> = api.calls[before..]
        .iter()
        .filter(|(_, method, _)| method != "getUpdates")
        .collect();
    assert_eq!(effects[0].2["callback_query_id"], "cb33");
    assert_eq!(effects[1].1, "editMessageText");
    assert_eq!(api.count("sendMessage"), 7); // Six notices and the prompt.
    assert_eq!(api.count("answerCallbackQuery"), 7); // Six stale presses and the decision.
}

#[test]
fn file_retry_waits_for_telegram_then_finishes_the_remaining_album() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut files: Vec<_> = (1..=2).map(|id| photo_update(id, 10)).collect();
    for update in &mut files {
        update["message"]["media_group_id"] = json!("album");
    }
    let mut session = session();
    let mut api = Script::default();
    api.updates(json!(files));
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 700;
    api.answer("getFile", refused(502, "Bad Gateway"));
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 1);
    api.now += RETRY_PAUSE_MS;
    api.answer("getFile", flood(10));
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 2);
    api.now += 9999;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 2);
    api.now += 1;
    let album = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(api.count("getFile"), 4);
    assert_eq!(album.attachments.len(), 2);
}

#[test]
fn excessive_file_flood_wait_releases_the_album_and_skips_lookups_until_the_cap() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut files: Vec<_> = (1..=3).map(|id| photo_update(id, 10)).collect();
    for update in &mut files {
        update["message"]["media_group_id"] = json!("album");
    }
    files.push(text_update(4, 5, 4, "after album"));
    files.push(photo_update(5, 10));
    files.push(photo_update(6, 10));
    files.push(photo_update(7, 10));
    let mut api = Script::default();
    api.updates(json!(files));
    api.answer("getFile", ok(json!({"file_path":"kept.jpg"})));
    api.answer("getFile", flood(u64::MAX));
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 700;
    let album = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(album.attachments.len(), 1);
    assert!(album.content.contains("photo_5_2.jpg was not fetched: 429"));
    assert!(album
        .content
        .contains("photo_5_3.jpg was not fetched: getFile cooldown"));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "after album"
    );
    for (id, at) in [
        (5, 700),
        (6, 700 + telegram::poll::MAX_RATE_LIMIT_WAIT_MS - 1),
    ] {
        api.now = at;
        let skipped = session.next_message(&mut api, &cfg).unwrap();
        assert!(skipped.content.contains(&format!(
            "photo_5_{id}.jpg was not fetched: getFile cooldown"
        )));
        assert!(skipped.attachments.is_empty());
    }
    assert_eq!(api.count("getFile"), 2);
    api.now += 1;
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    assert_eq!(api.count("getFile"), 3);
}

#[test]
fn the_third_file_flood_wait_survives_message_handoff() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([
        photo_update(1, 10),
        photo_update(2, 10),
        photo_update(3, 10)
    ]));
    for _ in 0..3 {
        api.answer("getFile", flood(1));
    }
    let mut session = session();
    for _ in 0..2 {
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now += 1000;
    }
    let skipped = session.next_message(&mut api, &cfg).unwrap();
    assert!(skipped
        .content
        .contains("photo_5_1.jpg was not fetched: 429"));
    api.now += 999;
    let second = session.next_message(&mut api, &cfg).unwrap();
    assert!(second
        .content
        .contains("photo_5_2.jpg was not fetched: getFile cooldown"));
    assert_eq!(api.count("getFile"), 3);
    api.now += 1;
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    assert_eq!(api.count("getFile"), 4);
}

#[test]
fn flood_waits_over_ten_seconds_on_one_file_release_the_next_chat() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    for (first, last) in [(None, 11), (None, 90), (Some(6), 5)] {
        let mut api = Script::default();
        api.updates(json!([
            photo_update(1, 10),
            photo_update(2, 10),
            text_update(3, 7, 3, "hello")
        ]));
        let mut session = session();
        if let Some(wait) = first {
            api.answer("getFile", flood(wait));
            assert!(session.next_message(&mut api, &cfg).is_none());
            api.now += wait * 1000;
        }
        api.answer("getFile", flood(last));
        let skipped = session.next_message(&mut api, &cfg).unwrap();
        assert!(skipped
            .content
            .contains("photo_5_1.jpg was not fetched: 429"));
        let next = session.next_message(&mut api, &cfg).unwrap();
        assert!(next
            .content
            .contains("photo_5_2.jpg was not fetched: getFile cooldown"));
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "hello"
        );
        assert_eq!(api.count("getFile"), if first.is_some() { 2 } else { 1 });
        assert_eq!(api.slept_ms, 0);
        api.now += last * 1000;
        api.updates(json!([photo_update(4, 10)]));
        assert_eq!(
            session
                .next_message(&mut api, &cfg)
                .unwrap()
                .attachments
                .len(),
            1
        );
    }
}

#[test]
fn a_pending_file_connect_retry_is_inspected_once_per_call() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut session = session();
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 10)]));
    api.answer("getFile", Err("ConnectionRefused".into()));
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.clock_reads.set(0);
    api.now = RETRY_PAUSE_MS - 1;
    assert!(session.next_message(&mut api, &cfg).is_none());
    // Check the file deadline on entry and after stepping the pending connect retry once.
    assert_eq!(api.clock_reads.get(), 3);
    assert_eq!(api.count("getFile"), 1);
    api.now += 1;
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    assert_eq!(api.count("getFile"), 2);
}

#[test]
fn an_exhausted_listener_still_collects_a_file_and_skips_an_oversized_file() {
    let cfg = TelegramConfig {
        download_media: true,
        max_media_mb: 1,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    api.updates(json!([
        photo_update(1, 10),
        photo_update(2, 2 * 1024 * 1024)
    ]));
    api.delay("download", 50);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.receive_until_ms = Some(25);
    api.now = 50;
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    let skipped = session.next_message(&mut api, &cfg).unwrap();
    assert!(skipped.content.contains("larger than the 1 MB limit"));
    assert_eq!(api.count("getFile"), 1);
}

#[test]
fn a_spent_call_observes_a_download_timeout_and_only_advances_the_front_file() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut files: Vec<_> = (1..=2).map(|id| photo_update(id, 10)).collect();
    for file in &mut files {
        file["message"]["media_group_id"] = json!("g");
    }
    let mut api = Script::default();
    api.updates(json!(files));
    api.delay("download", 22_000);
    api.downloads
        .push_back(Err("receive request timed out".into()));
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.receive_until_ms = Some(725);
    api.now += 22_000;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now += RETRY_PAUSE_MS - 1;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 1);
    api.now += 1;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getFile"), 2);
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        2
    );
    assert_eq!(api.count("getFile"), 3);
}

#[test]
fn one_file_with_pending_headers_takes_two_more_listener_calls() {
    let cfg = TelegramConfig {
        download_media: true,
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([photo_update(1, 10)]));
    api.delay("getFile", 1);
    api.delay("download", 1);
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.receive_until_ms = Some(25);
    api.now = 500;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 1000;
    assert_eq!(
        session
            .next_message(&mut api, &cfg)
            .unwrap()
            .attachments
            .len(),
        1
    );
    assert_eq!(api.count("getFile"), 1);
    assert_eq!(api.slept_ms, 0);
}

#[test]
fn a_private_notice_requires_a_positive_sender_chat_and_a_deliverable_album_member() {
    let cfg = TelegramConfig {
        allowed_users: vec!["operator".into()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    let video = |id, chat| {
        json!({"update_id":id,"message":{
            "message_id":id,"from":{"id":chat},"chat":{"type":"private","id":chat},
            "media_group_id":"g","video":{"file_id":"v"},"caption":"caption"
        }})
    };
    let mut photo = photo_update(5, 10);
    photo["message"]["media_group_id"] = json!("g");
    api.updates(json!([
        text_update(1, 0, 1, "zero"),
        text_update(2, -7, 2, "negative"),
        video(3, 16),
        video(4, 5),
        photo
    ]));
    for _ in 0..4 {
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    let notices = api.bodies("sendMessage");
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0]["chat_id"], "5");
    assert_eq!(session.poller.offset(), 6);
}

#[test]
fn a_due_poll_gets_the_only_connection_before_a_queued_notice() {
    let cfg = TelegramConfig {
        allowed_users: vec!["5".into()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = OneSlot::default();
    let mut session = session();
    api.script
        .borrow_mut()
        .updates(json!([text_update(1, 7, 1, "stranger")]));
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.script.borrow_mut().delay("getUpdates", 100);
    api.script
        .borrow_mut()
        .updates(json!([text_update(2, 5, 2, "hello")]));
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.script.borrow().methods(), ["getUpdates", "getUpdates"]);
    assert_eq!(api.refusals.borrow().as_slice(), ["sendMessage"]);
    api.at(100);
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "hello"
    );
    api.at(RETRY_PAUSE_MS);
    session.next_message(&mut api, &cfg);
    assert_eq!(api.script.borrow().count("sendMessage"), 1);
}

#[test]
fn a_busy_slot_leaves_the_poll_due_and_preserves_health_and_offset() {
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = OneSlot::default();
    let mut session = session();
    api.script
        .borrow_mut()
        .updates(json!([text_update(10, 5, 1, "first")]));
    assert!(session.next_message(&mut api, &cfg).is_some());
    let occupied = api.slot.clone();
    for _ in 0..2 {
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert!(session.poller.due(api.now_ms()));
        assert_eq!(session.poller.trouble(), None);
        assert_eq!(session.health(api.now_ms()), Health::Healthy);
    }
    assert_eq!(
        api.refusals.borrow().as_slice(),
        ["getUpdates", "getUpdates"]
    );
    assert!(session.events.is_empty());
    drop(occupied);
    api.script
        .borrow_mut()
        .updates(json!([text_update(11, 5, 2, "second")]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "second"
    );
    assert_eq!(api.script.borrow().bodies("getUpdates")[1]["offset"], 11);
}

#[test]
fn command_registration_still_has_three_attempts_after_a_busy_long_poll() {
    let cfg = TelegramConfig::default();
    let mut api = OneSlot::default();
    let mut session = session();
    {
        let mut script = api.script.borrow_mut();
        script.delay("getUpdates", 0);
        script.delay("getUpdates", 30_000);
        for _ in 0..2 {
            script.answer("setMyCommands", refused(503, "unavailable"));
        }
    }
    for now in (0..30_000).step_by(500) {
        api.at(now);
        session.next_message(&mut api, &cfg);
    }
    assert_eq!(api.refusals.borrow().as_slice(), ["setMyCommands"]);
    assert_eq!(api.script.borrow().count("setMyCommands"), 0);
    assert!(session.events.is_empty());
    for now in [30_000, 35_000, 40_000, 45_000] {
        api.at(now);
        session.next_message(&mut api, &cfg);
    }
    let script = api.script.borrow();
    let attempts: Vec<_> = script
        .calls
        .iter()
        .filter(|(_, method, _)| method == "setMyCommands")
        .map(|(at, _, _)| *at)
        .collect();
    assert_eq!(attempts, [30_000, 35_000, 40_000]);
    assert_eq!(session.events.len(), 2);
}

#[test]
fn approval_feedback_keeps_its_connect_retry_across_slot_refusals() {
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut api = OneSlot::default();
    let mut session = session();
    api.script
        .borrow_mut()
        .updates(json!([press(1, "approval:id:approve", 5, 5)]));
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    api.script
        .borrow_mut()
        .answer("answerCallbackQuery", Err("ConnectionRefused".into()));
    // Each full idle poll would normally rearm immediately.
    for _ in 0..3 {
        api.script.borrow_mut().delay("getUpdates", 30_000);
    }
    for now in [0, 250, 500, 30_000] {
        api.at(now);
        session.next_message(&mut api, &cfg);
    }
    assert_eq!(api.script.borrow().count("answerCallbackQuery"), 1);
    for now in [30_250, 30_500, 60_250] {
        api.at(now);
        session.next_message(&mut api, &cfg);
    }
    assert_eq!(api.script.borrow().count("answerCallbackQuery"), 2);
    for now in [60_500, 60_750, 61_000, 90_500] {
        api.at(now);
        session.next_message(&mut api, &cfg);
    }
    assert_eq!(api.script.borrow().count("editMessageText"), 1);
    assert_eq!(
        api.refusals.borrow().as_slice(),
        [
            "answerCallbackQuery",
            "answerCallbackQuery",
            "answerCallbackQuery",
            "answerCallbackQuery",
            "answerCallbackQuery",
            "editMessageText",
            "editMessageText",
            "editMessageText"
        ]
    );
    assert!(session.events.is_empty());
}

#[test]
fn a_registration_releases_the_only_slot_while_an_album_is_gathering() {
    let cfg = TelegramConfig::default();
    let mut api = OneSlot::default();
    let mut album = photo_update(1, 10);
    album["message"]["media_group_id"] = json!("g");
    api.script
        .borrow_mut()
        .updates(json!([]))
        .updates(json!([album]));
    api.script.borrow_mut().delay("setMyCommands", 1200);
    let mut session = session();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.script.borrow().count("setMyCommands"), 1);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert!(session.inbox.gathering());
    api.resolve_ms = 10;
    for now in [700, 710, 1200] {
        api.at(now);
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    assert_eq!(api.refusals.borrow().as_slice(), ["getUpdates"]);
    // The request dispatched at 1200 acquires the newly freed lease at 1210.
    api.at(1210);
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().update_ids,
        [1]
    );
    assert_eq!(api.script.borrow().count("setMyCommands"), 1);
    assert!(session.events.is_empty());
}

fn decide_prompt(session: &mut Session, api: &mut Script, cfg: &TelegramConfig, id: i64) {
    let mut callback = press(id, &format!("approval:{id}:approve"), 5, 5);
    callback["callback_query"]["message"]["message_id"] = json!(900 + id);
    api.answer("sendMessage", ok(json!({"message_id":900 + id})));
    api.updates(json!([callback]));
    assert_eq!(
        session.request_approval(api, cfg, "5", &shell_request(), &id.to_string()),
        Ok(Decision::Approve)
    );
}

#[test]
fn a_spent_call_collects_updates_notices_and_approval_feedback() {
    let cfg = TelegramConfig {
        allowed_users: vec!["5".into()],
        register_commands: false,
        ..TelegramConfig::default()
    };
    let mut session = session();
    let mut api = OneSlot::default();
    api.script
        .borrow_mut()
        .updates(json!([press(1, "approval:id:approve", 5, 5)]));
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    {
        let mut script = api.script.borrow_mut();
        script.receive_until_ms = Some(25);
        script.updates(json!([
            text_update(2, 5, 2, "hello"),
            text_update(3, 7, 3, "stranger")
        ]));
        script.delay("getUpdates", 500);
        script.delay("answerCallbackQuery", 500);
        script.delay("sendMessage", 10);
    }
    api.at(50);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.refusals.borrow().as_slice(), ["answerCallbackQuery"]);
    api.at(550);
    assert!(session.needs_service(api.now_ms()));
    assert_eq!(
        Rc::strong_count(&api.slot),
        1,
        "collected getUpdates before config"
    );
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "hello"
    );
    api.at(1050);
    for _ in 0..3 {
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    assert_eq!(Rc::strong_count(&api.slot), 2, "notice awaiting its answer");
    api.at(1060);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert!(!session.needs_service(api.now_ms()));
    let script = api.script.borrow();
    assert_eq!(
        script.bodies("answerCallbackQuery")[0]["callback_query_id"],
        "cb1"
    );
    assert_eq!(script.bodies("editMessageText")[0]["message_id"], 900);
    assert_eq!(script.bodies("sendMessage")[1]["chat_id"], "7");
}

#[test]
fn three_or_four_outstanding_feedback_entries_leave_room_before_posting() {
    let cfg = TelegramConfig {
        register_commands: false,
        ..TelegramConfig::default()
    };
    for (outstanding, delay) in [(3, 0), (4, 0), (3, 125), (4, 125)] {
        let mut session = session();
        let mut api = Script::default();
        decide_prompt(&mut session, &mut api, &cfg, 1);
        decide_prompt(&mut session, &mut api, &cfg, 2);
        if outstanding == 3 {
            session.next_message(&mut api, &cfg);
        }
        let pending = if outstanding == 3 {
            "editMessageText"
        } else {
            "answerCallbackQuery"
        };
        api.delay(pending, delay);
        decide_prompt(&mut session, &mut api, &cfg, 3);
        assert_eq!(api.count("sendMessage"), 3);
        assert!(api.slept_ms >= delay);
        for _ in 0..8 {
            session.next_message(&mut api, &cfg);
        }
        let answered: Vec<_> = api
            .bodies("answerCallbackQuery")
            .into_iter()
            .map(|b| b["callback_query_id"].as_str().unwrap())
            .collect();
        assert_eq!(answered, ["cb1", "cb2", "cb3"]);
        let edited: Vec<_> = api
            .bodies("editMessageText")
            .into_iter()
            .map(|b| b["message_id"].as_i64().unwrap())
            .collect();
        assert_eq!(edited, [901, 902, 903]);
    }
}

#[test]
fn a_pending_feedback_pair_can_prevent_posting_another_card() {
    let cfg = TelegramConfig::default();
    for delay in [5_050, u64::MAX] {
        let mut session = session();
        let mut api = Script::default();
        decide_prompt(&mut session, &mut api, &cfg, 1);
        decide_prompt(&mut session, &mut api, &cfg, 2);
        api.delay("answerCallbackQuery", delay);
        let error = session
            .request_approval(&mut api, &cfg, "5", &shell_request(), "3")
            .unwrap_err();
        assert!(error.contains("previous approval feedback is pending; prompt not sent"));
        assert_eq!(api.slept_ms, 5_000);
        assert_eq!(api.count("answerCallbackQuery"), 1);
        assert_eq!(api.count("sendMessage"), 2);
        if delay == 5_050 {
            api.now += 50;
            decide_prompt(&mut session, &mut api, &cfg, 3);
            assert_eq!(api.count("sendMessage"), 3);
        }
    }
}

#[test]
fn a_lower_sequence_is_delivered_once_and_confirmed() {
    let cfg = TelegramConfig::default();
    let mut session = session();
    let mut api = Script::default();
    api.updates(json!([text_update(900_000, 5, 1, "before")]))
        .updates(json!([text_update(400_000, 5, 2, "after")]));
    for text in ["before", "after"] {
        assert_eq!(session.next_message(&mut api, &cfg).unwrap().content, text);
    }
    assert!(session.next_message(&mut api, &cfg).is_none());
    let offsets: Vec<_> = api
        .bodies("getUpdates")
        .iter()
        .map(|body| body["offset"].as_i64().unwrap())
        .collect();
    assert_eq!(offsets, [0, 900_001, 400_001]);
}

#[test]
fn a_replay_from_an_in_flight_request_is_distinct_from_a_restart() {
    let mut poller = Poller::default();
    let old = ok(json!([{"update_id": 9}, {"update_id": 10}]));
    poller.request(0);
    poller.record(0, &old, 0);
    poller.complete(9);
    assert_eq!(poller.request(30)["offset"], 10);
    poller.complete(10);
    let replay = ok(json!([{"update_id": 10}, {"update_id": 11}]));
    let (updates, _) = poller.record(1, &replay, 0);
    assert_eq!(updates.iter().map(|(id, _)| *id).collect::<Vec<_>>(), [11]);
    assert_eq!(poller.request(30)["offset"], 11);
    let restarted = ok(json!([{"update_id": 4}]));
    assert_eq!(poller.record(2, &restarted, 0).0.len(), 1);
    poller.complete(11);
    assert_eq!(poller.offset(), 4);
    poller.complete(4);
    assert_eq!(poller.offset(), 5);
}

#[test]
fn an_old_queued_message_cannot_confirm_a_reused_id() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    api.updates(json!([
        text_update(900_000, 5, 1, "handed over"),
        text_update(900_001, 5, 2, "old")
    ]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "handed over"
    );
    api.updates(json!([
        text_update(400_000, 5, 3, "restart"),
        text_update(900_001, 5, 4, "reused"),
        press(900_002, "approval:id:approve", 5, 5)
    ]));
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    for (text, offset) in [("old", 400_000), ("restart", 400_001), ("reused", 900_003)] {
        assert_eq!(session.next_message(&mut api, &cfg).unwrap().content, text);
        assert_eq!(session.poller.offset(), offset);
    }
}

#[test]
fn unreadable_update_pages_shrink_and_good_pages_grow() {
    let mut poller = Poller::default();
    let error = Err("reading the response failed".to_string());
    for limit in [100, 25, 6] {
        assert_eq!(poller.request(0)["limit"], limit);
        poller.record(0, &error, 0);
    }
    assert_eq!(poller.request(0)["limit"], 1);
    poller.record(0, &ok(json!([])), 0);
    for code in [401, 409, 429, 500, 400] {
        assert_eq!(poller.request(0)["limit"], 2);
        poller.record(0, &refused(code, "refused"), 0);
    }
    assert_eq!(poller.request(0)["limit"], 2);
    poller.record(0, &ok(json!([])), 0);
    for limit in [4, 1, 1] {
        assert_eq!(poller.request(0)["limit"], limit);
        poller.record(0, &error, 0);
    }
    for limit in [1, 2, 4, 8, 16, 32, 64, 100, 100] {
        assert_eq!(poller.request(0)["limit"], limit);
        poller.record(0, &ok(json!([])), 0);
    }
}

#[test]
fn a_full_reduced_page_can_still_hide_album_members() {
    let cfg = TelegramConfig::default();
    let mut session = session();
    let mut api = Script::default();
    let photo = |id, group| {
        let mut photo = photo_update(id, 10);
        photo["message"]["media_group_id"] = json!(group);
        photo
    };
    api.updates(json!([photo(1, "first"), photo(50, "later")]));
    api.answer("getUpdates", Err("response exceeded the size limit".into()));
    api.backlog.push(photo(1, "first"));
    api.backlog
        .extend((2..50).map(|id| json!({"update_id": id})));
    api.backlog.extend([photo(50, "later"), photo(51, "later")]);
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now = 1_700;
    for limit in [25, 50] {
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], limit);
        assert_eq!(session.poller.offset(), 0);
    }
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().update_ids,
        [1]
    );
    assert!(session.inbox.gathering());
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now += 700;
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().update_ids,
        [50, 51]
    );
}

fn fail_next_update_page(session: &mut Session, api: &mut Script, cfg: &TelegramConfig) {
    api.now = session.poller.next_at_ms();
    api.answer("getUpdates", Err("reading the response failed".into()));
    assert!(session.next_message(api, cfg).is_none());
    assert_eq!(session.poller.trouble(), Some(Trouble::Unreachable));
}

fn album_photo(id: i64) -> Value {
    let mut update = photo_update(id, 10);
    update["message"]["media_group_id"] = json!("g");
    update["message"]["chat"] = json!({"id": -5, "type": "group"});
    update["message"].as_object_mut().unwrap().remove("caption");
    update
}

#[test]
fn full_one_update_pages_keep_an_album_until_its_addressed_caption_arrives() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    for _ in 0..3 {
        fail_next_update_page(&mut session, &mut api, &cfg);
    }
    let mut second = album_photo(2);
    second["message"]["caption"] = json!("@zc_bot look");
    api.backlog.extend([album_photo(1), second]);

    for attempt in 0..2 {
        if attempt == 1 {
            fail_next_update_page(&mut session, &mut api, &cfg);
        }
        api.now = session.poller.next_at_ms();
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 1);
        assert!(session.inbox.gathering());
        assert_eq!(session.poller.offset(), 0);
    }
    // The full page of two brings the caption. The next page witnesses quiet.
    api.now = session.poller.next_at_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 2);
    api.now += 700;
    let whole = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(whole.update_ids, [1, 2]);
    assert_eq!(whole.content, "[Photo]\n\n[Photo]\n\n@zc_bot look");
    assert_eq!(session.poller.offset(), 3);
}

#[test]
fn replaying_six_members_after_a_failed_poll_keeps_the_ten_photo_album_open() {
    let cfg = TelegramConfig::default();
    for initial_limit in [6, 12] {
        let mut api = Script::default();
        let mut session = session();
        for _ in 0..2 {
            fail_next_update_page(&mut session, &mut api, &cfg);
        }
        if initial_limit == 12 {
            api.updates(json!([text_update(1, 7, 1, "before the album")]));
            api.now = session.poller.next_at_ms();
            assert!(session.next_message(&mut api, &cfg).is_some());
        }
        api.backlog.extend((10..16).map(album_photo));
        api.now = session.poller.next_at_ms();
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(
            api.bodies("getUpdates").last().unwrap()["limit"],
            initial_limit
        );

        api.backlog.extend((16..20).map(album_photo));
        fail_next_update_page(&mut session, &mut api, &cfg);
        // A failure at 12 backs down to three, then success grows to six.
        // A failure at 24 replays the original six immediately.
        let replay_limits: &[u32] = if initial_limit == 6 { &[3, 6] } else { &[6] };
        for &limit in replay_limits {
            api.now = session.poller.next_at_ms();
            assert!(session.next_message(&mut api, &cfg).is_none());
            assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], limit);
            assert!(session.inbox.gathering());
        }
        api.now = session.poller.next_at_ms();
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now += 700;
        let whole = session.next_message(&mut api, &cfg).unwrap();
        assert_eq!(whole.update_ids, (10..20).collect::<Vec<_>>());
    }
}

#[test]
fn a_reduced_full_page_settles_an_album_after_thirty_seconds_and_six_later_polls() {
    let cfg = TelegramConfig::default();
    let mut api = Script::default();
    let mut session = session();
    for _ in 0..3 {
        fail_next_update_page(&mut session, &mut api, &cfg);
    }
    api.backlog.extend([album_photo(1), album_photo(2)]);
    api.now = session.poller.next_at_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    api.now += 700;
    assert!(session.next_message(&mut api, &cfg).is_none());
    let last_member = api.now;

    // A failure before every pair keeps the pages at one and two updates,
    // both full. Six of them complete well inside 30 s and settle nothing.
    for _ in 0..3 {
        fail_next_update_page(&mut session, &mut api, &cfg);
        for limit in [1, 2] {
            api.now = session.poller.next_at_ms();
            assert!(session.next_message(&mut api, &cfg).is_none());
            assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], limit);
            assert!(session.inbox.gathering());
        }
    }
    assert!(api.now < last_member + 29_999);
    fail_next_update_page(&mut session, &mut api, &cfg);
    api.now = last_member + 29_999;
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 1);
    assert!(session.inbox.gathering());
    api.now += 1;
    let whole = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 2);
    assert_eq!(whole.update_ids, [1, 2]);
    assert_eq!(session.poller.offset(), 3);
}

#[test]
fn replays_after_an_outage_do_not_settle_a_three_photo_album_before_its_caption() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    // Two photos are read before the outage. The captioned third reaches
    // Telegram while the listener cannot.
    api.backlog.extend([album_photo(1), album_photo(2)]);
    api.now = session.poller.next_at_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert!(session.inbox.gathering());
    let mut third = album_photo(3);
    third["message"]["caption"] = json!("@zc_bot look");
    api.backlog.push(third);
    for _ in 0..3 {
        fail_next_update_page(&mut session, &mut api, &cfg);
    }
    // Both replays are full pages that end inside the album.
    api.now = session.poller.next_at_ms().max(api.now + 45_000);
    for limit in [1, 2] {
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], limit);
        assert!(session.inbox.gathering());
        assert_eq!(session.poller.offset(), 0);
        api.now = session.poller.next_at_ms();
    }
    // The page of four shows the caption.
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 4);
    api.now += 700;
    let whole = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(whole.update_ids, [1, 2, 3]);
    assert_eq!(session.poller.offset(), 4);
}

#[test]
fn the_first_page_after_an_outage_does_not_settle_an_album_it_cut_off() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut api = Script::default();
    let mut session = session();
    // One photo is read before the outage. Its captioned sibling reaches
    // Telegram while the listener cannot.
    api.backlog.push(album_photo(1));
    api.now = session.poller.next_at_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert!(session.inbox.gathering());
    let mut second = album_photo(2);
    second["message"]["caption"] = json!("@zc_bot look");
    api.backlog.push(second);
    for _ in 0..3 {
        fail_next_update_page(&mut session, &mut api, &cfg);
    }
    // A minute later the first good answer is a full page of one. It cannot
    // show where the album ends, however long the album has been quiet.
    api.now = session.poller.next_at_ms().max(api.now + 60_000);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 1);
    assert!(session.inbox.gathering());
    assert_eq!(session.poller.offset(), 0);
    // The next page is twice the size and brings the caption.
    api.now = session.poller.next_at_ms();
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.bodies("getUpdates").last().unwrap()["limit"], 2);
    api.now += 700;
    let whole = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(whole.update_ids, [1, 2]);
    assert_eq!(whole.content, "[Photo]\n\n[Photo]\n\n@zc_bot look");
    assert_eq!(session.poller.offset(), 3);
}

#[test]
fn repeated_download_timeouts_release_the_next_chat_at_fifty_seconds() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let mut session = session();
    let mut api = Script::default();
    api.updates(json!([photo_update(1, 10), text_update(2, 7, 2, "next")]));
    for _ in 0..3 {
        api.delay("download", 22_000);
        api.downloads
            .push_back(Err("receive request timed out".into()));
    }
    for now in [0, 22_000, 22_250, 44_250, 44_500, 49_999] {
        api.now = now;
        assert!(session.next_message(&mut api, &cfg).is_none());
    }
    api.now = 50_000;
    let photo = session.next_message(&mut api, &cfg).unwrap();
    assert!(photo.attachments.is_empty());
    assert!(photo
        .content
        .ends_with("(photo_5_1.jpg was not fetched: its message's files took longer than 50 s)"));
    assert_eq!(api.count("getFile"), 3);
    assert_eq!(
        session.events,
        [Event::MediaSkipped {
            kind: MediaKind::Photo,
            size: Some(10),
            reason: "its message's files took longer than 50 s".into(),
        }]
    );
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "next"
    );
}

#[test]
fn a_file_deadline_keeps_finished_files_and_starts_fresh_for_the_next_message() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    for count in [2, 3] {
        let mut session = session();
        let mut api = Script::default();
        api.backlog.extend((1..=count).map(|id| {
            let mut photo = photo_update(id, 10);
            photo["message"]["media_group_id"] = json!("group");
            photo
        }));
        api.backlog.push(photo_update(count + 1, 10));
        api.delay("getFile", 0);
        api.delay("getFile", 60_000);
        api.delay("getFile", 60_000);
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now = 700;
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now += 50_000;
        let album = session.next_message(&mut api, &cfg).unwrap();
        assert_eq!(album.attachments.len(), 1);
        assert_eq!(album.attachments[0].file_name, "photo_5_1.jpg");
        for id in 2..=count {
            assert!(album.content.contains(&format!(
                "(photo_5_{id}.jpg was not fetched: its message's files took longer than 50 s)"
            )));
        }
        assert_eq!(session.events.len(), (count - 1) as usize);
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now += 49_999;
        assert!(session.next_message(&mut api, &cfg).is_none());
        api.now += 1;
        let next = session.next_message(&mut api, &cfg).unwrap();
        assert_eq!(next.update_ids, [count + 1]);
        assert!(next
            .content
            .contains("its message's files took longer than 50 s"));
        assert_eq!(api.count("getFile"), 3);
    }
}

#[test]
fn a_group_reply_with_words_is_delivered_and_plain_group_text_is_skipped() {
    let cfg = TelegramConfig {
        mention_only: true,
        bot_username: Some("zc_bot".into()),
        ..TelegramConfig::default()
    };
    let mut session = session();
    let mut api = Script::default();
    let mut plain = text_update(2, 5, 2, "plain");
    plain["message"]["chat"] = json!({"type": "group", "id": -7});
    let mut reply = plain.clone();
    reply["update_id"] = json!(1);
    reply["message"]["message_id"] = json!(1);
    reply["message"]["text"] = json!("reply");
    reply["message"]["reply_to_message"] = json!({"from": {"id": 999}});
    api.updates(json!([reply])).updates(json!([plain]));
    assert_eq!(
        session.next_message(&mut api, &cfg).unwrap().content,
        "> @unknown:\n> [Message]\n\nreply"
    );
    assert_eq!(api.count("getMe"), 0);
    assert!(session.next_message(&mut api, &cfg).is_none());
    assert_eq!(api.count("getMe"), 0);
    assert_eq!(session.poller.offset(), 3);
}

#[test]
fn a_parked_listener_checks_for_a_new_token_every_five_seconds() {
    let cfg = TelegramConfig::default();
    for (failure, wait_ms) in [
        (refused(401, "Unauthorized"), 60_000),
        (refused(409, "Conflict"), 35_000),
        (flood(180), 180_000),
    ] {
        let mut session = session();
        let mut api = Script::default();
        api.answer("getUpdates", failure);
        assert!(session.next_message(&mut api, &cfg).is_none());
        assert_eq!(session.poller.next_at_ms(), wait_ms);
        for at in [5_000, 10_000] {
            assert!(!session.needs_service(at - 1));
            assert!(session.needs_service(at));
            assert!(!session.needs_service(at));
            api.now = at;
            assert!(session.next_message(&mut api, &cfg).is_none());
            assert_eq!(api.methods(), ["getUpdates"]);
        }
        session.refresh_token();
        api.updates(json!([text_update(1, 5, 1, "back")]));
        assert!(session.needs_service(api.now));
        assert_eq!(
            session.next_message(&mut api, &cfg).unwrap().content,
            "back"
        );
        assert_eq!(api.methods(), ["getUpdates", "getUpdates"]);
        assert_eq!(api.now, 10_000);
    }
}

#[test]
fn telegram_descriptions_redact_token_shapes_in_poll_notices_and_send_errors() {
    let secret = "Az0_-".repeat(7);
    let detail = format!("代理 /bot123456789:{secret}/send 123456:{secret} 12:34 1234567890");
    let redacted = "代理 /bot[bot token]/send [bot token] 12:34 1234567890";
    let answer = refused(401, &detail);
    let mut poller = Poller::default();
    let (_, notice) = poller.record(0, &answer, 0);
    assert!(matches!(notice, Some(Notice::Failed { detail, .. }) if detail == redacted));
    let mut api = Script::default();
    api.answer("sendMessage", answer);
    let error = deliver(&mut api, TextStyle::Plain, "5", "hello", &[]).unwrap_err();
    assert_eq!(
        error,
        format!("telegram sendMessage failed (401: {redacted})")
    );

    let ordinary = "Forbidden: blocked at 12:34 on chat 1234567890";
    assert_eq!(refused(403, ordinary).unwrap().description(), ordinary);
    let prefix = "x".repeat(188);
    let long = format!("{prefix}123456:{secret}");
    assert_eq!(
        refused(400, &long).unwrap().description(),
        format!("{prefix}[bot token]")
    );
}

#[test]
fn inbound_text_reaches_the_host_with_token_shapes_intact() {
    let text = format!("inspect /bot123456:{}/send", "s".repeat(30));
    let mut api = Script::default();
    api.updates(json!([text_update(1, 5, 1, &text)]));
    let message = session()
        .next_message(&mut api, &TelegramConfig::default())
        .unwrap();
    assert_eq!(message.content, text);
}

#[test]
fn telegram_captions_filenames_quotes_and_operator_names_preserve_token_shapes() {
    let cfg = TelegramConfig {
        download_media: true,
        ..TelegramConfig::default()
    };
    let token = format!("123456:{}", "s".repeat(30));
    let mut session = session();
    let mut api = Script::default();
    api.updates(json!([{"update_id": 1, "message": {
        "message_id": 1, "chat": {"id": 5, "type": "private"}, "from": {"id": 5},
        "document": {"file_id": token, "file_name": format!("{token}.pdf")},
        "caption": token, "reply_to_message": {"text": token}
    }}]));
    let message = session.next_message(&mut api, &cfg).unwrap();
    assert_eq!(
        message.content,
        format!("> @unknown:\n> {token}\n\n[Document: {token}.pdf]\n\n{token}")
    );
    assert_eq!(message.attachments[0].file_name, format!("{token}.pdf"));
    assert_eq!(api.bodies("getFile")[0]["file_id"], token);

    let mut callback = press(2, "approval:id:approve", 5, 5);
    callback["callback_query"]["from"]["first_name"] = json!(token);
    api.updates(json!([callback]));
    assert_eq!(
        session.request_approval(&mut api, &cfg, "5", &shell_request(), "id"),
        Ok(Decision::Approve)
    );
    for _ in 0..2 {
        session.next_message(&mut api, &cfg);
    }
    assert_eq!(
        api.bodies("editMessageText")[0]["text"],
        format!("✅ Approved by {token}: shell")
    );
}

#[test]
fn url_files_and_uploads_wait_out_short_flood_limits() {
    let file = Attachment {
        file_name: "report.pdf".into(),
        mime_type: None,
        data: vec![1],
    };
    for upload in [false, true] {
        let (text, files): (&str, &[Attachment]) = if upload {
            ("", std::slice::from_ref(&file))
        } else {
            ("https://example.com/report.pdf", &[])
        };
        for (wait, refusals, slept, sent) in [
            (1, 1, 1_000, true),
            (30, 1, 0, false),
            (1, 3, 2_000, false),
            (10, 2, 10_000, false),
        ] {
            let mut api = Script::default();
            for _ in 0..refusals {
                api.answer("sendDocument", flood(wait));
            }
            let result = deliver(&mut api, TextStyle::Plain, "5", text, files);
            if sent {
                result.unwrap();
            } else {
                assert_eq!(
                    result.unwrap_err(),
                    "telegram sendDocument rate limited (429: Too Many Requests)"
                );
            }
            assert_eq!(api.slept_ms, slept);
            assert_eq!(
                api.count("sendDocument") + api.uploads.len(),
                refusals + usize::from(sent)
            );
            assert_eq!(api.count("sendMessage"), 0);
        }
    }
}

#[test]
fn the_feedback_wait_uses_the_third_approvals_deadline() {
    let cfg = TelegramConfig {
        approval_timeout_secs: 5,
        ..TelegramConfig::default()
    };
    let mut session = session();
    let mut api = Script::default();
    decide_prompt(&mut session, &mut api, &cfg, 1);
    decide_prompt(&mut session, &mut api, &cfg, 2);
    api.delay("answerCallbackQuery", 4_900);
    api.delay("getUpdates", 100);
    api.updates(json!([press(3, "approval:3:approve", 5, 5)]));
    let error = session
        .request_approval(&mut api, &cfg, "5", &shell_request(), "3")
        .unwrap_err();
    assert_eq!(error, "telegram: no approval answer within 5 s");
    assert_eq!(api.now, 5_000);
    assert_eq!(api.count("sendMessage"), 3);
}

#[test]
fn longer_streamed_text_with_the_same_visible_prefix_skips_the_edit() {
    let mut api = Script::default();
    let mut drafts = Drafts::default();
    let prefix = "🦀".repeat(2048);
    let id = send_draft(&mut api, &mut drafts, "5", "").unwrap().unwrap();
    api.now += 1_000;
    update_draft(&mut api, &mut drafts, 1_000, "5", &id, &prefix).unwrap();
    for suffix in ["more", "more still"] {
        api.now += 1_000;
        let text = format!("{prefix}{suffix}");
        update_draft(&mut api, &mut drafts, 1_000, "5", &id, &text).unwrap();
    }
    assert_eq!(api.count("editMessageText"), 1);
    assert_eq!(api.bodies("editMessageText")[0]["text"], prefix);
}
