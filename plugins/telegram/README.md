# telegram: ZeroClaw channel plugin

A [ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw) **channel** plugin that
connects your agent to Telegram through the Bot API, from a sandboxed
`wasm32-wasip2` WIT component with no native build.

It follows ZeroClaw's built-in Telegram channel as far as the plugin contract
carries it:

- replies converted from Markdown to Telegram HTML, split at the message
  limit, with a plain-text retry when Telegram refuses the formatting;
- files in both directions;
- a typing indicator, and the 👀 reaction while a message is being handled;
- with `stream_mode = "partial"`, one draft message edited in place while the
  reply is written;
- tool approvals as a message with Approve, Deny and Always buttons;
- quoted replies, forward attribution, albums as one message, forum topics,
  and `mention_only` for groups.

[What the built-in channel does that this plugin cannot](#differences-from-the-built-in-channel)
is listed below.

## Host requirement

The plugin binds the host contract first released in ZeroClaw v0.8.6: typed
config through `config.get`, and its credentials through `secrets.get`. Released
versions up to ZeroClaw v0.8.5 do not load it. The host also needs the Cranelift
backend, which compiles `.wasm` components (`--features plugins-wasm-cranelift`
in a source build).

`zeroclaw plugin install` instantiates the component before it installs
anything, and `zeroclaw plugin info telegram` repeats that check, so an
incompatible host refuses the package with the reason instead of failing at
startup.

## Install and bind an instance

The plugin runs only as a named channel instance, `plugin.<alias>`. For an
instance named `main`:

```bash
zeroclaw plugin install telegram --channel-alias main --egress declared
```

`--channel-alias` writes the `[channels.plugin.main]` binding and creates the
instance's config entry, and `--egress declared` grants the hosts the manifest
declares: `api.telegram.org`. `--egress none` binds with no network reach
instead, and `zeroclaw plugin bind` binds an already installed package.

The instance key is `zpi1_` followed by the unpadded base64url of the JSON
array `["telegram","channel","<alias>"]`; for `main` it is:

`zpi1_WyJ0ZWxlZ3JhbSIsImNoYW5uZWwiLCJtYWluIl0`

Set the credentials and settings, then enable the plugin system:

```bash
# Each secret prompts without echo and is stored encrypted.
zeroclaw config set plugins.entries.zpi1_WyJ0ZWxlZ3JhbSIsImNoYW5uZWwiLCJtYWluIl0.config.bot_token
zeroclaw config set plugins.enabled true
```

Route the instance to an agent and admit the senders it may answer:

```toml
[agents.assistant]
channels = ["plugin.main"]

[peer_groups.telegram_main]
channel = "plugin.main"
external_peers = ["<sender>"]
```

The host matches `<sender>` exactly against what the plugin reports: the
sender's username without `@`, or the numeric user id for an account that has
no username. Set `sender_identity = "id"` to always report the numeric id,
which an account cannot change, and list ids instead.

Restart the daemon. Do not also run the built-in channel, or any other
program, with the same bot token: Telegram gives a bot's updates to one
consumer, and the other is refused with a conflict.

Upgrading from an earlier version: see [Upgrading from 0.4](#upgrading-from-04).

## Configuration

Set each non-secret value with
`zeroclaw config set --no-interactive plugins.entries.<instance-key>.config.<key> <value>`;
without `--no-interactive` the command prompts for the value instead. Set a
credential without a value, so the command prompts for it without echo.
Strings are written as is; booleans, integers, and lists as JSON text, for
example `'["a","b"]'`. The schema rejects keys it does not list.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `bot_token` | string, secret, required |  | The token from [@BotFather](https://t.me/BotFather). |
| `api_base_url` | URL | `https://api.telegram.org` | API origin. Override for a self-hosted Bot API server or a test mock, and grant that host. It receives the bot token: point it only at a host you trust. |
| `allowed_users` | list of strings | no plugin-level gate | Usernames or numeric ids this instance listens to, on top of the host's peer groups. `["*"]` admits any sender with a usable username or numeric user id. The plugin checks the list at intake and again before fetching files or handing over queued messages. Matching strips a leading `@` and ignores case. A private sender outside the list can receive a best-effort notice once a minute. |
| `unauthorized_message` | string | the built-in channel's notice | What that sender is told. `{identity}` becomes their numeric id. |
| `sender_identity` | `username` or `id` | `username` | What a sender is reported as. `username` falls back to the numeric id. |
| `mention_only` | boolean | `false` | Requires `bot_username`. In groups, deliver messages that mention the bot (including a command such as `/new@my_bot`) or reply to it with text or a caption. Private chats are never gated. |
| `bot_username` | string | unset | The bot's username without `@`. Required with `mention_only`. The host uses it as the bot's handle in the agent's prompt. |
| `parse_mode` | string | unset | Unset: replies are converted from Markdown to Telegram HTML. `plain`: text as is. Any other value (`HTML`, `MarkdownV2`) is passed to Telegram as `parse_mode` with the text unchanged. |
| `stream_mode` | `off` or `partial` | `off` | `partial` writes the reply into one message as it streams. |
| `draft_update_interval_ms` | integer, 250 to 60000 | `1000` | Shortest gap between two edits of the same draft message. |
| `approval_prompts` | boolean | `true` | Ask for tool approvals in the chat. `false` leaves approvals to the host's policy for a channel that cannot ask. |
| `approval_timeout_secs` | integer, 5 to 600 | `20` | How long a prompt waits for a press. See [Approvals](#approvals). |
| `approvers` | list of strings | unset | Usernames or numeric ids that may answer an approval prompt. |
| `poll_interval_ms` | integer, 250 to 60000 | `1000` | Gap after an early empty answer. A completed server wait counts toward the interval. |
| `download_media` | boolean | `false` | Fetch photos, documents, voice notes and audio and hand them to the host. See [Files](#files). |
| `max_media_mb` | integer, 1 to 20 | `20` | Largest file fetched. |
| `register_commands` | boolean | `true` | Put `/new`, `/clear` and `/stop` in the bot's command menu. |

Calls that start requests or process a batch read current config and credentials.
An idle tick that only checks an outstanding request needs neither. A token
refresh for the same bot and origin keeps its inbox and offset. Changing bots
or origins starts a fresh session when the plugin next reads the credentials.
Three values are also read when the
instance starts, because the host asks for them where config is not
available: `stream_mode`, `approval_prompts` and `bot_username`. After
changing one of those, reload (`POST /admin/reload`) or restart the daemon to
update the host capabilities and handle. Mention filtering uses the current
`bot_username` on each batch.

## How it behaves

### Receiving

The first `getUpdates` uses `timeout=0` to check the connection. After a
successful poll, a listener tick with no message to hand over can register
the command menu. Registration yields to inbound delivery and gets up to
three attempts per instance, spaced by at least five seconds after failure
or longer if Telegram requests a flood wait. When every connection slot
is occupied, registration keeps its remaining attempts. Subsequent polls ask
Telegram to wait up to 30 seconds. One request serves all chats. The plugin keeps
outstanding requests in the running instance. If a request would wait to
write or receive headers, `poll-message` leaves it for the next call. This
applies to file downloads and lookups too.
Once headers arrive, the first read asks the host for the body bytes. The
call may wait for those bytes until 25 ms after the call began, or until
the request expires if that comes first. All responses in the call share
that time. After the cutoff, the plugin still reads available bytes from
each body without waiting. Each call reads up to 4 MiB per body, plus at
most one stream read of up to 64 KiB to check for the end of the body.

On the pinned host the listener checks again after 50 to 500 ms while idle.
A ready message still waits for that host tick. File transfers, command
registration and answers to stale buttons also yield during network I/O. A foreground request that encounters the instance's connection
limit can reclaim the receive connection and retry immediately.

A batch with updates is followed up after handing over ready messages. While
an album gathers, normal polling waits until the next album can settle
before asking for a one-second server wait. The album settles after a later
successful poll and at least 700 ms since its last new member. A full page
of 100 can settle an album if the page starts at or after its first update.
A full page requested with a smaller limit keeps every album gathering until
30 seconds have passed since that album's last new member and six later
polls have completed. One addressed
caption admits the album in a mention-only group. A later message in the
same chat waits for the album. Other chats can proceed. An early response containing only replays or no updates is
paced by `poll_interval_ms`, capped at 700 ms while gathering. A full server wait
counts toward this gap. If an empty idle poll has paid the gap, its successor
can start in the same listener call while time remains. Approval feedback
or command registration waiting for a connection gets a chance at the
released slot before this immediate restart. At the start of a listener call,
a due intake request goes out before a queued notice or callback answer.
If the connection slots are full, intake stays due at the same offset.
The plugin initially requests up to 100 updates. A transport failure, including
an incomplete or oversized body, cuts the next page size to a quarter, rounded
down to a minimum of one. A successful response doubles the page size up
to 100. Telegram refusals keep the current page size.

When `getUpdates` fails, the plugin logs the reason once, backs off, and logs
once more when it works again. A single failure from the last row of the
table is the exception: it is tried again a second later without a log line
or a change in health, and counts as an outage from the second in a row.

| Telegram answers | The plugin |
|---|---|
| 401 or 404 (wrong or revoked token) | probes after 60 s, doubling up to 30 minutes |
| 409 (another consumer, or a webhook is set) | retries after 35 s |
| 429 | waits for `retry_after`, bounded to 1 s through 10 minutes |
| 5xx, a non-API answer, or no answer | retries after 1 s, doubling up to 5 s (the built-in channel's fixed interval) |

During any polling outage, the listener checks credentials every 5 s.
A replacement token makes polling due immediately. An unchanged token
preserves the retry time.

`/health` uses observed poll results. Success stays fresh for 90 seconds.
A first probe still in flight has no success to report. The host gives its
first negative listener check a grace interval and normally checks again
after 30 seconds. A standalone doctor check before polling starts still
uses `getMe`.

Each message reaches the host with:

- the id `telegram_<chat id>_<message id>`;
- the chat id as its reply target, or `<chat id>:<topic id>` in a forum topic;
- a quoted reply (`> @sender:` and the quoted lines) above the text when it
  answers another message, and `[Forwarded from …]` in front when forwarded;
- one message for a whole album, once its members have arrived.

A host trap, cancellation or missed call deadline discards the store,
including outstanding HTTP handles. The next instance starts with offset
zero. Each `getUpdates` confirms only a contiguous prefix of observed updates
that the plugin has handed to the host or deliberately skipped. If Telegram
restarts the sequence after an idle period and returns an ID below the
requested offset, confirmation resumes at the lowest ID in that reply. An
unfinished album, file download or message queued during approval holds
that prefix back. A rebuild can replay a message already handed over while Telegram
still retains it. The guest relies on Telegram to keep the unconfirmed work.

If a queued sender is removed from `allowed_users`, the plugin silently
confirms their queued updates and continues with the next sender. This
also applies to an album and its files.

Notices to private senders outside `allowed_users` at intake are best effort. A running
instance limits them to one per chat per minute and eight chats per minute.
It drops notices when the queue is full. A rebuild loses the queue, the
per-chat limits and the local update offset. A confirmed update can lose its
queued notice. An unconfirmed update can be replayed and trigger a second
notice even if Telegram already delivered the first.

### Sending

A reply is converted the way the built-in channel converts it: `**bold**`,
`*italic*`, `` `code` ``, fenced blocks, `[text](https://…)`, `~~strike~~`,
headers as bold, and tables as preformatted text. If Telegram refuses the
formatting, the same text is sent plain. A token or access refusal (401 or
403) ends the send immediately.

A reply over 4096 UTF-16 code units of rendered text is sent in parts
marked `(continues...)` and `(continued)`. A split inside a code block closes and reopens the block, and
a table is never cut inside a row: a long one continues under its header.

For text, URL attachments and uploaded files, a 429 with a wait of at most
10 s can be retried twice. Each wait must fit inside the original 20 s send
budget. A longer wait or an exhausted budget returns a rate-limit error.
A split reply also checks the budget before each new text part.
Foreground HTTP uses the time left in the plugin's 26 s send budget, which
leaves room under the default 30 s host deadline. A partial-send error
reports how many parts were delivered.

A request that fails before it reaches Telegram (the name did not resolve,
the connection was not made, or TLS did not complete) is sent once more after
250 ms. The plugin counts a send only after a complete successful HTTP
answer containing Telegram's `ok: true`. If a written request gets a
truncated or unreadable answer, the error reports unknown delivery and the
plugin stops. The draft-finalization interface carries errors as strings.
The host can initiate a fresh send after such an error, including after
some parts were delivered.

### Files

**From the agent.** A reply can name files as `[IMAGE:url]`, `[DOCUMENT:url]`,
`[VIDEO:url]`, `[AUDIO:url]` or `[VOICE:url]` (also `PHOTO` and `FILE`), with
an `http` or `https` URL. The plugin takes the markers out of the text, sends
the text, and has Telegram fetch each URL. A reply that is nothing but one
URL to a file is sent as that file. If Telegram definitively refuses the URL
or the file type, the plugin sends the link as text. A marker that names a path stays
in the text because the plugin has no filesystem. Files the host attaches
to a reply are uploaded, up to 20 MB each.

**From Telegram.** A photo or document arrives as a line in the message,
`[Photo]` or `[Document: name]`, followed by its caption. With
`download_media = true` the plugin also fetches the file and hands its bytes
to the host, which uses them when its media pipeline is on
(`media_pipeline.enabled`): images go to a vision model, audio is
transcribed. Voice notes and audio are delivered only with `download_media`
on.

The plugin fetches a message's files before the host checks the sender
against its peer groups. When enabling `download_media`, set `allowed_users`
to the senders this instance should accept. Without that restriction, anyone
who can message the bot can trigger downloads and hold up messages from
other chats while the files are fetched.

A structured Telegram `getFile` refusal with error code 400 or 403
ends lookup immediately. A transient failure ends work on that file for the
current call. The next attempt waits 250 ms, or Telegram's requested delay
if it keeps the file's total flood wait within ten seconds. A longer wait
releases the message immediately with a line for each missing file. The
plugin remembers the cooldown for up to ten minutes, even after the last
attempt. Messages reaching a file lookup during that cooldown go through
immediately with their missing-file lines.
All files in one message share 50 seconds from the first lookup. At the
deadline the listener hands over the files already fetched and adds a line
for each missing file. The next message gets its own 50 seconds.
A file that cannot be fetched after three tries, or is over
`max_media_mb`, does not hold the message back: the message says which file
is missing. Video, stickers and other kinds are not delivered, as in the
built-in channel.

### Typing and reactions

The host asks for the typing indicator every few seconds while a reply is
being written, and sets 👀 on a message it has accepted and clears it when
the turn ends (`[channels].ack_reactions`). The agent's `reaction` tool works
with any emoji Telegram offers as a reaction. The host's ✅ and ⚠️ marks are
not Telegram reactions and are skipped, so a handled message ends with no
reaction, as with the built-in channel.

With `stream_mode = "partial"`, the draft shows the reply as it is written.
Setting 👀 on a message only changes its reaction.

### Streaming

With `stream_mode = "partial"` the reply is written into one message: a `...`
placeholder first, then the text so far at most once per
`draft_update_interval_ms`, then the finished reply with its formatting. A
reply that is longer than one message, or that carries files, replaces the
draft with ordinary messages. In this mode the host shows no typing
indicator and sends no separate tool-call notices. Each draft has its own
edit timer. An edit whose visible text matches the last one is skipped,
including later pieces with the same 4096-unit prefix. A “message is not
modified” answer restarts the edit timer. If Telegram rate-limits a draft
edit, the draft keeps its last visible text. Streamed pieces can update it
again once Telegram's requested wait expires, capped at 60 seconds.
Cancellation reports a failed deletion unless Telegram confirms the message
is already gone.

### Approvals

When a tool call needs approval, the plugin posts the request with three
buttons, **Approve**, **Deny** and **Always**, and waits for a press. The
first authorized press on that exact prompt message before the deadline decides.
If the arguments summary would push the prompt past 4,096 UTF-16 units,
the plugin shortens the summary and marks the cut with `…` in both the HTML
prompt and its plain-text fallback. If the full tool name leaves too little
room even after shortening the summary, the request fails before posting.
After the decision returns to the host, the plugin sends the button
acknowledgement and edits the card to say who decided. Each prompt needs
room for both operations. When the queue lacks room, the plugin advances
earlier feedback every 50 ms for up to 5 s. This wait counts toward the
approval timeout. If the queue still lacks room, the request returns an
error before posting a new card.
The buttons can remain visible while the edit is queued, if delivery fails,
or if the instance is rebuilt before Telegram applies the edit. Waiting
for a connection slot preserves the feedback operation's delivery retries.

Who may press:

- the people named in `approvers` (a wildcard grants no group member access);
- without that list, the people named in `allowed_users` (`*` does not
  count);
- without either, the user of the private chat the prompt was sent to.

In a group with neither list the request fails at once and the host denies
the call: the plugin cannot see the host's peer groups, so it cannot tell
which group members the operator trusts. A press by anyone else is answered
"Approval not accepted" and logged.

The approval export takes over the same outstanding update request and queues
ordinary messages for later delivery. At most one page of 100 unconfirmed
updates is retained. If a full page blocks access to the button, the wait
times out and the listener resumes handing messages to the host. While a
request is outstanding the wait checks pending I/O every 50 ms.
A new poll inside the prompt has at most the remaining whole seconds of
server wait. An outstanding normal poll can outlive the prompt and resume
under the listener. Telegram backoff applies in both paths.

The host bounds every plugin call
(`plugins.limits.call_timeout_ms`, 30 s by default) and runs nothing else on
the instance meanwhile, so the plugin waits `approval_timeout_secs` (20 s by
default), then takes the buttons off the prompt and returns an error, which
the host treats as "no operator decision" and denies. To give operators
longer, raise both: the host's `call_timeout_ms` and, at least 6 s under it,
`approval_timeout_secs`. Replies and incoming messages for this instance
wait while a prompt is open.

## Differences from the built-in channel

These need something the plugin contract or the host does not offer a
plugin. They are not planned for this package until that changes.

- **Channel type.** The host knows this channel as `plugin`, not `telegram`.
  What it keys on the name is not available: `/model`, `/models`, `/config`
  and the model picker, per-channel `interrupt_on_new_message` and
  `debounce_ms`, and the Telegram block of the system prompt, which is what
  tells the model about the file markers. Add that instruction to the agent's
  own prompt if you want it to send files.
- **Who is admitted.** The host matches one sender string exactly. The
  built-in channel matches the username and the id together, admits
  `trusted_groups`, and pairs a new account with `/bind`. None of that is
  available. The host drops a sender outside its peer groups without telling
  the plugin, so the built-in channel's notice to that sender is sent only
  for senders outside `allowed_users`: list the same people there.
- **Shared and passive group sessions** (`per_user_session = false`,
  `passive_group_context`): history is always per sender.
- **Voice.** No transcription inside the plugin and no spoken replies. With
  `download_media` on, the host's media pipeline can transcribe a voice note.
- **Local files.** The plugin cannot read the workspace, so only URL markers
  send files, and received files are passed as bytes instead of being saved.
- **`stream_mode = "multi_message"`** and the status lines shown in a draft
  ("Planning", "Running tool").
- **A two-minute approval wait.** See [Approvals](#approvals).
- **`rich_messages`**, skill and tool entries in the command menu,
  `proxy_url`, and reply pacing.

Two things differ on purpose: the message time is the one Telegram reports,
in milliseconds, and the typing indicator is sent to a forum topic, not only
to the chat.

## Upgrading from 0.4

- Replies are now converted from Markdown. To keep sending text exactly as
  the agent wrote it, set `parse_mode` to `plain`.
- A message that carries a photo or document is now delivered; 0.4 delivered
  text only.
- Tool approvals are now asked in the chat. Set `approval_prompts` to `false`
  for the 0.4 behavior.
- The topic id is used only for forum topics. 0.4 also split the history of
  ordinary reply threads in supergroups.
- A missing or unreadable `bot_token` now fails `configure` with the reason,
  instead of leaving the instance silent.
- This version reads only its instance's config entry, never
  `[channels.telegram.<alias>]` or an older `[[plugins.entries]]` record named
  `telegram`.

## Permissions

- `http_client`: outbound calls to the Bot API and file downloads from it
  (TLS is performed host-side).
- `config_read`: read the typed config through `config.get`; the credentials
  arrive only through `secrets.get`.

## Logging

State changes only: configured, polling failed (with the reason, Telegram's
code and a hint), polling recovered, a file skipped, an approval press
refused. Transport errors use the failure name. When Telegram supplies an error
description, logs and returned errors replace each bot-token pattern with
`[bot token]` before truncating the description to 200 characters. Message
text, filenames and names on approval cards retain token-shaped text.

## What's covered

The rules live in pure modules with host `cargo test` coverage in `tests/`:
`telegram.rs` (config, update mapping, albums), `format.rs` (Markdown,
splitting, markers), `poll.rs` (when to poll, backoff, health), `outbound.rs`
(sending, drafts, reactions), `approval.rs` and `session.rs` (the queue and
the approval wait). `src/lib.rs` is the component shim that performs the
requests through `wasi:http`, with connect, first-byte and between-bytes
timeouts on each.

## Build

```bash
rustup target add wasm32-wasip2
cargo test                                   # pure core, on the host
cargo build --release --target wasm32-wasip2 # the component
```
