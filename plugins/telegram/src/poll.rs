//! When to ask Telegram for updates, and what a failed answer means.
//!
//! A pure state machine: every method takes the time as an argument. The
//! host calls `poll-message` several times a second; this spaces the
//! `getUpdates` requests, backs off when they fail, stops almost entirely
//! when Telegram refuses the token, and keeps the outcome so the health
//! check can answer without a request.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::api::ApiReply;

/// Maximum updates asked for per request.
pub const POLL_LIMIT: u32 = 100;
/// Backoff after a failed request: doubles from the floor to the ceiling and
/// resets on the first success. The ceiling is the built-in channel's fixed
/// retry interval, so the plugin is never slower than it to find that the API
/// is back, and is quicker after a short failure.
pub const BACKOFF_FLOOR_MS: u64 = 1_000;
pub const BACKOFF_CEILING_MS: u64 = 5_000;
/// A refused token is probed after the first delay, doubling up to the
/// ceiling for as long as Telegram keeps refusing it.
pub const PARK_FIRST_PROBE_MS: u64 = 60_000;
pub const PARK_MAX_PROBE_MS: u64 = 1_800_000;
const TOKEN_CHECK_INTERVAL_MS: u64 = 5_000;
/// Another consumer holds the bot's update stream. Telegram frees it some
/// seconds after that consumer's last request.
pub const CONFLICT_RETRY_MS: u64 = 35_000;
/// The longest flood-limit wait honored as given.
pub const MAX_RATE_LIMIT_WAIT_MS: u64 = 600_000;
/// A last success older than this no longer counts as healthy.
pub const HEALTH_STALE_MS: u64 = 90_000;
/// The server wait of a normal outstanding request, driven between exports.
pub const IDLE_TIMEOUT_SECS: u64 = 30;

/// Why polling is not working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// 401 or 404: the token is wrong or was revoked.
    Unauthorized,
    /// 409: another process polls this bot, or a webhook is set.
    Conflict,
    /// 429: the flood limit.
    RateLimited,
    /// 5xx, or an answer that is not a Bot API envelope.
    Server,
    /// Any other refusal.
    Rejected,
    /// No answer: the connection failed or timed out.
    Unreachable,
}

impl Trouble {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Conflict => "conflict",
            Self::RateLimited => "rate_limited",
            Self::Server => "server_error",
            Self::Rejected => "rejected",
            Self::Unreachable => "unreachable",
        }
    }

    /// A failure that often clears on the next request. One of these alone
    /// is retried quietly: it is not reported and does not count against
    /// health. A second in a row is.
    pub fn is_transient(self) -> bool {
        matches!(self, Self::Server | Self::Rejected | Self::Unreachable)
    }

    /// What the operator can do about it. Never includes a config value.
    pub fn hint(self) -> &'static str {
        match self {
            Self::Unauthorized => {
                "Telegram refused the bot token; set a valid bot_token for this instance"
            }
            Self::Conflict => {
                "another process is polling this bot, or the bot has a webhook set; run one consumer per token"
            }
            Self::RateLimited => "Telegram is rate limiting this bot; polling resumes after the wait it asked for",
            Self::Server => "Telegram answered with a server error; polling retries with backoff",
            Self::Rejected => "Telegram rejected the request; polling retries with backoff",
            Self::Unreachable => {
                "the Bot API could not be reached; check the network and this instance's egress grant"
            }
        }
    }
}

/// What the shim should log about a change in polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notice {
    /// Polling stopped working, or fails for a new reason.
    Failed {
        trouble: Trouble,
        /// Telegram's error code or the HTTP status; 0 when no answer came.
        code: i64,
        /// Telegram's description, or the transport error's name.
        detail: String,
        retry_in_ms: u64,
    },
    /// Polling works again.
    Recovered { after: Trouble },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    /// The last request worked, recently.
    Healthy,
    Unhealthy,
    /// No request has been answered or failed yet.
    Unknown,
}

/// The polling state of one instance.
#[derive(Debug, Clone)]
pub struct Poller {
    /// One past the last delivered or deliberately skipped prefix.
    offset: i64,
    /// Offset on the wire, before any handovers during the request.
    requested_offset: i64,
    /// Page size for the next request, held fixed until its answer is recorded.
    limit: u32,
    /// When to reread the credential during a polling outage.
    token_check_at_ms: u64,
    /// Observed update IDs in Telegram order. A completed later ID waits for older work.
    pending: BTreeMap<i64, bool>,
    /// Nothing is requested before this time.
    next_at_ms: u64,
    backoff_ms: u64,
    park_delay_ms: u64,
    /// What the last request failed with, if it failed.
    trouble: Option<Trouble>,
    /// Failures in a row.
    failures: u32,
    /// The failure the operator has been told about and not yet told is over.
    reported: Option<Trouble>,
    last_ok_ms: Option<u64>,
    answered: bool,
}

impl Default for Poller {
    fn default() -> Self {
        Self {
            offset: 0,
            requested_offset: 0,
            limit: POLL_LIMIT,
            token_check_at_ms: 0,
            pending: BTreeMap::new(),
            next_at_ms: 0,
            backoff_ms: BACKOFF_FLOOR_MS,
            park_delay_ms: PARK_FIRST_PROBE_MS,
            trouble: None,
            failures: 0,
            reported: None,
            last_ok_ms: None,
            answered: false,
        }
    }
}

impl Poller {
    /// Whether a request is due.
    pub fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_at_ms
    }

    /// A newly posted prompt can receive immediately after a quiet poll.
    /// A recorded outage still owns its retry time.
    pub fn prompt_posted(&mut self, now_ms: u64) {
        if self.trouble.is_none() {
            self.next_at_ms = now_ms;
        }
    }

    /// A held offset makes Telegram return the same album immediately.
    /// Ask for its settlement witness when the quiet period has elapsed.
    pub fn wait_for_album(&mut self, quiet_at: u64) {
        self.next_at_ms = self.next_at_ms.max(quiet_at);
    }

    /// The old credential's outage says nothing about the replacement.
    pub fn retry_with_new_token(&mut self) {
        *self = Self {
            offset: self.offset,
            pending: std::mem::take(&mut self.pending),
            ..Self::default()
        };
    }

    /// When the next request may start.
    pub fn next_at_ms(&self) -> u64 {
        self.next_at_ms
    }

    pub fn offset(&self) -> i64 {
        self.offset
    }

    pub fn page_full(&self) -> bool {
        self.pending.len() >= POLL_LIMIT as usize
    }

    pub fn complete(&mut self, id: i64) {
        if let Some(done) = self.pending.get_mut(&id) {
            *done = true;
        }
        while let Some((&first, true)) = self.pending.first_key_value() {
            self.offset = first.saturating_add(1);
            self.pending.pop_first();
        }
    }

    /// What the last request failed with, if it failed.
    pub fn trouble(&self) -> Option<Trouble> {
        self.trouble
    }

    /// Start with a short probe for health and command registration. While
    /// gathering an album a later successful poll must witness its quiet time.
    /// Whether the next request is a probe: the first one, or the first
    /// after a failure.
    pub fn probes(&self) -> bool {
        !self.answered || self.trouble.is_some()
    }

    pub fn timeout_secs(&self, gathering: bool) -> u64 {
        if self.probes() {
            0
        } else if gathering {
            1
        } else {
            IDLE_TIMEOUT_SECS
        }
    }

    pub fn limit(&self) -> u32 {
        self.limit
    }

    pub fn token_check_due(&mut self, now_ms: u64) -> bool {
        if self.trouble.is_none() || now_ms < self.token_check_at_ms {
            return false;
        }
        self.token_check_at_ms = now_ms.saturating_add(TOKEN_CHECK_INTERVAL_MS);
        true
    }

    pub fn request(&mut self, timeout_secs: u64) -> Value {
        self.requested_offset = self.offset;
        json!({
            "offset": self.offset,
            "limit": self.limit,
            "timeout": timeout_secs,
            "allowed_updates": ["message", "callback_query"],
        })
    }

    /// Record an answer that arrived at `now_ms`. Returns the updates of a
    /// good answer and what to log, if anything. `interval_ms` is the gap to
    /// the next request while nothing is arriving; a batch that brought
    /// updates is followed up at once.
    pub fn record<'a>(
        &mut self,
        now_ms: u64,
        answer: &'a Result<ApiReply, String>,
        interval_ms: u64,
    ) -> (Vec<(i64, &'a Value)>, Option<Notice>) {
        self.answered = true;
        let (trouble, code, detail, retry_after) = match answer {
            Ok(reply) if reply.ok() => {
                let mut updates =
                    crate::telegram::extract_updates(reply.result().unwrap_or(&Value::Null));
                updates.sort_by_key(|(id, _)| *id);
                if let Some(&(lowest, _)) = updates
                    .first()
                    .filter(|(id, _)| *id < self.requested_offset)
                {
                    self.offset = lowest;
                    self.pending.clear();
                }
                self.limit = (self.limit * 2).min(POLL_LIMIT);
                updates.retain(|(id, _)| {
                    if *id < self.offset || self.page_full() || self.pending.contains_key(id) {
                        return false;
                    }
                    self.pending.insert(*id, false);
                    true
                });
                self.next_at_ms = if updates.is_empty() {
                    now_ms.saturating_add(interval_ms)
                } else {
                    now_ms
                };
                self.last_ok_ms = Some(now_ms);
                self.backoff_ms = BACKOFF_FLOOR_MS;
                self.park_delay_ms = PARK_FIRST_PROBE_MS;
                self.trouble = None;
                self.failures = 0;
                let notice = self
                    .reported
                    .take()
                    .map(|after| Notice::Recovered { after });
                return (updates, notice);
            }
            Ok(reply) => {
                let code = reply.error_code();
                let trouble = match code {
                    401 | 404 => Trouble::Unauthorized,
                    409 => Trouble::Conflict,
                    429 => Trouble::RateLimited,
                    _ if reply.status >= 500 || reply.body.is_null() => Trouble::Server,
                    _ => Trouble::Rejected,
                };
                (trouble, code, reply.description(), reply.retry_after_secs())
            }
            Err(error) => (Trouble::Unreachable, 0, error.clone(), None),
        };
        if trouble == Trouble::Unreachable {
            self.limit = (self.limit / 4).max(1);
        }
        self.token_check_at_ms = now_ms.saturating_add(TOKEN_CHECK_INTERVAL_MS);
        let delay_ms = match trouble {
            Trouble::Unauthorized => {
                let delay = self.park_delay_ms;
                self.park_delay_ms = (delay * 2).min(PARK_MAX_PROBE_MS);
                delay
            }
            Trouble::Conflict => CONFLICT_RETRY_MS,
            Trouble::RateLimited => retry_after
                .unwrap_or(1)
                .saturating_mul(1_000)
                .clamp(BACKOFF_FLOOR_MS, MAX_RATE_LIMIT_WAIT_MS),
            Trouble::Server | Trouble::Rejected | Trouble::Unreachable => {
                let delay = self.backoff_ms;
                self.backoff_ms = (delay * 2).min(BACKOFF_CEILING_MS);
                delay
            }
        };
        self.next_at_ms = now_ms.saturating_add(delay_ms);
        self.trouble = Some(trouble);
        self.failures = self.failures.saturating_add(1);
        // One record when polling breaks or breaks differently, not one per
        // attempt, and none for a lone failure of the kind that clears on
        // the next request.
        let worth_reporting = !trouble.is_transient() || self.failures >= 2;
        let notice = if worth_reporting && self.reported != Some(trouble) {
            self.reported = Some(trouble);
            Some(Notice::Failed {
                trouble,
                code,
                detail,
                retry_in_ms: delay_ms,
            })
        } else {
            None
        };
        (Vec::new(), notice)
    }

    /// Health from what the requests have shown: healthy while the last
    /// success is recent and no failure has been reported.
    pub fn health(&self, now_ms: u64) -> Health {
        if !self.answered {
            return Health::Unknown;
        }
        let recent = self
            .last_ok_ms
            .is_some_and(|last| now_ms.saturating_sub(last) < HEALTH_STALE_MS);
        if recent && self.reported.is_none() {
            Health::Healthy
        } else {
            Health::Unhealthy
        }
    }
}
