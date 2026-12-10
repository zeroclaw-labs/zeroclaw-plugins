//! When to ask Telegram for updates, and what a failed answer means.
//!
//! A pure state machine: every method takes the time as an argument. The
//! host calls `poll-message` several times a second; this spaces the
//! `getUpdates` requests, backs off when they fail, stops almost entirely
//! when Telegram refuses the token, and keeps the outcome so the health
//! check can answer without a request.

use serde_json::{json, Value};

use crate::api::ApiReply;

/// Updates asked for per request.
pub const POLL_LIMIT: u32 = 100;
/// Backoff after a failed request: doubles from the floor to the ceiling and
/// resets on the first success.
pub const BACKOFF_FLOOR_MS: u64 = 1_000;
pub const BACKOFF_CEILING_MS: u64 = 60_000;
/// A refused token is probed after the first delay, doubling up to the
/// ceiling for as long as Telegram keeps refusing it.
pub const PARK_FIRST_PROBE_MS: u64 = 60_000;
pub const PARK_MAX_PROBE_MS: u64 = 1_800_000;
/// Another consumer holds the bot's update stream. Telegram frees it some
/// seconds after that consumer's last request.
pub const CONFLICT_RETRY_MS: u64 = 35_000;
/// The longest flood-limit wait honored as given.
pub const MAX_RATE_LIMIT_WAIT_MS: u64 = 600_000;
/// A last success older than this no longer counts as healthy.
pub const HEALTH_STALE_MS: u64 = 90_000;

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
    /// The `offset` of the next request: one past the last update received.
    offset: i64,
    /// Nothing is requested before this time.
    next_at_ms: u64,
    backoff_ms: u64,
    park_delay_ms: u64,
    trouble: Option<Trouble>,
    last_ok_ms: Option<u64>,
    answered: bool,
}

impl Default for Poller {
    fn default() -> Self {
        Self {
            offset: 0,
            next_at_ms: 0,
            backoff_ms: BACKOFF_FLOOR_MS,
            park_delay_ms: PARK_FIRST_PROBE_MS,
            trouble: None,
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

    /// When the next request may start.
    pub fn next_at_ms(&self) -> u64 {
        self.next_at_ms
    }

    pub fn offset(&self) -> i64 {
        self.offset
    }

    /// The current problem, if polling is failing.
    pub fn trouble(&self) -> Option<Trouble> {
        self.trouble
    }

    /// The `getUpdates` body. `timeout` is 0: a call must not hold the
    /// instance, because the host runs one call at a time and a reply would
    /// wait behind it.
    pub fn request(&self) -> Value {
        json!({
            "offset": self.offset,
            "limit": POLL_LIMIT,
            "timeout": 0,
            "allowed_updates": ["message", "callback_query"],
        })
    }

    /// Record an answer. Returns the updates of a good answer and what to
    /// log, if the state changed. `interval_ms` is the gap to the next
    /// request while nothing is arriving; a batch that brought updates is
    /// followed up at once.
    pub fn record<'a>(
        &mut self,
        now_ms: u64,
        answer: &'a Result<ApiReply, String>,
        interval_ms: u64,
    ) -> (Vec<(i64, &'a Value)>, Option<Notice>) {
        self.answered = true;
        let (trouble, code, detail, retry_after) = match answer {
            Ok(reply) if reply.ok() => {
                let updates =
                    crate::telegram::extract_updates(reply.result().unwrap_or(&Value::Null));
                if let Some(last) = updates.iter().map(|(id, _)| *id).max() {
                    self.offset = self.offset.max(last + 1);
                }
                self.next_at_ms = if updates.is_empty() {
                    now_ms.saturating_add(interval_ms)
                } else {
                    now_ms
                };
                self.last_ok_ms = Some(now_ms);
                self.backoff_ms = BACKOFF_FLOOR_MS;
                self.park_delay_ms = PARK_FIRST_PROBE_MS;
                let notice = self.trouble.take().map(|after| Notice::Recovered { after });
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
        // One record when polling breaks or breaks differently, not one per
        // attempt.
        let changed = self.trouble != Some(trouble);
        self.trouble = Some(trouble);
        let notice = changed.then_some(Notice::Failed {
            trouble,
            code,
            detail,
            retry_in_ms: delay_ms,
        });
        (Vec::new(), notice)
    }

    /// Health from what the last request showed.
    pub fn health(&self, now_ms: u64) -> Health {
        if !self.answered {
            return Health::Unknown;
        }
        match (self.trouble, self.last_ok_ms) {
            (None, Some(last)) if now_ms.saturating_sub(last) < HEALTH_STALE_MS => Health::Healthy,
            _ => Health::Unhealthy,
        }
    }
}
