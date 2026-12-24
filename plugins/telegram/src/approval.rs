//! Tool approvals: the prompt, its three buttons, and who may press them.
//!
//! The wording, the button layout and the `approval:{id}:{action}` callback
//! data are those of ZeroClaw's built-in Telegram channel.

use serde_json::{json, Value};

use crate::format::{escape_html, truncate_utf16};
use crate::telegram::{is_user_allowed, Callback, TelegramConfig, MAX_MESSAGE_CHARS};

const HEADING: &str = "Tool approval required";
const TOOL_LABEL: &str = "Tool";
const TAP_INSTRUCTION: &str = "Tap a button below:";

/// What the operator is asked to approve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub tool_name: String,
    pub arguments_summary: String,
    /// `(index, total)` of this call in the model's batch.
    pub position: Option<(u32, u32)>,
}

impl Request {
    fn position_line(&self) -> String {
        match self.position {
            Some((index, total)) if total > 1 => format!("Tool call {index} of {total}\n"),
            _ => String::new(),
        }
    }

    fn plain_with_summary(&self, summary: &str) -> String {
        format!(
            "🔧 {HEADING}\n\n{}{TOOL_LABEL}: {}\n{summary}\n\n{TAP_INSTRUCTION}",
            self.position_line(),
            self.tool_name,
        )
    }

    fn summary(&self) -> String {
        let fixed_units = self.plain_with_summary("").encode_utf16().count();
        let available = MAX_MESSAGE_CHARS.saturating_sub(fixed_units);
        let prefix = truncate_utf16(&self.arguments_summary, available);
        if prefix.len() == self.arguments_summary.len() {
            return prefix.to_owned();
        }
        format!("{}…", truncate_utf16(prefix, available.saturating_sub(1)))
    }

    /// The prompt for Telegram's HTML parse mode.
    pub fn html(&self) -> String {
        format!(
            "🔧 <b>{HEADING}</b>\n\n{}{TOOL_LABEL}: <code>{}</code>\n{}\n\n{TAP_INSTRUCTION}",
            escape_html(&self.position_line()),
            escape_html(&self.tool_name),
            escape_html(&self.summary()),
        )
    }

    /// The same prompt as plain text, for when Telegram refuses the HTML.
    pub fn plain(&self) -> String {
        self.plain_with_summary(&self.summary())
    }
}

/// The operator's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
    AlwaysApprove,
}

impl Decision {
    /// The short text shown on the tap and written into the prompt.
    pub fn label(self) -> &'static str {
        match self {
            Self::Approve => "✅ Approved",
            Self::Deny => "❌ Denied",
            Self::AlwaysApprove => "✅✅ Always approved",
        }
    }
}

pub const NOT_ACCEPTED: &str = "⚠️ Approval not accepted";
pub const ALREADY_RESOLVED: &str = "⏳ Approval already resolved";
pub const UNKNOWN_ACTION: &str = "⚠️ Unknown action";

/// One row: Approve, Deny, Always.
pub fn keyboard(approval_id: &str) -> Value {
    json!({ "inline_keyboard": [[
        { "text": "✅ Approve", "callback_data": format!("approval:{approval_id}:approve") },
        { "text": "❌ Deny", "callback_data": format!("approval:{approval_id}:deny") },
        { "text": "✅✅ Always", "callback_data": format!("approval:{approval_id}:always") },
    ]] })
}

/// The approval a button belongs to and what it says. `None` when the data
/// is not an approval button's; `Some((id, None))` for an action this plugin
/// does not know.
pub fn parse_callback_data(data: &str) -> Option<(&str, Option<Decision>)> {
    let (id, action) = data.strip_prefix("approval:")?.rsplit_once(':')?;
    let decision = match action {
        "approve" => Some(Decision::Approve),
        "deny" => Some(Decision::Deny),
        "always" => Some(Decision::AlwaysApprove),
        _ => None,
    };
    Some((id, decision))
}

/// The entries that name people, without the "anyone" wildcard.
fn named(list: &[String]) -> Vec<String> {
    list.iter()
        .filter(|entry| !entry.trim().is_empty() && entry.trim() != "*")
        .cloned()
        .collect()
}

/// Whether approvals can be answered in `chat_id` at all.
///
/// The plugin cannot see the host's peer groups, so it cannot tell which
/// members of a group the operator trusts. In a group it therefore needs a
/// list of its own: `approvers`, or failing that the named `allowed_users`.
/// A private chat needs neither: only its one user can press the button.
pub fn check_chat(cfg: &TelegramConfig, chat_id: i64) -> Result<(), String> {
    let list = if cfg.approvers.is_empty() {
        &cfg.allowed_users
    } else {
        &cfg.approvers
    };
    if chat_id > 0 || !named(list).is_empty() {
        return Ok(());
    }
    Err(
        "telegram: approvals in a group need `approvers` (or named `allowed_users`) in this instance's config"
            .to_string(),
    )
}

/// Whether the person who pressed a button may decide.
///
/// The button must be on the prompt's own chat. The presser must be on
/// `approvers`; without that list, on the named `allowed_users`; without
/// either, the user of the private chat the prompt was sent to.
pub fn may_decide(cfg: &TelegramConfig, callback: &Callback, prompt_chat: i64) -> bool {
    if callback.chat_id != Some(prompt_chat) {
        return false;
    }
    let Some(from_id) = callback.from_id else {
        return false;
    };
    let mut identities = vec![from_id.to_string()];
    identities.extend(callback.from_username.clone());
    if !cfg.approvers.is_empty() {
        if prompt_chat > 0
            && from_id == prompt_chat
            && cfg.approvers.iter().any(|entry| entry.trim() == "*")
        {
            return true;
        }
        return is_user_allowed(&identities, &named(&cfg.approvers));
    }
    let allowed = named(&cfg.allowed_users);
    if !allowed.is_empty() {
        return is_user_allowed(&identities, &allowed);
    }
    prompt_chat > 0 && from_id == prompt_chat
}

/// The prompt's text once it is decided: `✅ Approved by Ana: shell`.
pub fn resolved_text(decision: Decision, callback: &Callback, tool_name: &str) -> String {
    let name = callback
        .from_first_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or("Operator");
    format!("{} by {name}: {tool_name}", decision.label())
}

/// The prompt's text when nobody answered in time.
pub fn timed_out_text(tool_name: &str) -> String {
    format!("⏳ Approval timed out: {tool_name}")
}
