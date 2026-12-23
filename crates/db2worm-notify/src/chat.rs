//! Messages for Microsoft Teams, Slack and Discord (beta). Each service only accepts its own JSON
//! format, so the service is recognized by the host of the webhook link.

use serde_json::{Value, json};

use crate::channels::{NotificationMessage, truncate_utf16_units};

/// Keeps every payload below the limits of the services: 28 KB per message in Teams, 4,096
/// characters per embed description in Discord (escaping can double the length).
const MAX_BODY_UTF16: usize = 1900;
const MAX_TITLE_UTF16: usize = 200;
const MAX_TEAMS_LINES: usize = 60;
const TRUNCATED: &str = "\n… [truncated]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebhookTarget {
    Teams,
    /// Office 365 connector link (`*.webhook.office.com`). Microsoft switched these off in May 2026.
    RetiredTeamsConnector,
    Slack,
    Discord,
    /// Any other receiver, for example ntfy or Gotify.
    Generic,
}

impl WebhookTarget {
    #[must_use]
    pub fn of(url: &reqwest::Url) -> Self {
        let host = url.host_str().unwrap_or_default().trim_end_matches('.');
        // Discord also offers a Slack-compatible link, which reads the generic `text` field.
        let is_discord_host = ["discord.com", "discordapp.com"]
            .iter()
            .any(|d| host == *d || host.ends_with(&format!(".{d}")));
        if host.ends_with(".api.powerplatform.com") {
            Self::Teams
        } else if host == "outlook.office.com" || host.ends_with(".webhook.office.com") {
            Self::RetiredTeamsConnector
        } else if host == "hooks.slack.com" || host == "hooks.slack-gov.com" {
            Self::Slack
        } else if is_discord_host && !url.path().trim_end_matches('/').ends_with("/slack") {
            Self::Discord
        } else {
            Self::Generic
        }
    }

    /// Name of the chat service, or `None` for a generic webhook.
    #[must_use]
    pub fn service_name(self) -> Option<&'static str> {
        match self {
            Self::Teams | Self::RetiredTeamsConnector => Some("Microsoft Teams"),
            Self::Slack => Some("Slack"),
            Self::Discord => Some("Discord"),
            Self::Generic => None,
        }
    }

    pub(crate) fn payload(self, msg: &NotificationMessage) -> Value {
        match self {
            Self::Teams | Self::RetiredTeamsConnector => teams_payload(msg),
            Self::Slack => slack_payload(msg),
            Self::Discord => discord_payload(msg),
            Self::Generic => json!({
                "text": format!("[{}] {} (operation_id={})\n{}", msg.severity, msg.title, msg.operation_id, msg.body),
                "severity": msg.severity,
                "title": msg.title,
                "body": msg.body,
                "operation_id": msg.operation_id.to_string(),
            }),
        }
    }
}

/// Without `wait=true`, Discord answers with success even if it did not save the message.
pub(crate) fn with_delivery_confirmation(
    mut url: reqwest::Url,
    target: WebhookTarget,
) -> reqwest::Url {
    if target == WebhookTarget::Discord && !url.query_pairs().any(|(key, _)| key == "wait") {
        url.query_pairs_mut().append_pair("wait", "true");
    }
    url
}

/// Severity as symbol, Adaptive Card color and Discord color.
fn severity_style(severity: &str) -> (&'static str, &'static str, u32) {
    match severity {
        "CRITICAL" => ("🔴", "attention", 0x00D9_2D20),
        "WARNING" => ("🟠", "warning", 0x00F7_9009),
        "RECOVERY" => ("✅", "good", 0x0012_B76A),
        _ => ("ℹ️", "default", 0x0066_7085),
    }
}

fn headline(msg: &NotificationMessage) -> String {
    let title = truncate_utf16_units(&msg.title, MAX_TITLE_UTF16, "…").replace(['\r', '\n'], " ");
    format!("[DB2WORM {}] {title}", msg.severity)
}

fn short_body(msg: &NotificationMessage) -> String {
    truncate_utf16_units(&msg.body, MAX_BODY_UTF16, TRUNCATED)
}

/// Adaptive Card for a Teams workflow. Text runs are used because text blocks read Markdown and
/// would swallow the underscores of database names. Line breaks need one block per line.
fn teams_payload(msg: &NotificationMessage) -> Value {
    let (symbol, color, _) = severity_style(&msg.severity);
    let block = |run: Value, spacing: &str| json!({ "type": "RichTextBlock", "spacing": spacing, "inlines": [run] });
    let mut blocks = vec![block(
        json!({
            "type": "TextRun",
            "text": format!("{symbol} {}", headline(msg)),
            "weight": "bolder",
            "size": "medium",
            "color": color,
        }),
        "default",
    )];
    let body = short_body(msg);
    let mut lines: Vec<&str> = body.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.len() > MAX_TEAMS_LINES {
        lines.truncate(MAX_TEAMS_LINES);
        lines.push(TRUNCATED.trim_start());
    }
    blocks.extend(
        lines
            .into_iter()
            .map(|line| block(json!({ "type": "TextRun", "text": line }), "small")),
    );
    blocks.push(block(
        json!({
            "type": "TextRun",
            "text": format!("op={}", msg.operation_id),
            "size": "small",
            "isSubtle": true,
        }),
        "medium",
    ));
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "msteams": { "width": "Full" },
                "body": blocks,
            },
        }],
    })
}

/// Plain text (`mrkdwn` off). Slack asks for `&`, `<` and `>` to be escaped in any case.
fn slack_payload(msg: &NotificationMessage) -> Value {
    let text = format!(
        "{} {}\n{}\n\nop={}",
        severity_style(&msg.severity).0,
        headline(msg),
        short_body(msg),
        msg.operation_id
    )
    .replace('&', "&amp;")
    .replace('<', "&lt;")
    .replace('>', "&gt;");
    json!({ "text": text, "mrkdwn": false })
}

/// The headline is normal text, so that it shows up in the push message on the phone.
fn discord_payload(msg: &NotificationMessage) -> Value {
    let (symbol, _, color) = severity_style(&msg.severity);
    json!({
        "content": format!("{symbol} **{}**", escape_discord(&headline(msg))),
        "embeds": [{
            "description": escape_discord(&short_body(msg)),
            "color": color,
            "footer": { "text": format!("op={}", msg.operation_id) },
        }],
        "allowed_mentions": { "parse": [] },
    })
}

fn escape_discord(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '*' | '_' | '~' | '`' | '|' | '>' | '<' | '#' | '[' | ']' | '-'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn message(severity: &str, title: &str, body: &str) -> NotificationMessage {
        NotificationMessage {
            operation_id: db2worm_core::OperationId::new(),
            severity: severity.to_string(),
            title: title.to_string(),
            body: body.to_string(),
        }
    }

    fn target(url: &str) -> WebhookTarget {
        WebhookTarget::of(&reqwest::Url::parse(url).unwrap())
    }

    #[test]
    fn services_are_recognized_by_the_host_of_the_link() {
        for (url, expected) in [
            (
                "https://abc.0f.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/1/triggers/manual/paths/invoke?sig=x",
                WebhookTarget::Teams,
            ),
            (
                "https://firma.webhook.office.com/webhookb2/x",
                WebhookTarget::RetiredTeamsConnector,
            ),
            (
                "https://outlook.office.com/webhook/x",
                WebhookTarget::RetiredTeamsConnector,
            ),
            (
                "https://HOOKS.slack.com/services/T/B/x",
                WebhookTarget::Slack,
            ),
            (
                "https://hooks.slack-gov.com/services/T/B/x",
                WebhookTarget::Slack,
            ),
            (
                "https://discord.com/api/webhooks/1/x",
                WebhookTarget::Discord,
            ),
            (
                "https://ptb.discord.com/api/webhooks/1/x",
                WebhookTarget::Discord,
            ),
            (
                "https://discordapp.com/api/webhooks/1/x",
                WebhookTarget::Discord,
            ),
            (
                "https://discord.com/api/webhooks/1/x/slack",
                WebhookTarget::Generic,
            ),
            (
                "https://hooks.slack.com.example.org/x",
                WebhookTarget::Generic,
            ),
            ("https://notdiscord.com/x", WebhookTarget::Generic),
            (
                "https://prod-1.westeurope.logic.azure.com/workflows/x",
                WebhookTarget::Generic,
            ),
            ("https://ntfy.sh/topic", WebhookTarget::Generic),
        ] {
            assert_eq!(target(url), expected, "{url}");
        }
        assert_eq!(WebhookTarget::Teams.service_name(), Some("Microsoft Teams"));
        assert_eq!(WebhookTarget::Slack.service_name(), Some("Slack"));
        assert_eq!(WebhookTarget::Discord.service_name(), Some("Discord"));
        assert_eq!(WebhookTarget::Generic.service_name(), None);
    }

    #[test]
    fn generic_payload_keeps_its_fields() {
        let msg = message("CRITICAL", "Title", "Body");
        let op = msg.operation_id.to_string();
        assert_eq!(
            WebhookTarget::Generic.payload(&msg),
            json!({
                "text": format!("[CRITICAL] Title (operation_id={op})\nBody"),
                "severity": "CRITICAL", "title": "Title", "body": "Body", "operation_id": op,
            })
        );
    }

    #[test]
    fn teams_gets_an_adaptive_card_with_one_block_per_line() {
        let msg = message("CRITICAL", "Backup failed", "db: my_shop_db\n\nTimeout");
        let payload = WebhookTarget::Teams.payload(&msg);
        assert_eq!(payload["type"], "message");
        let attachment = &payload["attachments"][0];
        assert_eq!(
            attachment["contentType"],
            "application/vnd.microsoft.card.adaptive"
        );
        assert_eq!(attachment["content"]["type"], "AdaptiveCard");
        let runs: Vec<&Value> = attachment["content"]["body"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| &b["inlines"][0])
            .collect();
        assert_eq!(runs.len(), 4);
        assert_eq!(runs[0]["text"], "🔴 [DB2WORM CRITICAL] Backup failed");
        assert_eq!(runs[0]["color"], "attention");
        assert_eq!(runs[1]["text"], "db: my_shop_db");
        assert_eq!(runs[2]["text"], "Timeout");
        assert_eq!(runs[3]["text"], format!("op={}", msg.operation_id));
    }

    #[test]
    fn teams_card_stays_below_28_kb() {
        let blocks = |body: &str| {
            let payload = WebhookTarget::Teams.payload(&message("WARNING", &"ü".repeat(900), body));
            assert!(payload.to_string().len() < 28_000);
            payload["attachments"][0]["content"]["body"]
                .as_array()
                .unwrap()
                .clone()
        };
        assert_eq!(blocks(&"x\n".repeat(MAX_TEAMS_LINES)).len(), 62);
        let cut = blocks(&"x\n".repeat(MAX_TEAMS_LINES + 1));
        assert_eq!(cut.len(), 63);
        assert_eq!(cut[61]["inlines"][0]["text"], "… [truncated]");
        blocks(&"語\"".repeat(5000));
    }

    #[test]
    fn slack_gets_escaped_plain_text() {
        let msg = message("RECOVERY", "All <clear>", "a & b <!channel>");
        let payload = WebhookTarget::Slack.payload(&msg);
        assert_eq!(payload["mrkdwn"], false);
        assert_eq!(
            payload["text"],
            format!(
                "✅ [DB2WORM RECOVERY] All &lt;clear&gt;\na &amp; b &lt;!channel&gt;\n\nop={}",
                msg.operation_id
            )
        );
    }

    #[test]
    fn discord_gets_escaped_text_without_mentions() {
        let msg = message("WARNING", "my_db\nlate", "**x** @everyone");
        assert_eq!(
            WebhookTarget::Discord.payload(&msg),
            json!({
                "content": "🟠 **\\[DB2WORM WARNING\\] my\\_db late**",
                "embeds": [{
                    "description": "\\*\\*x\\*\\* @everyone",
                    "color": 0x00F7_9009,
                    "footer": { "text": format!("op={}", msg.operation_id) },
                }],
                "allowed_mentions": { "parse": [] },
            })
        );
        let long = message("INFO", &"_".repeat(900), &"_".repeat(9000));
        let payload = WebhookTarget::Discord.payload(&long);
        let units = |v: &Value| v.as_str().unwrap().encode_utf16().count();
        assert!(units(&payload["content"]) <= 2000);
        assert!(units(&payload["embeds"][0]["description"]) <= 4096);
        assert!(payload["content"].as_str().unwrap().starts_with("ℹ️"));
    }

    #[test]
    fn only_discord_is_asked_to_confirm_the_delivery() {
        let confirmed = |raw: &str| {
            let url = reqwest::Url::parse(raw).unwrap();
            let target = WebhookTarget::of(&url);
            with_delivery_confirmation(url, target).to_string()
        };
        assert_eq!(
            confirmed("https://discord.com/api/webhooks/1/x?thread_id=5"),
            "https://discord.com/api/webhooks/1/x?thread_id=5&wait=true"
        );
        assert_eq!(
            confirmed("https://discord.com/api/webhooks/1/x?wait=true"),
            "https://discord.com/api/webhooks/1/x?wait=true"
        );
        assert_eq!(confirmed("https://ntfy.sh/topic"), "https://ntfy.sh/topic");
    }
}
