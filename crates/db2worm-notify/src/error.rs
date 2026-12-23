use thiserror::Error;

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("HTTP delivery to '{host}' failed: {detail}")]
    HttpTransport { host: String, detail: String },

    #[error("HTTP delivery to '{host}' returned non-success status {status}")]
    HttpStatus { host: String, status: u16 },

    #[error(
        "{service} rejected the message (HTTP {status}). Check the webhook link or create a new one in {service}"
    )]
    ChatRejected { service: &'static str, status: u16 },

    #[error(
        "Microsoft switched off this type of Teams webhook link (webhook.office.com) in May 2026. Create a new link in Teams under Workflows"
    )]
    RetiredTeamsConnector,

    #[error("Invalid notification URL: {0}")]
    InvalidUrl(String),

    #[error("HTTP client initialization error: {0}")]
    HttpClient(#[from] reqwest::Error),

    #[error("SMTP delivery error: {0}")]
    Smtp(String),

    #[error("Telegram delivery error: {0}")]
    Telegram(String),

    #[error("Alert state I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Alert state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}
