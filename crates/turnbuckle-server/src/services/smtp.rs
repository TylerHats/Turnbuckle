//! Async SMTP mailer via `lettre` (rustls-tls) for self-service password resets,
//! admin test emails, and security alerts.

use anyhow::{bail, Context, Result};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::state::SmtpSettings;

pub async fn send_email(
    cfg: &SmtpSettings,
    to_email: &str,
    subject: &str,
    body_text: &str,
) -> Result<()> {
    if !cfg.enabled {
        bail!("SMTP is disabled in System Settings.");
    }
    if cfg.host.trim().is_empty() {
        bail!("SMTP host is not configured.");
    }
    let from_mb: Mailbox = format!("{} <{}>", cfg.from_name, cfg.from_email)
        .parse()
        .context("invalid From email address")?;
    let to_mb: Mailbox = to_email.parse().context("invalid recipient email address")?;

    let email = Message::builder()
        .from(from_mb)
        .to(to_mb)
        .subject(subject)
        .body(body_text.to_string())
        .context("building SMTP email")?;

    let mut builder = match cfg.tls_mode.as_str() {
        "smtps" => AsyncSmtpTransport::<Tokio1Executor>::relay(cfg.host.trim())?,
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(cfg.host.trim()),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(cfg.host.trim())?,
    }
    .port(cfg.port);

    if !cfg.username.trim().is_empty() {
        builder = builder.credentials(Credentials::new(
            cfg.username.trim().to_string(),
            cfg.password.clone(),
        ));
    }

    let mailer = builder.build();
    mailer.send(email).await.context("sending SMTP email")?;
    Ok(())
}
