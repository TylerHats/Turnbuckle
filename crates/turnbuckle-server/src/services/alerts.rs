//! SIEM / Webhook (JSON, CEF, Slack, Teams, Discord) and SMTP security alert dispatcher.

use chrono::Utc;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use turnbuckle_db::AuditLogRecord;

use crate::services::smtp;
use crate::state::{validate_outbound_url, AppState, SiemSettings, SmtpSettings};

type HmacSha256 = Hmac<Sha256>;

pub fn dispatch_audit_alert(state: AppState, record: AuditLogRecord) {
    tokio::spawn(async move {
        let Ok(Some(siem)) = state
            .db
            .get_setting_secret::<SiemSettings>(&state.vault, "siem_settings")
            .await
        else {
            return;
        };

        let should_send = siem.alert_events.is_empty()
            || siem
                .alert_events
                .iter()
                .any(|e| e == "*" || e == &record.action);
        if !should_send {
            return;
        }

        if siem.webhook_enabled && !siem.webhook_url.trim().is_empty() {
            let Ok(url) = validate_outbound_url(siem.webhook_url.trim(), false, false) else {
                tracing::warn!("Blocked unsafe SIEM webhook URL");
                return;
            };
            let payload = format_webhook_payload(&siem.webhook_format, &record);
            let mut req = state.http_client.post(url);
            if !siem.webhook_secret.trim().is_empty() {
                let sig = sign_webhook_payload(siem.webhook_secret.trim(), &payload);
                req = req.header("X-Turnbuckle-Signature", sig);
            }
            let _ = req
                .header("Content-Type", "application/json")
                .body(payload)
                .send()
                .await;
        }

        if siem.smtp_alerts_enabled && !siem.smtp_alert_recipients.is_empty() {
            if let Ok(Some(smtp_cfg)) = state
                .db
                .get_setting_secret::<SmtpSettings>(&state.vault, "smtp_settings")
                .await
            {
                let subj = format!("[Turnbuckle Alert] {}", record.action);
                let body = format!(
                    "Time: {}\nAction: {}\nActor: {}\nTarget: {} ({})\nIP: {}\nDetails: {}\n",
                    record.created_at,
                    record.action,
                    record.actor_email.as_deref().unwrap_or("system"),
                    record.target_type,
                    record.target_id.as_deref().unwrap_or("-"),
                    record.ip,
                    record.details_json
                );
                for rcpt in &siem.smtp_alert_recipients {
                    let _ = smtp::send_email(&smtp_cfg, rcpt, &subj, &body).await;
                }
            }
        }
    });
}

fn sign_webhook_payload(secret: &str, body: &str) -> String {
    let ts = Utc::now().timestamp();
    let msg = format!("{ts}.{body}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).expect("HMAC key valid");
    mac.update(msg.as_bytes());
    format!("t={ts},v1={}", hex::encode(mac.finalize().into_bytes()))
}

fn format_webhook_payload(fmt: &str, r: &AuditLogRecord) -> String {
    match fmt {
        "cef" => {
            let cef = format!(
                "CEF:0|Turnbuckle|ControlPlane|{}|{}|{}|5|src={} suser={} cs1={}",
                env!("CARGO_PKG_VERSION"),
                r.action,
                r.target_type,
                r.ip,
                r.actor_email.as_deref().unwrap_or("system"),
                r.target_id.as_deref().unwrap_or("-")
            );
            serde_json::json!({ "cef": cef, "seq": r.seq }).to_string()
        }
        "slack" | "teams" | "discord" => serde_json::json!({
            "text": format!("*[Turnbuckle]* `{}` by `{}` from `{}` (target: `{}`)", r.action, r.actor_email.as_deref().unwrap_or("system"), r.ip, r.target_id.as_deref().unwrap_or("-")),
            "content": format!("**[Turnbuckle]** `{}` by `{}` from `{}`", r.action, r.actor_email.as_deref().unwrap_or("system"), r.ip)
        })
        .to_string(),
        _ => serde_json::to_string(r).unwrap_or_default(),
    }
}
