// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notice to an address's verified email that someone registered a different
//! one for the address, sent by the API's email controller.

use super::content::EmailContent;
use super::helpers::{
    escape_html, shell_html, COLOR_BG, COLOR_MUTED, COLOR_PRIMARY, COLOR_PRIMARY_TEXT, COLOR_TEXT,
};

/// Inputs for [`render_binding_change`]. Recipient (`to:`) is supplied
/// by the adapter — that recipient is the legitimate, currently-bound
/// email; the attempted email is shown pre-masked.
#[derive(Debug, Clone)]
pub struct BindingChangeContext {
    /// Mining address whose email someone asked to replace.
    pub address: String,
    /// Pre-masked form of the email someone just tried to bind
    /// (caller is responsible for the masking, e.g. `a***@example.com`).
    pub attempted_email_masked: String,
    /// The binding stays; otherwise the new email replaces it once verified.
    pub refused: bool,
}

struct Wording {
    title: &'static str,
    intro: &'static str,
    outcome: &'static str,
    advice: &'static str,
}

const REFUSED: Wording = Wording {
    title: "Attempted email change",
    intro: "Someone just tried to register a different email for your mining address:",
    outcome: "The attempt was refused. Your email stays bound to the address.",
    advice: "No action is required.",
};

const REQUESTED: Wording = Wording {
    title: "Email change requested",
    intro: "Someone logged in to your mining address asked to replace this email:",
    outcome: "The new email takes over once it is confirmed. Login links for the address then go there.",
    advice: "If this was you, no action is required. If not, log in to your address and register your own email again in Settings, which cancels a request that is still open. Confirm it, then change your password.",
};

/// Render the notice (subject + HTML + text).
pub fn render_binding_change(ctx: &BindingChangeContext) -> EmailContent {
    let wording = if ctx.refused { &REFUSED } else { &REQUESTED };
    EmailContent {
        subject: format!(
            "{} on your mining address \u{2014} Blitz Pool",
            wording.title
        ),
        html: render_html(ctx, wording),
        text: render_text(ctx, wording),
    }
}

fn render_html(ctx: &BindingChangeContext, wording: &Wording) -> String {
    let body = format!(
        "\n\
<table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" border=\"0\" style=\"margin:0 0 20px;\">\n  \
<tr><td style=\"background:#FFB74D;color:{primary_text};padding:4px 12px;border-radius:4px;font-size:11px;font-weight:700;letter-spacing:0.1em;\">\n    \
NOTICE\n  \
</td></tr>\n\
</table>\n\
<h1 style=\"margin:0 0 16px;font-size:22px;font-weight:600;color:{text};\">{title}</h1>\n\
<p style=\"margin:0 0 16px;font-size:14px;line-height:1.6;color:{text};\">\n  \
{intro}\n\
</p>\n\
<p style=\"margin:0 0 24px;padding:12px 16px;background:{bg};border-radius:6px;font-family:'Roboto Mono',monospace;font-size:13px;color:{primary};word-break:break-all;\">\n  \
{address}\n\
</p>\n\
<p style=\"margin:0 0 8px;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:{muted};\">New email</p>\n\
<p style=\"margin:0 0 24px;font-family:'Roboto Mono',monospace;font-size:14px;color:{text};\">\n  \
{attempted}\n\
</p>\n\
<p style=\"margin:0 0 16px;font-size:14px;line-height:1.6;color:{text};\">\n  \
{outcome}\n\
</p>\n\
<p style=\"margin:0 0 16px;font-size:14px;line-height:1.6;color:{text};\">\n  \
{advice}\n\
</p>\n\
<p style=\"margin:0;font-size:12px;color:{muted};\">\n  \
This is an automated security notification.\n\
</p>\n",
        text = COLOR_TEXT,
        primary_text = COLOR_PRIMARY_TEXT,
        bg = COLOR_BG,
        primary = COLOR_PRIMARY,
        muted = COLOR_MUTED,
        title = wording.title,
        intro = wording.intro,
        outcome = wording.outcome,
        advice = wording.advice,
        address = escape_html(&ctx.address),
        attempted = escape_html(&ctx.attempted_email_masked),
    );
    shell_html(wording.title, &body)
}

fn render_text(ctx: &BindingChangeContext, wording: &Wording) -> String {
    [
        wording.title,
        "",
        wording.intro,
        &format!("  {}", ctx.address),
        "",
        &format!("New email: {}", ctx.attempted_email_masked),
        "",
        wording.outcome,
        "",
        wording.advice,
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(refused: bool) -> BindingChangeContext {
        BindingChangeContext {
            address: "bc1qexistingowner".to_string(),
            attempted_email_masked: "a***@example.com".to_string(),
            refused,
        }
    }

    #[test]
    fn the_notice_names_the_address_the_new_email_and_the_outcome() {
        for (refused, wording) in [(true, &REFUSED), (false, &REQUESTED)] {
            let c = render_binding_change(&ctx(refused));
            assert!(c.subject.starts_with(wording.title));
            for part in [&c.html, &c.text] {
                assert!(part.contains("bc1qexistingowner"));
                assert!(part.contains("a***@example.com"));
                assert!(part.contains(wording.outcome));
                assert!(part.contains(wording.advice));
            }
        }
    }

    #[test]
    fn html_escapes_address_and_masked_email() {
        let mut c_ctx = ctx(true);
        c_ctx.address = "<bad>".to_string();
        c_ctx.attempted_email_masked = "x\"y&z".to_string();
        let c = render_binding_change(&c_ctx);
        assert!(c.html.contains("&lt;bad&gt;"));
        assert!(c.html.contains("x&quot;y&amp;z"));
    }
}
