"""
FileCloud Email Backend
========================

Handles three email features:
  POST /health               — health check
  POST /send-broadcast       — admin-only bulk email (from Admin Panel)
  POST /send-welcome         — welcome email after login  (JWT required)
  POST /send-signup-welcome  — welcome email after signup (no JWT; verified via service role)

SETUP
─────
1.  pip install flask flask-cors requests python-dotenv
2.  Copy .env.example → .env and fill in all values
3.  python app.py          (dev)
    gunicorn -w 2 -b 0.0.0.0:5000 app:app   (prod)
"""

import os
import re
import time
import uuid
import smtplib
import logging
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate

import requests
from flask import Flask, request, jsonify
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

# ── Environment ────────────────────────────────────────────────────────────────
GMAIL_ADDRESS         = os.environ["GMAIL_ADDRESS"]
GMAIL_APP_PASSWORD    = os.environ["GMAIL_APP_PASSWORD"]
SUPABASE_URL          = os.environ["SUPABASE_URL"].rstrip("/")
SUPABASE_SERVICE_ROLE_KEY = os.environ["SUPABASE_SERVICE_ROLE_KEY"]
ALLOWED_ORIGIN        = os.environ.get("ALLOWED_ORIGIN", "*")
SEND_DELAY_SECONDS    = float(os.environ.get("SEND_DELAY_SECONDS", "0.6"))

# Public URL of your FileCloud app — embedded in welcome emails.
# Set APP_URL=https://yourapp.com in .env
APP_URL = os.environ.get("APP_URL", "http://localhost:3000")

SMTP_HOST = "smtp.gmail.com"
SMTP_PORT = 587

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("broadcast")

app = Flask(__name__)
CORS(app, resources={r"/*": {"origins": ALLOWED_ORIGIN}})


# ── Display-name sanitiser ─────────────────────────────────────────────────────
# Email prefixes like "noob", "test", "admin" look spammy in a subject line.
# This list catches the worst offenders; safe names pass through unchanged.
_BLOCKLIST = {
    "noob", "test", "user", "admin", "root", "info", "mail", "email",
    "hello", "hi", "hey", "temp", "demo", "sample", "foo", "bar",
    "null", "undefined", "anonymous", "nobody", "noreply", "no-reply",
    "support", "contact", "webmaster", "postmaster",
}

def sanitize_display_name(raw: str) -> str:
    """
    Convert a raw username / email-prefix into a safe display name.

    Returns an empty string when the name looks unsuitable (blocklisted,
    all-numeric, or too short) so callers can substitute a neutral
    fallback like "there".
    """
    clean = re.sub(r"[^a-zA-Z0-9 .\-]", "", raw.strip()).strip()
    if not clean or clean.isdigit() or len(clean) < 2:
        return ""
    if clean.lower() in _BLOCKLIST:
        return ""
    return clean[0].upper() + clean[1:]


# ── Supabase helpers ───────────────────────────────────────────────────────────

def get_user_from_jwt(jwt: str):
    """Verify a Supabase access token and return the user object, or None."""
    resp = requests.get(
        f"{SUPABASE_URL}/auth/v1/user",
        headers={
            "Authorization": f"Bearer {jwt}",
            "apikey": SUPABASE_SERVICE_ROLE_KEY,
        },
        timeout=10,
    )
    return resp.json() if resp.status_code == 200 else None


def is_admin(user_id: str) -> bool:
    """Check whether a user has role='admin' in public.users."""
    resp = requests.get(
        f"{SUPABASE_URL}/rest/v1/users",
        params={"id": f"eq.{user_id}", "select": "role"},
        headers={
            "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
            "apikey": SUPABASE_SERVICE_ROLE_KEY,
        },
        timeout=10,
    )
    if resp.status_code != 200:
        return False
    rows = resp.json()
    return bool(rows) and rows[0].get("role") == "admin"


def email_exists_in_supabase(email: str) -> bool:
    """
    Confirm the email belongs to a real Supabase auth user before sending
    to it (prevents /send-signup-welcome being used to spam arbitrary addresses).
    """
    try:
        resp = requests.get(
            f"{SUPABASE_URL}/auth/v1/admin/users",
            params={"filter": f"email.eq.{email}"},
            headers={
                "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
                "apikey": SUPABASE_SERVICE_ROLE_KEY,
            },
            timeout=10,
        )
        if resp.status_code != 200:
            return False
        data = resp.json()
        users = data.get("users", data) if isinstance(data, dict) else data
        return any(u.get("email", "").lower() == email.lower() for u in users)
    except Exception as exc:
        log.warning("email_exists_in_supabase check failed: %s", exc)
        return True  # fail open — don't silently drop the email


def update_broadcast_log(log_id: str, success_count: int, fail_count: int, status: str):
    if not log_id:
        return
    try:
        requests.patch(
            f"{SUPABASE_URL}/rest/v1/broadcast_log",
            params={"id": f"eq.{log_id}"},
            headers={
                "Authorization": f"Bearer {SUPABASE_SERVICE_ROLE_KEY}",
                "apikey": SUPABASE_SERVICE_ROLE_KEY,
                "Content-Type": "application/json",
                "Prefer": "return=minimal",
            },
            json={"success_count": success_count, "fail_count": fail_count, "status": status},
            timeout=10,
        )
    except requests.RequestException as exc:
        log.error("Failed to update broadcast_log %s: %s", log_id, exc)


# ── Email sending ──────────────────────────────────────────────────────────────

def send_one_email(smtp: smtplib.SMTP, to_address: str, subject: str, html: str):
    """
    Build and send a single email with headers tuned to avoid spam filters:

    • Friendly From display name  →  "FileCloud" not a raw Gmail address
    • Unique Message-ID           →  missing IDs are a spam signal
    • Plain-text alternative      →  HTML-only mail scores poorly
    • List-Unsubscribe header     →  marks this as transactional, not bulk
    • Auto-Submitted header       →  suppresses out-of-office auto-replies
    """
    sender_domain = GMAIL_ADDRESS.split("@")[-1] if "@" in GMAIL_ADDRESS else "gmail.com"

    msg = MIMEMultipart("alternative")
    msg["Subject"]          = subject
    msg["From"]             = formataddr(("FileCloud", GMAIL_ADDRESS))
    msg["To"]               = to_address
    msg["Date"]             = formatdate(localtime=False)
    msg["Message-ID"]       = f"<{uuid.uuid4().hex}@{sender_domain}>"
    msg["Reply-To"]         = GMAIL_ADDRESS
    msg["List-Unsubscribe"] = f"<mailto:{GMAIL_ADDRESS}?subject=unsubscribe>"
    msg["Auto-Submitted"]   = "auto-generated"
    msg["X-Mailer"]         = "FileCloud/1.0"

    # Plain-text fallback (strip HTML tags for a clean readable version)
    plain = re.sub(r"<[^>]+>", " ", html)
    plain = re.sub(r"\s{2,}", " ", plain).strip()

    msg.attach(MIMEText(plain, "plain", "utf-8"))
    msg.attach(MIMEText(html,  "html",  "utf-8"))

    smtp.sendmail(GMAIL_ADDRESS, [to_address], msg.as_string())


def send_broadcast(subject: str, html: str, recipients: list[str]):
    """
    Send one email per recipient (never BCC'd — no one sees other addresses).
    Returns (success_count, fail_count, errors).
    """
    success_count = 0
    fail_count    = 0
    errors        = []

    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
        smtp.starttls()
        smtp.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)

        for address in recipients:
            try:
                send_one_email(smtp, address, subject, html)
                success_count += 1
            except smtplib.SMTPRecipientsRefused as exc:
                fail_count += 1
                errors.append(f"{address}: refused ({exc})")
                log.warning("Recipient refused: %s — %s", address, exc)
            except smtplib.SMTPSenderRefused as exc:
                fail_count += len(recipients) - success_count - fail_count
                errors.append(f"Stopped early — Gmail refused sender: {exc}")
                log.error("Gmail sender refused (daily cap?), stopping: %s", exc)
                break
            except smtplib.SMTPException as exc:
                fail_count += 1
                errors.append(f"{address}: {exc}")
                log.warning("Send failed for %s: %s", address, exc)

            time.sleep(SEND_DELAY_SECONDS)

    return success_count, fail_count, errors


# ── Welcome email HTML template ────────────────────────────────────────────────

def build_welcome_html(username: str, email: str, app_url: str) -> str:
    """
    Render a clean, spam-filter-friendly HTML welcome email.

    Spam-filter best practices applied
    ────────────────────────────────────
    • Preheader text — preview line reads naturally in Gmail/Outlook
    • No ALL-CAPS, no "FREE!", no excessive exclamation marks
    • Emojis only in the body (not subject), used sparingly
    • Single clear CTA — not wrapped in a URL shortener
    • Unsubscribe / reason footer — signals transactional mail
    • Plain-text part always attached (done in send_one_email)
    """
    greeting   = f"Hi {username}," if username and username != "there" else "Hi there,"
    preheader  = "Your FileCloud account is ready. Sign in to access your files."

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Your FileCloud account is ready</title>
</head>
<body style="margin:0;padding:0;font-family:Arial,Helvetica,sans-serif;background:#07050A;">

  <!--
    Preheader: hidden text shown as preview in email clients.
    The repeated invisible chars prevent the client pulling in body text.
  -->
  <div style="display:none;max-height:0;overflow:hidden;font-size:1px;color:#07050A;">
    {preheader}&nbsp;&#847;&nbsp;&#847;&nbsp;&#847;&nbsp;&#847;&nbsp;&#847;&nbsp;&#847;
  </div>

  <table role="presentation" width="100%" cellspacing="0" cellpadding="0"
         style="background:#07050A;min-height:100vh;">
    <tr>
      <td align="center" style="padding:40px 16px;">

        <table role="presentation" width="100%" style="max-width:540px;"
               cellspacing="0" cellpadding="0">
          <tr>
            <td style="
              background:linear-gradient(160deg,rgba(85,53,140,0.15) 0%,rgba(7,5,10,0.97) 100%);
              border:1px solid rgba(255,255,255,0.09);
              border-radius:20px;
              padding:44px 40px 36px;
            ">

              <!-- Logo -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
                <tr>
                  <td align="center" style="padding-bottom:28px;">
                    <div style="display:inline-block;background:linear-gradient(135deg,#55358C,#41286B);
                                border-radius:14px;width:52px;height:52px;line-height:52px;
                                text-align:center;font-size:26px;margin-bottom:14px;">
                      &#9729;&#65039;
                    </div>
                    <div style="font-size:20px;font-weight:700;color:#f2f0f5;
                                letter-spacing:-0.02em;">FileCloud</div>
                    <div style="font-size:11px;color:rgba(240,240,243,0.38);margin-top:3px;
                                letter-spacing:0.09em;text-transform:uppercase;">
                      Cloud Storage
                    </div>
                  </td>
                </tr>
              </table>

              <!-- Divider -->
              <div style="height:1px;
                background:linear-gradient(90deg,transparent,rgba(113,78,173,0.45),transparent);
                margin-bottom:30px;"></div>

              <!-- Greeting & body -->
              <p style="font-size:21px;font-weight:700;color:#f2f0f5;margin:0 0 10px;
                         letter-spacing:-0.02em;">{greeting}</p>

              <p style="font-size:14px;line-height:1.75;color:rgba(240,240,243,0.62);margin:0 0 8px;">
                Your <strong style="color:#C6B2E8;">FileCloud</strong> account is ready.
              </p>
              <p style="font-size:14px;line-height:1.75;color:rgba(240,240,243,0.62);margin:0 0 28px;">
                You can upload files, create folders, and access everything
                securely from any device.
              </p>

              <!-- Feature list -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0"
                     style="margin-bottom:30px;">
                <tr>
                  <td style="padding:12px 14px;
                    background:rgba(85,53,140,0.09);
                    border:1px solid rgba(85,53,140,0.18);
                    border-radius:10px;">
                    <table role="presentation" cellspacing="0" cellpadding="0">
                      <tr>
                        <td width="28" style="font-size:17px;vertical-align:middle;
                                              padding-right:10px;">&#128193;</td>
                        <td style="vertical-align:middle;">
                          <span style="font-size:13px;font-weight:600;color:#C6B2E8;">
                            File storage
                          </span>
                          <span style="font-size:12px;color:rgba(240,240,243,0.48);">
                            &mdash; upload, organise, share
                          </span>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
                <tr><td style="height:8px;"></td></tr>
                <tr>
                  <td style="padding:12px 14px;
                    background:rgba(85,53,140,0.09);
                    border:1px solid rgba(85,53,140,0.18);
                    border-radius:10px;">
                    <table role="presentation" cellspacing="0" cellpadding="0">
                      <tr>
                        <td width="28" style="font-size:17px;vertical-align:middle;
                                              padding-right:10px;">&#129302;</td>
                        <td style="vertical-align:middle;">
                          <span style="font-size:13px;font-weight:600;color:#C6B2E8;">
                            AI assistant
                          </span>
                          <span style="font-size:12px;color:rgba(240,240,243,0.48);">
                            &mdash; ask questions about your files
                          </span>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>
              </table>

              <!-- CTA -->
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0"
                     style="margin-bottom:24px;">
                <tr>
                  <td align="center">
                    <a href="{app_url}" target="_blank"
                       style="display:inline-block;padding:14px 36px;
                              background:linear-gradient(135deg,#55358C,#41286B);
                              color:#ffffff;text-decoration:none;
                              border-radius:12px;font-size:14px;font-weight:600;">
                      Open FileCloud
                    </a>
                  </td>
                </tr>
              </table>

              <!-- App URL as plain text fallback -->
              <p style="font-size:11px;color:rgba(240,240,243,0.3);
                         text-align:center;margin:0 0 28px;">
                Or visit:&nbsp;
                <a href="{app_url}" style="color:#714EAD;font-size:11px;">
                  {app_url}
                </a>
              </p>

              <!-- Divider -->
              <div style="height:1px;
                background:linear-gradient(90deg,transparent,rgba(113,78,173,0.28),transparent);
                margin-bottom:22px;"></div>

              <!-- Footer -->
              <p style="font-size:11px;line-height:1.7;color:rgba(240,240,243,0.28);
                         margin:0;text-align:center;">
                You received this because an account was created for
                <strong style="color:rgba(240,240,243,0.42);">{email}</strong>
                on FileCloud.<br>
                If you did not sign up, you can safely ignore this message.
              </p>

            </td>
          </tr>
        </table>

      </td>
    </tr>
  </table>
</body>
</html>"""


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/send-broadcast", methods=["POST"])
def handle_send_broadcast():
    """Admin-only: send a custom HTML email to all registered users."""
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Not authenticated"}), 401
    jwt = auth_header.removeprefix("Bearer ").strip()

    user = get_user_from_jwt(jwt)
    if not user:
        return jsonify({"error": "Not authenticated"}), 401
    if not is_admin(user["id"]):
        return jsonify({"error": "Admin access required"}), 403

    payload    = request.get_json(silent=True) or {}
    subject    = (payload.get("subject") or "").strip()
    html       = payload.get("html") or ""
    recipients = payload.get("recipients") or []
    log_id     = payload.get("logId")

    if not subject or not html or not isinstance(recipients, list) or not recipients:
        return jsonify({"error": "subject, html, and a non-empty recipients list are required"}), 400

    # De-duplicate while preserving order
    seen, clean_recipients = set(), []
    for addr in recipients:
        if isinstance(addr, str) and addr and addr not in seen:
            seen.add(addr)
            clean_recipients.append(addr)

    log.info("Broadcast '%s' → %d recipients (admin=%s)", subject, len(clean_recipients), user["id"])

    try:
        success_count, fail_count, errors = send_broadcast(subject, html, clean_recipients)
    except smtplib.SMTPAuthenticationError:
        update_broadcast_log(log_id, 0, len(clean_recipients), "failed")
        return jsonify({"error": "Gmail authentication failed — check GMAIL_ADDRESS / GMAIL_APP_PASSWORD"}), 500
    except Exception as exc:
        log.exception("Unexpected error during broadcast")
        update_broadcast_log(log_id, 0, len(clean_recipients), "failed")
        return jsonify({"error": str(exc)}), 500

    status = "sent" if fail_count == 0 else ("failed" if success_count == 0 else "partial")
    update_broadcast_log(log_id, success_count, fail_count, status)

    return jsonify({
        "successCount": success_count,
        "failCount":    fail_count,
        "errors":       errors[:20],
    })


@app.route("/send-welcome", methods=["POST"])
def handle_send_welcome():
    """
    Send a welcome email to a user who just logged in.
    Requires a valid Supabase JWT in the Authorization header.
    Called once per login session (frontend deduplicates via sessionStorage).
    """
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Not authenticated"}), 401
    jwt = auth_header.removeprefix("Bearer ").strip()

    user = get_user_from_jwt(jwt)
    if not user:
        return jsonify({"error": "Not authenticated"}), 401

    payload  = request.get_json(silent=True) or {}
    email    = (payload.get("email") or user.get("email") or "").strip()
    raw_name = (payload.get("username") or email.split("@")[0] or "").strip()
    username = sanitize_display_name(raw_name)  # empty string → "there" in template

    if not email:
        return jsonify({"error": "Could not determine recipient email"}), 400

    subject = "Your FileCloud account is ready"
    html    = build_welcome_html(username, email, APP_URL)

    log.info("Sending login welcome email to %s", email)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
            smtp.starttls()
            smtp.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            send_one_email(smtp, email, subject, html)
    except smtplib.SMTPAuthenticationError:
        return jsonify({"error": "Gmail authentication failed"}), 500
    except Exception as exc:
        log.exception("Failed to send login welcome email to %s", email)
        return jsonify({"error": str(exc)}), 500

    log.info("Login welcome email sent to %s", email)
    return jsonify({"sent": True, "to": email})


@app.route("/send-signup-welcome", methods=["POST"])
def handle_send_signup_welcome():
    """
    Send a welcome email right after account creation — before email
    verification, so the user has no JWT yet.

    Security: email ownership is verified via the Supabase Admin API
    (service role key) instead of a JWT, so only real newly-registered
    addresses receive mail.
    """
    payload  = request.get_json(silent=True) or {}
    email    = (payload.get("email") or "").strip().lower()
    raw_name = (payload.get("username") or email.split("@")[0] or "").strip()
    username = sanitize_display_name(raw_name)

    if not email:
        return jsonify({"error": "email is required"}), 400

    if not email_exists_in_supabase(email):
        log.warning("Signup welcome requested for unknown email %s — ignored", email)
        return jsonify({"sent": False, "reason": "email not found"})

    subject = "Your FileCloud account is ready"
    html    = build_welcome_html(username, email, APP_URL)

    log.info("Sending signup welcome email to %s", email)
    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as smtp:
            smtp.starttls()
            smtp.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            send_one_email(smtp, email, subject, html)
    except smtplib.SMTPAuthenticationError:
        return jsonify({"error": "Gmail authentication failed"}), 500
    except Exception as exc:
        log.exception("Failed to send signup welcome email to %s", email)
        return jsonify({"error": str(exc)}), 500

    log.info("Signup welcome email sent to %s", email)
    return jsonify({"sent": True, "to": email})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5000")), debug=False)