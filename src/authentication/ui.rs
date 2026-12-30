//! Independent Kelp Dark Ocean HTML interfaces for Nemo HTTPS Gateway (Section 17).
//! Aligned with Kelp's Dark Ocean visual language (`#0B1728`, `#132940`, `#1C3B54`, `#3A6583`,
//! `#35D6A0`, `#55D9FF`, `#F1F7FF`, `#B3C8DD`, `#FFD166`, `#FF6577`) and stepped waterline mark.
//! Zero external frameworks, CSP-nonce protected, mobile/keyboard accessible and reduced-motion aware.
use crate::{observability::status::StatusInput, routing::html};
use http_body_util::Full;
use hyper::{body::Bytes, header, Response, StatusCode};

pub const DARK_OCEAN_CSS: &str = r#"
  :root {
    --bg: #0B1728;
    --surface: #132940;
    --raised: #1C3B54;
    --hover: #254D68;
    --border: #3A6583;
    --primary: #35D6A0;
    --primary-edge: #209B78;
    --gold: #FFD166;
    --warn: #FFBE55;
    --danger: #FF6577;
    --info: #55D9FF;
    --text: #F1F7FF;
    --secondary: #B3C8DD;
    --muted: #829BB3;
    color-scheme: dark;
    scrollbar-color: #3A6583 #0B1728;
  }
  * { box-sizing: border-box; }
  ::selection { background: var(--hover); color: var(--text); }
  body {
    margin: 0;
    min-height: 100vh;
    padding: 20px 14px;
    display: grid;
    place-items: center;
    background: var(--bg);
    color: var(--text);
    font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    font-variant-numeric: tabular-nums;
  }
  main {
    width: min(100%, 420px);
    padding: clamp(20px, 5vw, 28px);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
  }
  header { display: grid; gap: 6px; }
  .title-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
  }
  h1 {
    margin: 0;
    font-size: clamp(26px, 5vw, 32px);
    line-height: 1.15;
    font-weight: 750;
    letter-spacing: -0.025em;
    color: var(--text);
  }
  .realm-tag {
    font-size: 0.8125rem;
    font-weight: 600;
    color: var(--secondary);
  }
  .lead {
    margin: 0;
    font-size: 0.9375rem;
    color: var(--secondary);
    max-width: 65ch;
  }
  .waterline {
    margin: 14px 0 18px;
    height: 8px;
    display: block;
  }
  .waterline svg {
    display: block;
    width: 100%;
    height: 8px;
  }
  .notice {
    margin: 0 0 16px;
    padding: 10px 12px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--raised);
    font-size: 0.9rem;
    color: var(--text);
  }
  .notice-info { border-color: var(--info); }
  .notice-warn { border-color: var(--warn); }
  .notice-danger { border-color: var(--danger); }
  .notice-ok { border-color: var(--primary); }
  form, .field { display: grid; gap: 6px; }
  form { gap: 14px; }
  .resume { margin-bottom: 16px; }
  label {
    font-size: 0.9375rem;
    font-weight: 650;
    color: var(--text);
  }
  input, button, .btn-link {
    min-height: 44px;
    font: inherit;
    border-radius: 8px;
  }
  input {
    width: 100%;
    appearance: none;
    -webkit-appearance: none;
    padding: 9px 12px;
    border: 1px solid var(--border);
    background: var(--raised);
    color: var(--text);
    caret-color: var(--info);
    transition: border-color 140ms cubic-bezier(0.16, 1, 0.3, 1), background-color 140ms cubic-bezier(0.16, 1, 0.3, 1);
  }
  input::placeholder { color: var(--muted); }
  input:hover { border-color: var(--secondary); }
  input:focus {
    border-color: var(--info);
    background: var(--bg);
    outline: none;
  }
  :focus-visible {
    outline: 2px solid var(--info);
    outline-offset: 2px;
  }
  small {
    font-size: 0.8125rem;
    line-height: 1.4;
    color: var(--secondary);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-top: 4px;
  }
  button, .btn-link {
    flex: 1 1 auto;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    padding: 9px 14px;
    border: 1px solid var(--border);
    background: var(--raised);
    color: var(--text);
    font-weight: 650;
    text-decoration: none;
    cursor: pointer;
    transition: background-color 140ms cubic-bezier(0.16, 1, 0.3, 1), border-color 140ms cubic-bezier(0.16, 1, 0.3, 1), transform 80ms ease-out;
  }
  button:hover, .btn-link:hover {
    background: var(--hover);
    border-color: var(--info);
  }
  button:active, .btn-link:active { transform: translateY(1px); }
  button:disabled {
    opacity: 0.55;
    cursor: not-allowed;
    transform: none;
  }
  .btn-primary {
    background: var(--primary);
    border-color: var(--primary-edge);
    color: #0B1728;
    font-weight: 700;
  }
  .btn-primary:hover {
    background: #4BE2AF;
    border-color: var(--primary);
    color: #0B1728;
  }
  .btn-danger {
    background: var(--raised);
    border-color: var(--danger);
    color: var(--text);
  }
  .btn-danger:hover {
    background: #3A1B28;
    border-color: var(--danger);
  }
  .meta-list {
    margin: 0 0 16px;
    padding: 0;
    display: grid;
    gap: 10px;
  }
  .meta-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 12px;
    padding: 10px 12px;
    background: var(--raised);
    border: 1px solid var(--border);
    border-radius: 8px;
  }
  .meta-row dt {
    font-size: 0.875rem;
    color: var(--secondary);
  }
  .meta-row dd {
    margin: 0;
    font-size: 0.9375rem;
    font-weight: 650;
    color: var(--text);
  }
  .tone-emerald { color: var(--primary) !important; }
  .tone-gold { color: var(--gold) !important; }
  .tone-warn { color: var(--warn) !important; }
  .tone-danger { color: var(--danger) !important; }
  .nav-links {
    margin-top: 18px;
    padding-top: 14px;
    border-top: 1px solid var(--border);
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px 16px;
    font-size: 0.875rem;
  }
  .nav-links a {
    color: var(--info);
    text-decoration: underline;
    text-underline-offset: 3px;
  }
  .nav-links a:hover { color: var(--text); }
  [hidden] { display: none !important; }
  .waiting {
    display: grid;
    justify-items: center;
    gap: 14px;
    padding: 18px 0;
    text-align: center;
    color: var(--text);
  }
  .waiting p { margin: 0; font-size: 1.05rem; font-weight: 650; }
  .spinner {
    position: relative;
    width: 44px;
    height: 44px;
    animation: turn 960ms steps(8) infinite;
  }
  .spinner span {
    position: absolute;
    inset: 0;
    transform: rotate(calc(var(--i) * 45deg));
    opacity: calc(0.22 + var(--i) * 0.105);
  }
  .spinner span::after {
    content: "";
    position: absolute;
    top: 2px;
    left: calc(50% - 2px);
    width: 4px;
    height: 10px;
    border-radius: 2px;
    background: var(--primary);
  }
  @keyframes turn { to { transform: rotate(1turn); } }
  body {
    background: radial-gradient(ellipse at 50% 0%, #103d50 0, #071c30 52%, #040e1b);
    min-height:100svh; grid-template-columns:minmax(0,1fr);
  }
  main {
    --inset:clamp(18px,5vw,32px);
    width:min(100%,460px); padding:var(--inset); border-radius:22px;
    background:#0c2034; border-color:#264660; box-shadow:0 28px 80px #01081380;
  }
  .ocean {
    position:relative; isolation:isolate; overflow:hidden; min-height:152px;
    margin:calc(-1 * var(--inset)) calc(-1 * var(--inset)) 22px;
    border-radius:21px 21px 0 0; padding:var(--inset); align-items:center;
  }
  .ocean svg {position:absolute; width:100%; height:100%; inset:0; z-index:-1}
  .eyebrow {font-size:11px; font-weight:750; letter-spacing:.16em; color:#81f4d6}
  .brand h1 {margin:8px 0 6px; letter-spacing:-.045em; font-size:clamp(29px,7vw,38px)}
  .brand .lead {font-size:14px; color:#d5edf6}
  .field input {background:#07192b; border-color:#34536b; min-height:48px; border-radius:11px}
  .field input:focus-visible {border-color:#81f4d6; outline:2px solid #35d6a055;outline-offset:2px}
  .actions button {border-radius:11px;min-height:48px}
  .actions .btn-primary {flex-grow:2; box-shadow:inset 0 1px #8ff9d3}
  .or {display:flex;align-items:center;gap:14px;color:var(--muted);font-size:13px;margin:14px 0}
  .or:before,.or:after {content:"";height:1px;background:#294458;flex:1}
  .google button {background:#f7fbff;color:#0b1728; border-color:transparent}
  .google button:hover {background:#dce9f6}
  .google small{text-align:center}
  form[hidden], .waiting[hidden] {display:none}
  @media(max-width:365px) {
    .shoal {transform:translateX(52px)}
    .brand .lead {font-size:13px}
    .brand h1 {font-size:27px}
    .nav-links {justify-content:center}
  }
  @media(max-height:540px) {
    .ocean {min-height:90px;padding-block:12px;margin-bottom:12px}
    .brand .lead {display:none}
    .brand h1 {font-size:26px}
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
    }
    .spinner { animation: none; }
  }
  @media (max-height: 440px) {
    body { place-items: start center; padding: 12px; }
    main { --inset:16px; }
    .waterline { margin: 10px 0 12px; }
    form { gap: 10px; }
  }
"#;

const WATERLINE_SVG: &str = r##"<div class="waterline" aria-hidden="true"><svg viewBox="0 0 360 8" preserveAspectRatio="none" focusable="false"><path d="M0 5h36V2h36v3h36v2h36V4h36V2h36v3h36v2h36V4h36v1h36" fill="none" stroke="#3A6583" stroke-width="2"/><path d="M36 2h36M180 2h36" fill="none" stroke="#55D9FF" stroke-width="2"/></svg></div>"##;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DashboardNotice<'a> {
    None,
    SessionExpired,
    LoginRejected,
    AccountSwitched,
    Maintenance(&'a str),
}

pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub struct DashboardView<'a> {
    pub google: bool,
    pub saved: bool,
    pub form_token: &'a str,
    pub nonce: &'a str,
    pub turnstile_script: &'a str,
    pub turnstile_widget: &'a str,
    pub notice: DashboardNotice<'a>,
}

pub fn render_dashboard_html(view: &DashboardView<'_>) -> String {
    let notice_html = match view.notice {
        DashboardNotice::None => String::new(),
        DashboardNotice::LoginRejected => {
            r#"<div class="notice notice-warn" role="alert">Sign-in failed. Check your Kelp account name and password and try again.</div>"#.to_owned()
        }
        DashboardNotice::SessionExpired => {
            r#"<div class="notice notice-warn" role="status">Browser session expired. Sign in again to enter Kelp.</div>"#
                .to_owned()
        }
        DashboardNotice::AccountSwitched => {
            r#"<div class="notice notice-info" role="status">Previous session closed. Sign in with your Kelp account.</div>"#
                .to_owned()
        }
        DashboardNotice::Maintenance(msg) => format!(
            r#"<div class="notice notice-warn" role="status">{}</div>"#,
            escape_html(msg)
        ),
    };

    // One emerald primary button per dialog: "Use saved login" when a session exists,
    // otherwise "Log in" on the credential form.
    let google = if view.google {
        format!(
            r#"<div class="or">or</div><form class="google" method="post" action="/player/sso/google"><input type="hidden" name="_token" value="{}"><button type="submit">Sign in with Google</button><small>For the Nemo portal. Game access requires a Kelp account.</small></form>"#,
            view.form_token
        )
    } else {
        String::new()
    };
    let (saved_form, log_btn_class) = if view.saved {
        (
            format!(
                r#"<form class="resume" method="post" action="/player/growid/login/validate">
<input type="hidden" name="_token" value="{token}">
<button class="btn-primary" name="type" value="resume">Use saved login</button>
</form>"#,
                token = view.form_token
            ),
            "",
        )
    } else {
        (String::new(), r#" class="btn-primary""#)
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Nemo — Kelp Account Gateway</title>
{ts_script}
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header class="ocean">
    {scene}
    <div class="brand"><span class="eyebrow">NEMO &nbsp; / &nbsp; KELP</span>
    <h1 id="heading">Dive back in</h1>
    <p class="lead">Sign in with your Kelp account.</p></div>
  </header>
  {notice}
  {saved_form}
  <form method="post" action="/player/growid/login/validate">
    <input type="hidden" name="_token" value="{token}">
    <div class="field">
      <label for="account">GrowID</label>
      <input id="account" name="growId" required minlength="3" maxlength="20"
             autocomplete="username" autocapitalize="none" spellcheck="false"
             pattern="[A-Za-z0-9]{{3,20}}" placeholder="PlayerName"
             aria-describedby="account-hint">
      <small id="account-hint">3–20 letters or numbers.</small>
    </div>
    <div class="field">
      <label for="password">Password</label>
      <input id="password" name="password" type="password" required
             minlength="12" maxlength="128" autocomplete="current-password"
             aria-describedby="password-hint">
      <small id="password-hint">12+ characters. Use your Kelp password only.</small>
    </div>
    {ts_widget}
    <div class="actions">
      <button{log_cls} type="submit" name="type" value="log">Log in</button>
      <button type="submit" name="type" value="reg">Create account</button>
    </div>
  </form>
  {google}
  <div class="waiting" role="status" aria-live="polite" hidden>
    <div class="spinner" aria-hidden="true">
      <span style="--i:0"></span><span style="--i:1"></span>
      <span style="--i:2"></span><span style="--i:3"></span>
      <span style="--i:4"></span><span style="--i:5"></span>
      <span style="--i:6"></span><span style="--i:7"></span>
    </div>
    <p></p>
  </div>
  <nav class="nav-links" aria-label="Account tools">
    <a href="/player/account">Manage session</a>
    <a href="/player/recover">Account recovery</a>
  </nav>
</main>
<script nonce="{nonce}">
  const forms = document.querySelectorAll("form");
  const waiting = document.querySelector(".waiting");
  let submitting = false;
  for (const form of forms) form.addEventListener("submit", (event) => {{
    if (submitting) {{
      event.preventDefault();
      return;
    }}
    submitting = true;
    waiting.hidden = false;
    waiting.querySelector("p").textContent =
      event.submitter && event.submitter.value === "reg" ? "Creating account…" : "Signing in…";
    for (const item of forms) item.hidden = true;
  }});
  const resume = document.querySelector(".resume");
  window.addEventListener("pageshow", (event) => {{
    submitting = false;
    for (const form of forms) form.hidden = false;
    waiting.hidden = true;
    if (resume && !event.persisted) {{
      const button = resume.querySelector("button");
      if (resume.requestSubmit) resume.requestSubmit(button);
      else button.click();
    }}
  }});
</script>
</body>
</html>"#,
        ts_script = view.turnstile_script,
        css = DARK_OCEAN_CSS,
        scene = include_str!("reef.svg"),
        notice = notice_html,
        saved_form = saved_form,
        token = view.form_token,
        ts_widget = view.turnstile_widget,
        log_cls = log_btn_class,
        nonce = view.nonce,
    )
}

pub fn render_account_page(
    has_saved_session: bool,
    has_logout_handle: bool,
    kelp_ready: bool,
    google_email: Option<String>,
    form_token: &str,
) -> Response<Full<Bytes>> {
    let (session_label, session_tone) = if has_saved_session {
        ("Active saved login", "tone-emerald")
    } else if has_logout_handle {
        ("Expired window (logout available)", "tone-warn")
    } else {
        ("No active browser session", "")
    };
    let (kelp_label, kelp_tone) = if kelp_ready {
        ("Connected", "tone-emerald")
    } else {
        ("Unavailable", "tone-danger")
    };
    let sso=google_email.map_or_else(String::new,|email|format!(r#"<div class="meta-row"><dt>Nemo SSO</dt><dd style="overflow-wrap:anywhere"><a style="color:var(--info)" href="/player/sso">{}</a></dd></div>"#,escape_html(&email)));
    let switch_controls = if has_saved_session || has_logout_handle {
        format!(
            r#"<form method="post" action="/player/account/switch">
    <input type="hidden" name="_token" value="{token}">
    <div class="actions">
      <button class="btn-danger" type="submit">Log out &amp; switch account</button>
      <a class="btn-link" href="/player/login/dashboard">Back to sign in</a>
    </div>
  </form>"#,
            token = form_token
        )
    } else {
        r#"<div class="actions"><a class="btn-link btn-primary" href="/player/login/dashboard">Continue to sign in</a></div>"#
            .to_owned()
    };

    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Account Session — Nemo</title>
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header>
    <div class="title-row">
      <h1 id="heading">Account Session</h1>
      <span class="realm-tag">Kelp Gateway</span>
    </div>
    <p class="lead">Inspect your browser session or switch to a different Kelp GrowID.</p>
  </header>
  {waterline}
  <dl class="meta-list">
    {sso}
    <div class="meta-row">
      <dt>Browser login</dt>
      <dd class="{session_tone}">{session_label}</dd>
    </div>
    <div class="meta-row">
      <dt>Authentication service</dt>
      <dd class="{kelp_tone}">{kelp_label}</dd>
    </div>
  </dl>
  {switch_controls}
  <nav class="nav-links" aria-label="Account tools">
    <a href="/player/login/dashboard">Sign-in dashboard</a>
    <a href="/player/recover">Account recovery</a>
  </nav>
</main>
</body>
</html>"#,
        css = DARK_OCEAN_CSS,
        waterline = WATERLINE_SVG,
        session_tone = session_tone,
        session_label = session_label,
        kelp_tone = kelp_tone,
        kelp_label = kelp_label,
        switch_controls = switch_controls,
    );
    let mut resp = html(StatusCode::OK, body);
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'",
        ),
    );
    resp.headers_mut().append(
        header::SET_COOKIE,
        format!("__Host-nemo_form={form_token}; Path=/; Secure; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
    resp
}

pub enum RecoveryBanner {
    Form,
    Submitted,
    InvalidGrowId,
    RateLimited,
}

pub fn render_recovery_page(
    form_token: &str,
    banner: RecoveryBanner,
    operator_notice: Option<&str>,
    status: StatusCode,
) -> Response<Full<Bytes>> {
    let notice_html = match banner {
        RecoveryBanner::Form => String::new(),
        RecoveryBanner::Submitted => {
            r#"<div class="notice notice-ok" role="status">If that Kelp GrowID is eligible for recovery, your request has been recorded for authorized verification.</div>"#
                .to_owned()
        }
        RecoveryBanner::InvalidGrowId => {
            r#"<div class="notice notice-danger" role="alert">Enter a valid 3–20 character alphanumeric GrowID.</div>"#
                .to_owned()
        }
        RecoveryBanner::RateLimited => {
            r#"<div class="notice notice-warn" role="alert">Too many recovery requests from this network. Please wait a few minutes before retrying.</div>"#
                .to_owned()
        }
    };
    let policy_note = operator_notice.map_or_else(
        || "Nemo does not store email addresses or third-party credentials. Credential resets are verified directly through authorized Kelp support.".to_owned(),
        escape_html,
    );

    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Account Recovery — Nemo</title>
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header>
    <div class="title-row">
      <h1 id="heading">Account Recovery</h1>
      <span class="realm-tag">Kelp Gateway</span>
    </div>
    <p class="lead">{policy_note}</p>
  </header>
  {waterline}
  {notice_html}
  <form method="post" action="/player/recover">
    <input type="hidden" name="_token" value="{token}">
    <div class="field">
      <label for="recover-id">GrowID</label>
      <input id="recover-id" name="growId" required minlength="3" maxlength="20"
             autocomplete="username" autocapitalize="none" spellcheck="false"
             pattern="[A-Za-z0-9]{{3,20}}" placeholder="PlayerName"
             aria-describedby="recover-hint">
      <small id="recover-hint">Never enter passwords or recovery codes on this form.</small>
    </div>
    <div class="actions">
      <button class="btn-primary" type="submit">Request recovery review</button>
      <a class="btn-link" href="/player/login/dashboard">Back to sign in</a>
    </div>
  </form>
</main>
</body>
</html>"#,
        css = DARK_OCEAN_CSS,
        policy_note = policy_note,
        waterline = WATERLINE_SVG,
        notice_html = notice_html,
        token = form_token,
    );
    let mut resp = html(status, body);
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'unsafe-inline'",
        ),
    );
    resp.headers_mut().append(
        header::SET_COOKIE,
        format!("__Host-nemo_form={form_token}; Path=/; Secure; HttpOnly; SameSite=Strict")
            .parse()
            .unwrap(),
    );
    resp
}

pub fn render_maintenance_page(message: &str, retry_after_secs: u32) -> Response<Full<Bytes>> {
    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Maintenance — Nemo</title>
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header>
    <div class="title-row">
      <h1 id="heading">Maintenance</h1>
      <span class="realm-tag">Kelp Gateway</span>
    </div>
    <p class="lead">Sign-in and registration are temporarily paused.</p>
  </header>
  {waterline}
  <div class="notice notice-warn" role="status">{msg}</div>
  <dl class="meta-list">
    <div class="meta-row">
      <dt>Suggested retry</dt>
      <dd class="tone-gold">{retry}s</dd>
    </div>
  </dl>
  <div class="actions">
    <a class="btn-link btn-primary" href="/player/login/dashboard">Check again</a>
    <a class="btn-link" href="/player/account">Session status</a>
  </div>
</main>
</body>
</html>"#,
        css = DARK_OCEAN_CSS,
        waterline = WATERLINE_SVG,
        msg = escape_html(message),
        retry = retry_after_secs,
    );
    let mut resp = html(StatusCode::SERVICE_UNAVAILABLE, body);
    resp.headers_mut().insert(
        header::RETRY_AFTER,
        header::HeaderValue::from(retry_after_secs),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'",
        ),
    );
    resp
}

pub fn render_service_unavailable_page(detail: &str) -> Response<Full<Bytes>> {
    let body = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Service Unavailable — Nemo</title>
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header>
    <div class="title-row">
      <h1 id="heading">Service Unavailable</h1>
      <span class="realm-tag">Kelp Gateway</span>
    </div>
    <p class="lead">The authentication backend could not complete your request right now.</p>
  </header>
  {waterline}
  <div class="notice notice-danger" role="alert">{detail}</div>
  <div class="actions">
    <a class="btn-link btn-primary" href="/player/login/dashboard">Return to sign in</a>
  </div>
</main>
</body>
</html>"#,
        css = DARK_OCEAN_CSS,
        waterline = WATERLINE_SVG,
        detail = escape_html(detail),
    );
    let mut resp = html(StatusCode::SERVICE_UNAVAILABLE, body);
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'",
        ),
    );
    resp
}

pub fn render_status_page(input: &StatusInput<'_>, head: bool) -> Response<Full<Bytes>> {
    let (state_text, state_tone) = if !input.gateway_ready {
        ("Draining", "tone-warn")
    } else if input.maintenance.active {
        ("Maintenance", "tone-warn")
    } else if !input.kelp_ready {
        ("Degraded (Kelp offline)", "tone-danger")
    } else {
        ("Operational", "tone-emerald")
    };
    let (kelp_text, kelp_tone) = if input.kelp_ready {
        ("Ready", "tone-emerald")
    } else {
        ("Offline", "tone-danger")
    };
    let cat_tone = if input.catalog_status.is_healthy_for_ready() {
        "tone-emerald"
    } else {
        "tone-warn"
    };
    let maint_notice = if input.maintenance.active {
        format!(
            r#"<div class="notice notice-warn" role="status">{}</div>"#,
            escape_html(&input.maintenance.message)
        )
    } else {
        String::new()
    };
    let hint_html = input
        .cfg
        .support_hint
        .as_deref()
        .map_or_else(String::new, |h| {
            format!(r#"<p class="lead">{}</p>"#, escape_html(h))
        });

    let rendered = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{service} — Gateway Status</title>
<style>{css}</style>
</head>
<body>
<main aria-labelledby="heading">
  <header>
    <div class="title-row">
      <h1 id="heading">{service}</h1>
      <span class="realm-tag">v{version}</span>
    </div>
    <p class="lead">Kelp HTTPS authentication and content compatibility gateway.</p>
    {hint_html}
  </header>
  {waterline}
  {maint_notice}
  <dl class="meta-list">
    <div class="meta-row">
      <dt>Gateway status</dt>
      <dd class="{state_tone}">{state_text}</dd>
    </div>
    <div class="meta-row">
      <dt>Kelp control link</dt>
      <dd class="{kelp_tone}">{kelp_text}</dd>
    </div>
    <div class="meta-row">
      <dt>Official catalog</dt>
      <dd class="{cat_tone}">{cat_status} ({cat_dist})</dd>
    </div>
    <div class="meta-row">
      <dt>Active HTTPS connections</dt>
      <dd>{conns}</dd>
    </div>
    <div class="meta-row">
      <dt>Uptime</dt>
      <dd>{uptime}s</dd>
    </div>
  </dl>
  <div class="actions">
    <a class="btn-link btn-primary" href="/player/login/dashboard">Account sign in</a>
    <a class="btn-link" href="/api/status">JSON status</a>
  </div>
</main>
</body>
</html>"#,
        service = escape_html(&input.cfg.service_name),
        version = env!("CARGO_PKG_VERSION"),
        css = DARK_OCEAN_CSS,
        hint_html = hint_html,
        waterline = WATERLINE_SVG,
        maint_notice = maint_notice,
        state_tone = state_tone,
        state_text = state_text,
        kelp_tone = kelp_tone,
        kelp_text = kelp_text,
        cat_tone = cat_tone,
        cat_status = input.catalog_status.as_str(),
        cat_dist = input.catalog_distribution,
        conns = input.active_connections,
        uptime = input.uptime_secs,
    );
    let len = rendered.len();
    let payload = if head {
        Bytes::new()
    } else {
        Bytes::from(rendered)
    };
    let mut resp = html(StatusCode::OK, payload);
    resp.headers_mut()
        .insert(header::CONTENT_LENGTH, header::HeaderValue::from(len));
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("public, max-age=1"),
    );
    resp.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'",
        ),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_ocean_dashboard_preserves_webview_selector_and_saved_login_contracts() {
        let unsigned = render_dashboard_html(&DashboardView {
            google: false,
            saved: false,
            form_token: "T".repeat(48).as_str(),
            nonce: "N".repeat(32).as_str(),
            turnstile_script: "",
            turnstile_widget: "",
            notice: DashboardNotice::None,
        });
        assert!(unsigned.contains("#0B1728") && unsigned.contains("#35D6A0"));
        assert!(!unsigned.contains("Use saved login"));
        // First <form> when saved == false MUST be the credential form for tests/webview.swift!
        let first_form_idx = unsigned.find("<form").unwrap();
        assert!(unsigned[first_form_idx..]
            .starts_with(r#"<form method="post" action="/player/growid/login/validate">"#));
        assert!(unsigned.contains(r#"name="growId""#) && unsigned.contains(r#"name="password""#));
        assert!(unsigned.contains(r#"value="reg""#) && unsigned.contains(r#"value="log""#));

        let saved = render_dashboard_html(&DashboardView {
            google: false,
            saved: true,
            form_token: "T".repeat(48).as_str(),
            nonce: "N".repeat(32).as_str(),
            turnstile_script: "",
            turnstile_widget: "",
            notice: DashboardNotice::SessionExpired,
        });
        assert!(saved.contains("Use saved login"));
        let saved_first_form = saved.find("<form").unwrap();
        assert!(saved[saved_first_form..].starts_with(r#"<form class="resume""#));
    }
}
