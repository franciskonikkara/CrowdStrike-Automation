"""
CrowdStrike Recon — Credential Login Tester
============================================
AUTHORISED USE ONLY — Only test against domains you own or have
written authorisation to test. Unauthorised use is illegal under
CFAA, Computer Misuse Act, and equivalent laws worldwide.

WHAT THIS DOES:
  Reads CSV files with leaked credentials, attempts to log in to
  the domain listed in each row using common login form patterns,
  and reports whether the login succeeded or failed.

EXPECTED CSV COLUMNS:
  - Domain where credentials used
  - Url where credentials used
  - LoginID
  - Password

OUTPUT: recon_login_results.xlsx (color-coded: success/failure/error)

HOW LOGIN DETECTION WORKS:
  The script submits credentials to common login endpoints, then
  checks the response for signals of success vs failure:
    Success signals  — redirect to dashboard, auth cookies set,
                       absence of "incorrect password" text
    Failure signals  — error messages, redirect back to login page,
                       no session cookie issued

  Because every website is different, you can add site-specific
  configs in the SITE_CONFIGS section below.

INSTALL:
  pip install pandas openpyxl requests tqdm dnspython

USAGE:
  python recon_login_tester.py                        # auto-finds CSVs
  python recon_login_tester.py file1.csv file2.csv
  python recon_login_tester.py --folder C:\\exports
  python recon_login_tester.py --domain yourcompany.com file1.csv
"""

import os
import re
import sys
import math
import time
import hashlib
import logging
import argparse
import string
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse, urljoin

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import pandas as pd
from tqdm import tqdm

# Optional DNS
try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("recon_login_tester.log", encoding="utf-8")
    ]
)
log = logging.getLogger(__name__)

# ── Config ────────────────────────────────────────────────────────────────────
OUTPUT_FILE     = "recon_login_results.xlsx"

# ── Timeout settings ──────────────────────────────────────────────────────────
# How long to wait for a single HTTP response (connect + read), in seconds.
# If the site doesn't respond within this time → marked TIMED OUT, move on.
CONNECT_TIMEOUT = 8        # seconds to wait for the TCP connection to open
READ_TIMEOUT    = 10       # seconds to wait for the server response body
REQUEST_TIMEOUT = (CONNECT_TIMEOUT, READ_TIMEOUT)   # tuple passed to requests

# How long to spend on ONE domain overall (all login path probes combined).
# If the domain keeps timing out and hits this wall-clock limit → give up.
DOMAIN_WALL_CLOCK_LIMIT = 45   # seconds total per domain before abandoning

# ── Retry settings ────────────────────────────────────────────────────────────
# Retries only apply to network/server errors (5xx, connection reset).
# A rejected login (FAILURE) is NOT retried — wrong credentials stay wrong.
MAX_LOGIN_RETRIES  = 2     # retry up to 2x on network errors only
RETRY_WAIT_SECONDS = 3     # wait between retries
RETRY_ON_STATUS    = [500, 502, 503, 504]   # server errors worth retrying

# ── Delay between tests ───────────────────────────────────────────────────────
DELAY_BETWEEN   = 2.0      # seconds between each credential test (avoid lockouts)

# ── Column names — all known aliases from CrowdStrike Recon exports ──────────
# The find_col() function tries all of these, so any variation works
COL_DOMAIN_ALIASES   = [
    "Domain where credentials used",
    "domain where credentials used",
    "Domain",
    "domain",
]
COL_URL_ALIASES      = [
    "URL where credentials used",
    "Url where credentials used",
    "url where credentials used",
    "URL",
    "url",
]
COL_LOGINID_ALIASES  = [
    "Login ID",          # actual column name in your export
    "LoginID",
    "login id",
    "loginid",
    "Login Id",
    "Email",             # fallback to Email if no Login ID
    "email",
    "Username",
    "username",
]
COL_PASSWORD_ALIASES = [
    "Pass word",         # actual column name in your export
    "Password",
    "pass word",
    "password",
    "Pass Word",
    "passwd",
    "pwd",
]

# ── AUTHORISED DOMAINS WHITELIST ─────────────────────────────────────────────
# Add your own domains here. Script will REFUSE to test any domain
# not in this list unless --allow-all is passed (for pentest use).
# Leave empty [] to allow all (not recommended).
AUTHORISED_DOMAINS = [
    # "yourcompany.com",
    # "portal.yourcompany.com",
    # "mail.yourcompany.com",
]

# ── Common login form field names ─────────────────────────────────────────────
# The script tries these field names when submitting login forms.
USERNAME_FIELDS = [
    "username", "email", "user", "login", "LoginID",
    "user_login", "userEmail", "identifier", "loginfmt",
    "j_username", "accountName", "UserName"
]
PASSWORD_FIELDS = [
    "password", "pass", "passwd", "Password",
    "user_password", "j_password", "Passwd", "passwd"
]

# ── Common login endpoints to try ─────────────────────────────────────────────
LOGIN_PATHS = [
    "/login", "/signin", "/sign-in", "/auth/login",
    "/account/login", "/user/login", "/portal/login",
    "/wp-login.php", "/owa/auth.owa", "/api/login",
    "/api/auth", "/api/v1/login", "/api/v1/auth/login",
    "/auth", "/session", "/sessions"
]

# ── Failure signals in response body / URL ────────────────────────────────────
# If any of these appear after login attempt → FAILURE
FAILURE_SIGNALS = [
    "invalid password", "incorrect password", "wrong password",
    "invalid credentials", "login failed", "authentication failed",
    "invalid username", "user not found", "account not found",
    "invalid email", "bad credentials", "sign in failed",
    "incorrect login", "access denied", "invalid login",
    "password is incorrect", "username or password",
    "email or password", "try again", "login error",
    "401", "unauthorized"
]

# ── Success signals in response body / URL ────────────────────────────────────
# If any of these appear after login → SUCCESS
SUCCESS_SIGNALS = [
    "dashboard", "welcome", "logout", "sign out", "signout",
    "my account", "profile", "home", "overview", "portal",
    "/dashboard", "/home", "/profile", "/account", "/welcome",
    "/app/", "/main", "/index"
]

# ── Site-specific configs ─────────────────────────────────────────────────────
# Add custom configs for specific domains if generic detection fails.
# Each entry: domain → {login_url, username_field, password_field,
#                        extra_data, success_url_contains, failure_text}
SITE_CONFIGS = {
    # Example — Microsoft OWA:
    # "mail.yourcompany.com": {
    #     "login_url":            "/owa/auth.owa",
    #     "username_field":       "username",
    #     "password_field":       "password",
    #     "extra_data":           {"destination": "/owa/", "flags": "0", "forcedownlevel": "0"},
    #     "success_url_contains": "/owa/",
    #     "failure_text":         "isn't right",
    # },
    # Example — WordPress:
    # "blog.yourcompany.com": {
    #     "login_url":            "/wp-login.php",
    #     "username_field":       "log",
    #     "password_field":       "pwd",
    #     "extra_data":           {"wp-submit": "Log+In", "redirect_to": "/wp-admin/", "testcookie": "1"},
    #     "success_url_contains": "/wp-admin/",
    #     "failure_text":         "incorrect",
    # },
}


# ═════════════════════════════════════════════════════════════════════════════
# PART 1 — Session Builder
# ═════════════════════════════════════════════════════════════════════════════

def build_session():
    """Create a requests session that behaves like a browser."""
    session = requests.Session()
    session.headers.update({
        "User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                           "AppleWebKit/537.36 (KHTML, like Gecko) "
                           "Chrome/120.0.0.0 Safari/537.36",
        "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection":      "keep-alive",
    })
    retry = Retry(
        total=MAX_LOGIN_RETRIES,
        backoff_factor=RETRY_WAIT_SECONDS,
        status_forcelist=RETRY_ON_STATUS,
        allowed_methods=["GET", "POST"],
        raise_on_status=False,
    )
    session.mount("https://", HTTPAdapter(max_retries=retry))
    session.mount("http://",  HTTPAdapter(max_retries=retry))
    return session


# ═════════════════════════════════════════════════════════════════════════════
# PART 2 — Domain Safety Check
# ═════════════════════════════════════════════════════════════════════════════

def is_authorised(domain: str) -> bool:
    """Check if domain is in the authorised whitelist."""
    if not AUTHORISED_DOMAINS:
        return True   # Empty list = allow all (pentest mode)
    domain_clean = normalize_domain(domain)
    for allowed in AUTHORISED_DOMAINS:
        if domain_clean == allowed or domain_clean.endswith("." + allowed):
            return True
    return False


def normalize_domain(raw: str) -> str:
    raw = str(raw).strip()
    if not raw or raw == "nan":
        return ""
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    try:
        parsed = urlparse(raw)
        return (parsed.netloc or parsed.path.split("/")[0]).lower()
    except Exception:
        return raw.lower()


def normalize_url(raw: str) -> str:
    raw = str(raw).strip()
    if not raw or raw == "nan":
        return ""
    if not raw.startswith(("http://", "https://")):
        return "https://" + raw
    return raw


# ═════════════════════════════════════════════════════════════════════════════
# PART 3 — Login Page Discovery
# ═════════════════════════════════════════════════════════════════════════════

def find_login_page(session, domain: str, original_url: str) -> tuple[str | None, dict]:
    """
    Find the login page for a domain.
    Respects DOMAIN_WALL_CLOCK_LIMIT — if the domain is too slow overall, give up.
    Returns (login_url, site_cfg_dict) or (None, {})
    """
    # Site-specific config takes priority
    cfg = SITE_CONFIGS.get(domain, {})
    if cfg.get("login_url"):
        login_url = f"https://{domain}{cfg['login_url']}"
        return login_url, cfg

    candidates = []
    if original_url and original_url not in ("", "nan"):
        candidates.append(normalize_url(original_url))
    for path in LOGIN_PATHS:
        candidates.append(f"https://{domain}{path}")

    wall_start = time.time()

    for url in candidates:
        # Abandon this domain if we've already spent too long on it
        elapsed = time.time() - wall_start
        if elapsed >= DOMAIN_WALL_CLOCK_LIMIT:
            log.warning(f"Domain wall-clock limit ({DOMAIN_WALL_CLOCK_LIMIT}s) "
                        f"reached while probing {domain} — giving up.")
            return None, {}

        try:
            resp = session.get(url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
            body = resp.text.lower()
            has_password_field = any(
                'type="password"' in body or
                f'name="{pf}"' in body or
                f"name='{pf}'" in body
                for pf in PASSWORD_FIELDS
            )
            if has_password_field or resp.status_code in (200, 401):
                log.debug(f"Login page found: {url} ({time.time()-wall_start:.1f}s)")
                return url, {}

        except requests.exceptions.ConnectTimeout:
            log.debug(f"Connect timeout probing {url} — trying next path")
            continue
        except requests.exceptions.ReadTimeout:
            log.debug(f"Read timeout probing {url} — trying next path")
            continue
        except requests.exceptions.ConnectionError:
            log.debug(f"Connection error probing {url} — trying next path")
            continue
        except Exception as e:
            log.debug(f"Error probing {url}: {e}")
            continue

    return None, {}


def extract_form_fields(session, login_url: str) -> dict:
    """
    GET the login page and extract any hidden form fields
    (CSRF tokens, nonces etc.) needed for a valid submission.
    """
    fields = {}
    try:
        resp = session.get(login_url, timeout=REQUEST_TIMEOUT, allow_redirects=True)
        body = resp.text

        # Extract hidden input fields
        hidden = re.findall(
            r'<input[^>]+type=["\']hidden["\'][^>]*name=["\']([^"\']+)["\'][^>]*value=["\']([^"\']*)["\']',
            body, re.IGNORECASE
        )
        hidden += re.findall(
            r'<input[^>]+name=["\']([^"\']+)["\'][^>]*type=["\']hidden["\'][^>]*value=["\']([^"\']*)["\']',
            body, re.IGNORECASE
        )
        for name, value in hidden:
            fields[name] = value

        # Extract _token, csrf_token, nonce etc. specifically
        csrf = re.search(
            r'(?:csrf[_-]?token|_token|nonce)["\'][^>]*value=["\']([^"\']+)["\']',
            body, re.IGNORECASE
        )
        if csrf:
            fields["_token"]     = csrf.group(1)
            fields["csrf_token"] = csrf.group(1)

    except Exception as e:
        log.debug(f"Could not extract form fields from {login_url}: {e}")

    return fields


# ═════════════════════════════════════════════════════════════════════════════
# PART 4 — Login Attempt
# ═════════════════════════════════════════════════════════════════════════════

def attempt_login(loginid: str, password: str, domain: str,
                  original_url: str) -> dict:
    """
    Attempt login with timeout and retry logic:
      - Each HTTP request respects CONNECT_TIMEOUT and READ_TIMEOUT.
      - If the domain doesn't respond within DOMAIN_WALL_CLOCK_LIMIT seconds
        total, the whole domain is abandoned with result TIMED OUT.
      - On network/server errors (not credential failures), retries up to
        MAX_LOGIN_RETRIES times with RETRY_WAIT_SECONDS between each.
      - A credential FAILURE (wrong password detected) is never retried.
    """
    result = {
        "login_result":    "ERROR",
        "status_code":     None,
        "redirect_url":    "",
        "signal_matched":  "",
        "login_url_used":  "",
        "cookies_set":     False,
        "attempts_made":   0,
        "time_taken_secs": 0.0,
    }

    # Safety check
    if not is_authorised(domain):
        result["login_result"]   = "SKIPPED"
        result["signal_matched"] = "Domain not in authorised whitelist"
        return result

    overall_start = time.time()
    session       = build_session()

    try:
        # ── Step 1: Find login page (with wall-clock timeout) ─────
        login_url, site_cfg = find_login_page(session, domain, original_url)

        elapsed = time.time() - overall_start
        if not login_url:
            if elapsed >= DOMAIN_WALL_CLOCK_LIMIT:
                result["login_result"]   = "TIMED OUT"
                result["signal_matched"] = (
                    f"Domain did not respond within {DOMAIN_WALL_CLOCK_LIMIT}s — skipped"
                )
            else:
                result["login_result"]   = "ERROR"
                result["signal_matched"] = "No login page found on domain"
            result["time_taken_secs"] = round(elapsed, 1)
            return result

        result["login_url_used"] = login_url

        # ── Step 2: GET login page for CSRF tokens ────────────────
        hidden_fields = extract_form_fields(session, login_url)

        # ── Step 3: Build POST payload ────────────────────────────
        u_field = site_cfg.get("username_field", USERNAME_FIELDS[0])
        p_field = site_cfg.get("password_field", PASSWORD_FIELDS[0])
        payload = {**hidden_fields}
        if site_cfg.get("extra_data"):
            payload.update(site_cfg["extra_data"])
        payload[u_field] = loginid
        payload[p_field] = password

        # ── Step 4: POST with retry loop ──────────────────────────
        last_exception = None
        resp           = None

        for attempt in range(1, MAX_LOGIN_RETRIES + 2):  # +2 = initial + retries
            result["attempts_made"] = attempt

            # Check overall wall-clock before each attempt
            elapsed = time.time() - overall_start
            if elapsed >= DOMAIN_WALL_CLOCK_LIMIT:
                result["login_result"]   = "TIMED OUT"
                result["signal_matched"] = (
                    f"Abandoned after {elapsed:.0f}s "
                    f"(limit: {DOMAIN_WALL_CLOCK_LIMIT}s) on attempt {attempt}"
                )
                result["time_taken_secs"] = round(elapsed, 1)
                return result

            try:
                resp = session.post(
                    login_url,
                    data=payload,
                    timeout=REQUEST_TIMEOUT,
                    allow_redirects=True,
                    headers={
                        "Content-Type": "application/x-www-form-urlencoded",
                        "Referer":      login_url,
                        "Origin":       f"https://{domain}",
                    }
                )

                # Got a response — break out of retry loop
                # (retries are only for no-response / server errors)
                if resp.status_code not in RETRY_ON_STATUS:
                    break

                # Server error — worth retrying
                log.warning(
                    f"Server error {resp.status_code} on attempt {attempt}/{MAX_LOGIN_RETRIES+1} "
                    f"for {domain} — waiting {RETRY_WAIT_SECONDS}s before retry"
                )
                if attempt <= MAX_LOGIN_RETRIES:
                    time.sleep(RETRY_WAIT_SECONDS)

            except requests.exceptions.ConnectTimeout:
                last_exception = f"Connect timeout after {CONNECT_TIMEOUT}s"
                log.warning(f"Attempt {attempt}: connect timeout on {domain}")
                if attempt <= MAX_LOGIN_RETRIES:
                    time.sleep(RETRY_WAIT_SECONDS)

            except requests.exceptions.ReadTimeout:
                last_exception = f"Read timeout after {READ_TIMEOUT}s"
                log.warning(f"Attempt {attempt}: read timeout on {domain}")
                if attempt <= MAX_LOGIN_RETRIES:
                    time.sleep(RETRY_WAIT_SECONDS)

            except requests.exceptions.ConnectionError as e:
                last_exception = f"Connection error: {e}"
                log.warning(f"Attempt {attempt}: connection error on {domain}")
                if attempt <= MAX_LOGIN_RETRIES:
                    time.sleep(RETRY_WAIT_SECONDS)

        # All retries exhausted with no response
        if resp is None:
            elapsed = time.time() - overall_start
            result["login_result"]    = "TIMED OUT"
            result["signal_matched"]  = (
                f"No response after {result['attempts_made']} attempt(s) — "
                f"{last_exception or 'unknown error'}"
            )
            result["time_taken_secs"] = round(elapsed, 1)
            return result

        # ── Step 5: Evaluate the response ─────────────────────────
        result["status_code"]  = resp.status_code
        result["redirect_url"] = resp.url
        final_url              = resp.url.lower()
        body_lower             = resp.text.lower()

        auth_cookie_names = ["session", "auth", "token", "jwt", "access",
                             "sid", "sessionid", "PHPSESSID", "ASP.NET_SessionId"]
        result["cookies_set"] = any(
            any(ck.lower() in c.name.lower() for ck in auth_cookie_names)
            for c in session.cookies
        )

        # Site-specific checks first
        if site_cfg.get("success_url_contains"):
            if site_cfg["success_url_contains"] in resp.url:
                result["login_result"]   = "SUCCESS"
                result["signal_matched"] = f"Redirected to {resp.url}"
                result["time_taken_secs"] = round(time.time() - overall_start, 1)
                return result

        if site_cfg.get("failure_text"):
            if site_cfg["failure_text"].lower() in body_lower:
                result["login_result"]   = "FAILURE"
                result["signal_matched"] = f"Failure text: '{site_cfg['failure_text']}'"
                result["time_taken_secs"] = round(time.time() - overall_start, 1)
                return result

        # Generic failure signals
        for signal in FAILURE_SIGNALS:
            if signal.lower() in body_lower or signal.lower() in final_url:
                result["login_result"]   = "FAILURE"
                result["signal_matched"] = f"Failure signal: '{signal}'"
                result["time_taken_secs"] = round(time.time() - overall_start, 1)
                return result

        # Generic success signals
        for signal in SUCCESS_SIGNALS:
            if signal.lower() in final_url or signal.lower() in body_lower:
                result["login_result"]   = "SUCCESS"
                result["signal_matched"] = f"Success signal: '{signal}'"
                result["time_taken_secs"] = round(time.time() - overall_start, 1)
                return result

        # Cookie-based determination
        if result["cookies_set"] and resp.status_code in (200, 302):
            result["login_result"]   = "SUCCESS"
            result["signal_matched"] = "Auth cookie issued after login"
            result["time_taken_secs"] = round(time.time() - overall_start, 1)
            return result

        # Status code fallback
        if resp.status_code == 401:
            result["login_result"]   = "FAILURE"
            result["signal_matched"] = "HTTP 401 Unauthorized"
        elif resp.status_code == 200 and login_url in resp.url:
            result["login_result"]   = "FAILURE"
            result["signal_matched"] = "Stayed on login page (no redirect)"
        elif resp.status_code in (200, 302, 303):
            result["login_result"]   = "UNKNOWN - Manual Review"
            result["signal_matched"] = f"HTTP {resp.status_code} — no clear signal"
        else:
            result["login_result"]   = "ERROR"
            result["signal_matched"] = f"Unexpected HTTP {resp.status_code}"

    except Exception as e:
        result["login_result"]   = "ERROR"
        result["signal_matched"] = f"Unexpected error: {str(e)}"

    result["time_taken_secs"] = round(time.time() - overall_start, 1)
    return result


# ═════════════════════════════════════════════════════════════════════════════
# PART 5 — HIBP Password Check (bonus — still no API key needed)
# ═════════════════════════════════════════════════════════════════════════════

_hibp_cache = {}

def check_hibp_password(password: str) -> dict:
    if not password or password in ("", "nan"):
        return {"hibp_pwned": False, "hibp_breach_count": 0}
    if password in _hibp_cache:
        return _hibp_cache[password]

    sha1   = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            timeout=10, headers={"Add-Padding": "true"}
        )
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                if ":" in line:
                    h, count = line.split(":", 1)
                    if h.strip() == suffix:
                        r = {"hibp_pwned": True, "hibp_breach_count": int(count.strip())}
                        _hibp_cache[password] = r
                        return r
    except Exception:
        pass

    r = {"hibp_pwned": False, "hibp_breach_count": 0}
    _hibp_cache[password] = r
    return r


def check_password_strength(password: str) -> dict:
    if not password or password in ("", "nan"):
        return {"pw_strength": "Unknown", "pw_entropy": 0.0}
    length  = len(password)
    charset = 0
    if any(c in string.ascii_lowercase for c in password): charset += 26
    if any(c in string.ascii_uppercase for c in password): charset += 26
    if any(c in string.digits          for c in password): charset += 10
    if any(c in string.punctuation     for c in password): charset += 32
    entropy = round(length * math.log2(charset), 1) if charset > 0 else 0
    if   entropy < 28: strength = "Very Weak"
    elif entropy < 36: strength = "Weak"
    elif entropy < 50: strength = "Moderate"
    elif entropy < 70: strength = "Strong"
    else:              strength = "Very Strong"
    return {"pw_strength": strength, "pw_entropy": entropy}


# ═════════════════════════════════════════════════════════════════════════════
# PART 6 — CSV Loading
# ═════════════════════════════════════════════════════════════════════════════

def find_col(df_cols, aliases: list):
    """Try a list of alias names to find a column. Returns first match or None."""
    lower_map = {c.lower().strip(): c for c in df_cols}
    for alias in aliases:
        # Exact match
        if alias in df_cols:
            return alias
        # Case-insensitive match
        if alias.lower().strip() in lower_map:
            return lower_map[alias.lower().strip()]
    # Partial match fallback (last resort)
    for alias in aliases:
        for col in df_cols:
            if alias.lower() in col.lower():
                return col
    return None


def load_csv_file(path: str):
    try:
        df = None
        for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252"]:
            try:
                df = pd.read_csv(path, encoding=enc)
                break
            except Exception:
                continue

        if df is None or df.empty:
            log.warning(f"Empty or unreadable: {path}")
            return None

        log.info(f"Columns in {os.path.basename(path)}: {list(df.columns)}")

        domain_col   = find_col(df.columns, COL_DOMAIN_ALIASES)
        url_col      = find_col(df.columns, COL_URL_ALIASES)
        loginid_col  = find_col(df.columns, COL_LOGINID_ALIASES)
        password_col = find_col(df.columns, COL_PASSWORD_ALIASES)

        log.info(f"  Mapped → LoginID: '{loginid_col}' | Password: '{password_col}' | "
                 f"Domain: '{domain_col}' | URL: '{url_col}'")

        missing = []
        if not loginid_col:                missing.append("LoginID / Login ID / Email")
        if not domain_col and not url_col: missing.append("Domain or URL column")
        if missing:
            log.error(f"Could not find required columns in {os.path.basename(path)}: {missing}")
            log.error(f"Columns found: {list(df.columns)}")
            return None

        rename = {}
        if loginid_col:  rename[loginid_col]  = "loginid"
        if password_col: rename[password_col] = "password"
        if domain_col:   rename[domain_col]   = "domain"
        if url_col:      rename[url_col]      = "url"
        df = df.rename(columns=rename)

        if "password" not in df.columns: df["password"] = ""
        if "domain"   not in df.columns: df["domain"]   = ""
        if "url"      not in df.columns: df["url"]      = ""

        df["domain"] = df.apply(
            lambda r: r["domain"] if str(r["domain"]).strip() not in ("", "nan")
                      else str(r["url"]).strip(), axis=1
        )

        for col in ["loginid", "password", "domain", "url"]:
            df[col] = df[col].astype(str).str.strip().replace("nan", "")

        df["source_file"] = os.path.basename(path)
        df = df[df["loginid"].notna() & (df["loginid"] != "")]
        df = df[df["domain"].notna()  & (df["domain"]  != "")]

        log.info(f"Loaded {len(df)} rows from: {os.path.basename(path)}")
        return df

    except Exception as e:
        log.error(f"Failed to load {path}: {e}")
        return None


def load_all_files(paths: list[str]):
    frames = [f for p in paths if (f := load_csv_file(p)) is not None]
    if not frames:
        log.error("No valid CSV files loaded.")
        sys.exit(1)
    combined = pd.concat(frames, ignore_index=True)
    log.info(f"Total records: {len(combined)} from {len(frames)} file(s)")
    return combined


# ═════════════════════════════════════════════════════════════════════════════
# PART 7 — Main Pipeline
# ═════════════════════════════════════════════════════════════════════════════

def run_login_triage(input_paths: list[str]):
    log.info("=" * 65)
    log.info("  CrowdStrike Recon — Credential Login Tester")
    log.info(f"  Files: {len(input_paths)} | Started: {datetime.now():%Y-%m-%d %H:%M}")
    if AUTHORISED_DOMAINS:
        log.info(f"  Authorised domains: {AUTHORISED_DOMAINS}")
    else:
        log.warning("  No domain whitelist set — testing ALL domains (pentest mode)")
    log.info("=" * 65)

    df    = load_all_files(input_paths)
    total = len(df)
    log.info(f"Testing {total} credentials...")

    results = []

    for _, row in tqdm(df.iterrows(), total=total, desc="Testing logins", unit="cred"):
        loginid  = str(row.get("loginid",  "")).strip()
        password = str(row.get("password", "")).strip()
        domain   = normalize_domain(str(row.get("domain", "")).strip())
        url      = str(row.get("url",      "")).strip()

        log.info(f"Testing: {loginid} @ {domain}")

        result = {
            "LoginID":     loginid,
            "Domain":      domain,
            "URL":         url,
            "Password":    "***REDACTED***",
            "source_file": row.get("source_file", ""),
        }

        # Login attempt
        login_result = attempt_login(loginid, password, domain, url)
        result.update(login_result)

        # Bonus checks
        result.update(check_hibp_password(password))
        result.update(check_password_strength(password))

        results.append(result)

        # Delay between attempts to avoid triggering lockout policies
        time.sleep(DELAY_BETWEEN)

    # ── Build output ──────────────────────────────────────────────
    out_df = pd.DataFrame(results)

    col_order = [
        "login_result", "signal_matched", "attempts_made", "time_taken_secs",
        "LoginID", "Domain", "URL", "source_file",
        "login_url_used", "status_code", "redirect_url", "cookies_set",
        "hibp_pwned", "hibp_breach_count",
        "pw_strength", "pw_entropy",
        "Password"
    ]
    existing  = [c for c in col_order if c in out_df.columns]
    out_df    = out_df[existing]

    success   = len(out_df[out_df["login_result"] == "SUCCESS"])
    failure   = len(out_df[out_df["login_result"] == "FAILURE"])
    unknown   = len(out_df[out_df["login_result"].str.contains("UNKNOWN",   na=False)])
    skipped   = len(out_df[out_df["login_result"] == "SKIPPED"])
    timed_out = len(out_df[out_df["login_result"] == "TIMED OUT"])
    error     = len(out_df[out_df["login_result"] == "ERROR"])

    summary_df = pd.DataFrame({
        "Metric": [
            "Run Date", "Input Files", "Total Credentials",
            "SUCCESS (login worked)", "FAILURE (login rejected)",
            "UNKNOWN (manual review)", "TIMED OUT (domain too slow)",
            "SKIPPED (not authorised)", "ERROR (site unreachable)",
            "Connect timeout (secs)", "Read timeout (secs)",
            "Domain wall-clock limit (secs)", "Max retries per login"
        ],
        "Value": [
            datetime.now().strftime("%Y-%m-%d %H:%M"),
            len(input_paths), total,
            success, failure, unknown, timed_out, skipped, error,
            CONNECT_TIMEOUT, READ_TIMEOUT,
            DOMAIN_WALL_CLOCK_LIMIT, MAX_LOGIN_RETRIES
        ]
    })

    # ── Write Excel ───────────────────────────────────────────────
    from openpyxl.styles import PatternFill, Font, Alignment
    from openpyxl.utils import get_column_letter

    with pd.ExcelWriter(OUTPUT_FILE, engine="openpyxl") as writer:
        summary_df.to_excel(writer, sheet_name="Summary",     index=False)
        out_df.to_excel(    writer, sheet_name="All Results",  index=False)

        for label, sheet in [
            ("SUCCESS",   "SUCCESS — Act Now"),
            ("FAILURE",   "FAILURE"),
            ("UNKNOWN",   "UNKNOWN — Review"),
            ("TIMED OUT", "TIMED OUT"),
            ("SKIPPED",   "SKIPPED"),
            ("ERROR",     "ERROR"),
        ]:
            subset = out_df[out_df["login_result"].str.contains(label, na=False)]
            if not subset.empty:
                subset.to_excel(writer, sheet_name=sheet, index=False)

        # Colour-code login_result column
        ws         = writer.sheets["All Results"]
        result_col = list(out_df.columns).index("login_result") + 1
        fill_map   = {
            "SUCCESS":   ("FF3B30", "FFFFFF"),  # Red    — credential works
            "FAILURE":   ("34C759", "FFFFFF"),  # Green  — rejected
            "UNKNOWN":   ("FFD60A", "000000"),  # Yellow — unclear
            "TIMED OUT": ("AF52DE", "FFFFFF"),  # Purple — domain too slow
            "SKIPPED":   ("8E8E93", "FFFFFF"),  # Grey   — not tested
            "ERROR":     ("FF9500", "FFFFFF"),  # Orange — site issue
        }
        for row_idx in range(2, len(out_df) + 2):
            cell = ws.cell(row=row_idx, column=result_col)
            val  = str(cell.value or "")
            for key, (bg, fg) in fill_map.items():
                if key in val:
                    cell.fill = PatternFill(start_color=bg, end_color=bg, fill_type="solid")
                    cell.font = Font(bold=True, color=fg)
                    break

        for col in ws.columns:
            max_len = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 4, 60)

        ws_sum = writer.sheets["Summary"]
        ws_sum.column_dimensions["A"].width = 32
        ws_sum.column_dimensions["B"].width = 20
        for row in ws_sum.iter_rows():
            for cell in row: cell.alignment = Alignment(wrap_text=True)

    print("\n" + "=" * 65)
    print(f"  Complete — Output: {OUTPUT_FILE}")
    print(f"  Total Tested : {total}")
    print(f"  SUCCESS      : {success}  ← credentials that WORKED")
    print(f"  FAILURE      : {failure}  ← credentials rejected")
    print(f"  UNKNOWN      : {unknown}  ← need manual review")
    print(f"  TIMED OUT    : {timed_out}  ← domain too slow, skipped")
    print(f"  SKIPPED      : {skipped}  ← domain not authorised")
    print(f"  ERROR        : {error}  ← site unreachable")
    print(f"  Timeouts     : connect={CONNECT_TIMEOUT}s  read={READ_TIMEOUT}s  "
          f"domain-limit={DOMAIN_WALL_CLOCK_LIMIT}s  retries={MAX_LOGIN_RETRIES}")
    print("=" * 65 + "\n")

    return out_df


# ═════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="CrowdStrike Recon — Credential Login Tester (Authorised Use Only)"
    )
    parser.add_argument("files",     nargs="*",    help="CSV file(s) to process")
    parser.add_argument("--folder",  "-f",         help="Folder of CSV files")
    parser.add_argument("--output",  "-o",         default=OUTPUT_FILE, help="Output filename")
    parser.add_argument("--domain",  "-d",         action="append",
                        help="Add authorised domain (can use multiple times)")
    parser.add_argument("--allow-all", action="store_true",
                        help="Skip domain whitelist check (pentest mode)")
    args = parser.parse_args()

    OUTPUT_FILE = args.output

    if args.domain:
        for d in args.domain:
            # Support comma-separated or space-separated domains in one argument
            for part in re.split(r'[,\s]+', d):
                part = part.strip()
                if part:
                    AUTHORISED_DOMAINS.append(part)

    if args.allow_all:
        AUTHORISED_DOMAINS.clear()
        log.warning("--allow-all set: domain whitelist disabled. Ensure you have authorisation.")

    input_files = list(args.files)
    if args.folder:
        found = list(Path(args.folder).glob("*.csv"))
        input_files.extend([str(p) for p in found])

    if not input_files:
        auto = list(Path(".").glob("*.csv"))
        if auto:
            input_files = [str(p) for p in auto]
        else:
            log.error("No CSV files found.")
            sys.exit(1)

    run_login_triage(input_files)
