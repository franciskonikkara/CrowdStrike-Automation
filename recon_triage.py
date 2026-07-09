"""
CrowdStrike Recon — Credential Exposure Triage Tool
No API key. No Azure. No logins. Works from CSV exports only.

DEFENSIVE USE ONLY:

No credential login attempts
No password submission to websites
HIBP password check uses k-anonymity: only first 5 chars of SHA1 hash are sent
EXPECTED CSV COLUMNS:
This script supports flexible CrowdStrike Recon export column names, including:

Email
Login ID
LoginID
Domain
Domain where credentials used
URL where credentials used
Url where credentials used
Password
OUTPUT:
recon_triage_results.xlsx

CHECKS:

LoginID format validity
Domain reachability using HTTP HEAD
URL reachability using HTTP HEAD
Login page probe using HTTP HEAD only
Email domain MX record check
HIBP password check using k-anonymity
Password strength / entropy
Credential reuse detection
INSTALL:
pip install pandas openpyxl requests dnspython tqdm

USAGE:
python recon_triage.py
python recon_triage.py export3.csv
python recon_triage.py export1.csv export2.csv export3.csv
python recon_triage.py --folder C:\Users\nmc5002\Scripts\ReconTriage
python recon_triage.py export3.csv --output recon_triage_results.xlsx
"""

import os
import re
import sys
import math
import time
import hashlib
import logging
import argparse
import socket
import string
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests
import pandas as pd
from tqdm import tqdm

Optional DNS package — gracefully skipped if not installed
try:
import dns.resolver
DNS_AVAILABLE = True
except ImportError:
DNS_AVAILABLE = False

─────────────────────────────────────────────────────────────────────────────
Logging
─────────────────────────────────────────────────────────────────────────────
logging.basicConfig(
level=logging.INFO,
format="%(asctime)s [%(levelname)s] %(message)s",
handlers=[
logging.StreamHandler(sys.stdout),
logging.FileHandler("recon_triage.log", encoding="utf-8")
]
)

log = logging.getLogger(name)

─────────────────────────────────────────────────────────────────────────────
Config
─────────────────────────────────────────────────────────────────────────────
OUTPUT_FILE = "recon_triage_results.xlsx"

REQUEST_TIMEOUT = 8
RATE_LIMIT_DELAY = 0.3

LOGIN_PATHS = [
"/login",
"/signin",
"/sign-in",
"/auth",
"/account/login",
"/user/login",
"/portal",
"/wp-login.php",
"/admin",
"/owa"
]

Preferred internal column names / expected names
COL_DOMAIN = "Domain where credentials used"
COL_URL = "URL where credentials used"
COL_LOGINID = "Login ID"
COL_PASSWORD = "Password"

═════════════════════════════════════════════════════════════════════════════
PART 1 — CSV Ingestion
═════════════════════════════════════════════════════════════════════════════
def normalize_col_name(name):
"""
Normalize column names by removing spaces, underscores, hyphens,
punctuation, and casing.

Examples:
  Login ID  -> loginid
  LoginID   -> loginid
  URL where credentials used -> urlwherecredentialsused
"""
return re.sub(r"[^a-z0-9]", "", str(name).lower())
def find_column_flexible(df_cols, exact_name, aliases=None):
"""
Find a column by:
1. Exact match
2. Case-insensitive match
3. Normalized match
4. Alias match
5. Partial normalized match
"""
aliases = aliases or []
candidates = [exact_name] + aliases

# 1. Exact match
for candidate in candidates:
    if candidate in df_cols:
        return candidate

# 2. Case-insensitive match
lower_map = {str(c).lower().strip(): c for c in df_cols}
for candidate in candidates:
    key = str(candidate).lower().strip()
    if key in lower_map:
        return lower_map[key]

# 3. Normalized match
normalized_map = {normalize_col_name(c): c for c in df_cols}
for candidate in candidates:
    key = normalize_col_name(candidate)
    if key in normalized_map:
        return normalized_map[key]

# 4/5. Partial normalized match
for candidate in candidates:
    candidate_norm = normalize_col_name(candidate)
    for col in df_cols:
        col_norm = normalize_col_name(col)

        if candidate_norm and candidate_norm in col_norm:
            return col

        if col_norm and col_norm in candidate_norm:
            return col

return None
def load_csv_file(path):
"""
Load a single CSV file and map columns to internal names:
loginid
password
domain
url
"""
try:
df = None

    # Try common CSV encodings
    for enc in ["utf-8", "utf-8-sig", "latin-1", "cp1252"]:
        try:
            df = pd.read_csv(path, encoding=enc)
            break
        except Exception:
            continue

    if df is None or df.empty:
        log.warning(f"Empty or unreadable file skipped: {path}")
        return None

    log.info(f"Columns in {os.path.basename(path)}: {list(df.columns)}")

    domain_col = find_column_flexible(
        df.columns,
        COL_DOMAIN,
        aliases=[
            "Domain where credentials used",
            "Domain",
            "Domain Used",
            "Credential Domain"
        ]
    )

    url_col = find_column_flexible(
        df.columns,
        COL_URL,
        aliases=[
            "URL where credentials used",
            "Url where credentials used",
            "URL",
            "Url",
            "Credential URL"
        ]
    )

    loginid_col = find_column_flexible(
        df.columns,
        COL_LOGINID,
        aliases=[
            "Login ID",
            "LoginID",
            "Login Id",
            "Login",
            "Email",
            "Username",
            "User Name",
            "User",
            "Account"
        ]
    )

    password_col = find_column_flexible(
        df.columns,
        COL_PASSWORD,
        aliases=[
            "Password",
            "Plaintext Password",
            "Credential Password"
        ]
    )

    # LoginID is required.
    # At least one of domain or URL is required.
    missing = []

    if not loginid_col:
        missing.append("'Login ID' or 'Email'")

    if not domain_col and not url_col:
        missing.append("'Domain where credentials used' or 'URL where credentials used'")

    if missing:
        log.error(f"Missing required columns in {os.path.basename(path)}: {missing}")
        log.error(f"Columns found: {list(df.columns)}")
        return None

    # Rename detected columns to internal standard names
    rename_map = {}

    if loginid_col:
        rename_map[loginid_col] = "loginid"

    if password_col:
        rename_map[password_col] = "password"

    if domain_col:
        rename_map[domain_col] = "domain"

    if url_col:
        rename_map[url_col] = "url"

    df = df.rename(columns=rename_map)

    # Fill optional missing columns
    if "password" not in df.columns:
        df["password"] = ""

    if "domain" not in df.columns:
        df["domain"] = ""

    if "url" not in df.columns:
        df["url"] = ""

    # If domain is blank, fall back to URL
    df["domain"] = df.apply(
        lambda r: r["domain"]
        if str(r["domain"]).strip().lower() not in ("", "nan", "none")
        else str(r["url"]).strip(),
        axis=1
    )

    # Clean internal fields
    for col in ["loginid", "password", "domain", "url"]:
        df[col] = (
            df[col]
            .astype(str)
            .str.strip()
            .replace("nan", "")
            .replace("None", "")
        )

    df["source_file"] = os.path.basename(path)

    # Drop rows with no loginid or no domain/url
    df = df[df["loginid"].notna() & (df["loginid"] != "")]
    df = df[df["domain"].notna() & (df["domain"] != "")]

    log.info(f"Loaded {len(df)} rows from: {os.path.basename(path)}")

    return df

except Exception as e:
    log.error(f"Failed to load {path}: {e}")
    return None
def load_all_files(paths):
"""
Load and combine multiple CSV files.
"""
frames = []

for path in paths:
    df = load_csv_file(path)

    if df is not None:
        frames.append(df)

if not frames:
    log.error("No valid CSV files loaded. Check column names and file paths.")
    sys.exit(1)

combined = pd.concat(frames, ignore_index=True)

log.info(f"Total records loaded: {len(combined)} from {len(frames)} file(s)")

return combined
═════════════════════════════════════════════════════════════════════════════
PART 2 — Normalization Helpers
═════════════════════════════════════════════════════════════════════════════
def normalize_domain(raw):
"""
Extract clean hostname from a URL or raw domain string.
"""
raw = str(raw).strip()

if not raw or raw.lower() in ("nan", "none"):
    return ""

if not raw.startswith(("http://", "https://")):
    raw = "https://" + raw

try:
    parsed = urlparse(raw)
    host = parsed.netloc or parsed.path.split("/")[0]
    return host.strip().lower()
except Exception:
    return raw.strip().lower()
def normalize_url(raw):
"""
Ensure URL has a scheme.
"""
raw = str(raw).strip()

if not raw or raw.lower() in ("nan", "none"):
    return ""

if not raw.startswith(("http://", "https://")):
    return "https://" + raw

return raw
═════════════════════════════════════════════════════════════════════════════
PART 3 — Individual Checks
═════════════════════════════════════════════════════════════════════════════
def check_loginid_format(loginid):
"""
Check whether login ID is a valid email or at least a plausible username.
"""
loginid = str(loginid).strip()

email_pattern = r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$"

is_email = bool(re.match(email_pattern, loginid))
is_valid = bool(loginid and len(loginid) >= 3)

email_domain = ""
if is_email and "@" in loginid:
    email_domain = loginid.split("@", 1)[1].lower()

return {
    "loginid_is_email": is_email,
    "loginid_valid": is_valid,
    "email_domain": email_domain
}
Domain reachability cache
_domain_cache = {}

def check_domain_reachable(domain_or_url):
"""
Check if domain is reachable using HEAD only.
No login attempts are made.
"""
domain = normalize_domain(domain_or_url)

if not domain:
    return {
        "domain_live": False,
        "domain_status_code": None
    }

if domain in _domain_cache:
    return _domain_cache[domain]

result = {
    "domain_live": False,
    "domain_status_code": None
}

for scheme in ["https", "http"]:
    try:
        resp = requests.head(
            f"{scheme}://{domain}",
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            headers={
                "User-Agent": "Mozilla/5.0 security-audit"
            }
        )

        result["domain_live"] = resp.status_code < 500
        result["domain_status_code"] = resp.status_code
        break

    except Exception:
        continue

_domain_cache[domain] = result

return result
URL reachability cache
_url_cache = {}

def check_url_reachable(url):
"""
Check if specific URL is reachable using HEAD only.
"""
url = normalize_url(url)

if not url:
    return {
        "url_live": False,
        "url_status_code": None
    }

if url in _url_cache:
    return _url_cache[url]

result = {
    "url_live": False,
    "url_status_code": None
}

try:
    resp = requests.head(
        url,
        timeout=REQUEST_TIMEOUT,
        allow_redirects=True,
        headers={
            "User-Agent": "Mozilla/5.0 security-audit"
        }
    )

    result["url_live"] = resp.status_code < 500
    result["url_status_code"] = resp.status_code

except Exception:
    pass

_url_cache[url] = result

return result
Login-page probe cache
_login_cache = {}

def check_login_page_exists(domain_or_url):
"""
Probe common login paths using HEAD only.
No credentials sent.
"""
domain = normalize_domain(domain_or_url)

if not domain:
    return {
        "login_page_found": False,
        "login_page_url": ""
    }

if domain in _login_cache:
    return _login_cache[domain]

result = {
    "login_page_found": False,
    "login_page_url": ""
}

for path in LOGIN_PATHS:
    for scheme in ["https", "http"]:
        url = f"{scheme}://{domain}{path}"

        try:
            resp = requests.head(
                url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
                headers={
                    "User-Agent": "Mozilla/5.0 security-audit"
                }
            )

            if resp.status_code in (200, 301, 302, 401, 403):
                result["login_page_found"] = True
                result["login_page_url"] = url
                _login_cache[domain] = result
                return result

        except Exception:
            continue

_login_cache[domain] = result

return result
MX record cache
_mx_cache = {}

def check_mx_record(email_domain):
"""
Check whether the email domain has MX records.
If dnspython is not installed, fall back to basic DNS resolution.
"""
email_domain = str(email_domain).strip().lower()

if not email_domain:
    return {
        "mx_exists": False
    }

if email_domain in _mx_cache:
    return _mx_cache[email_domain]

result = {
    "mx_exists": False
}

if DNS_AVAILABLE:
    try:
        dns.resolver.resolve(email_domain, "MX")
        result["mx_exists"] = True
    except Exception:
        pass
else:
    try:
        socket.getaddrinfo(email_domain, None)
        result["mx_exists"] = True
    except Exception:
        pass

_mx_cache[email_domain] = result

return result
HIBP password cache
_hibp_pw_cache = {}

def check_hibp_password(password):
"""
Check password against Have I Been Pwned Pwned Passwords API.

Privacy note:
  - The actual password is never sent.
  - The full hash is never sent.
  - Only the first 5 characters of SHA1(password) are sent.
"""
password = str(password)

if not password or password.lower() in ("nan", "none"):
    return {
        "hibp_pwned": False,
        "hibp_breach_count": 0
    }

if password in _hibp_pw_cache:
    return _hibp_pw_cache[password]

sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
prefix = sha1[:5]
suffix = sha1[5:]

try:
    resp = requests.get(
        f"https://api.pwnedpasswords.com/range/{prefix}",
        timeout=REQUEST_TIMEOUT,
        headers={
            "Add-Padding": "true",
            "User-Agent": "CrowdStrike-Recon-Triage/1.0"
        }
    )

    if resp.status_code == 200:
        for line in resp.text.splitlines():
            if ":" not in line:
                continue

            h, count = line.split(":", 1)

            if h.strip().upper() == suffix:
                result = {
                    "hibp_pwned": True,
                    "hibp_breach_count": int(count.strip())
                }

                _hibp_pw_cache[password] = result
                time.sleep(RATE_LIMIT_DELAY)

                return result

except Exception as e:
    log.debug(f"HIBP check error: {e}")

result = {
    "hibp_pwned": False,
    "hibp_breach_count": 0
}

_hibp_pw_cache[password] = result
time.sleep(RATE_LIMIT_DELAY)

return result
def check_password_strength(password):
"""
Estimate password strength using simple entropy calculation.
"""
password = str(password)

if not password or password.lower() in ("nan", "none"):
    return {
        "pw_strength": "Unknown",
        "pw_entropy": 0.0,
        "pw_length": 0
    }

length = len(password)
charset = 0

if any(c in string.ascii_lowercase for c in password):
    charset += 26

if any(c in string.ascii_uppercase for c in password):
    charset += 26

if any(c in string.digits for c in password):
    charset += 10

if any(c in string.punctuation for c in password):
    charset += 32

entropy = round(length * math.log2(charset), 1) if charset > 0 else 0.0

if entropy < 28:
    strength = "Very Weak"
elif entropy < 36:
    strength = "Weak"
elif entropy < 50:
    strength = "Moderate"
elif entropy < 70:
    strength = "Strong"
else:
    strength = "Very Strong"

return {
    "pw_strength": strength,
    "pw_entropy": entropy,
    "pw_length": length
}
═════════════════════════════════════════════════════════════════════════════
PART 4 — Credential Reuse Detection
═════════════════════════════════════════════════════════════════════════════
def flag_credential_reuse(df):
"""
Detect repeated LoginID + Password pairs across the data set.
"""
df["_key"] = df["loginid"].str.lower() + "|||" + df["password"]

counts = df["_key"].value_counts()

df["credential_reused"] = df["_key"].map(lambda k: counts[k] > 1)
df["reuse_count"] = df["_key"].map(lambda k: counts[k])

df.drop(columns=["_key"], inplace=True)

reused = int(df["credential_reused"].sum())

if reused:
    log.info(f"{reused} credential row(s) reused across multiple records")

return df
═════════════════════════════════════════════════════════════════════════════
PART 5 — Verdict Engine
═════════════════════════════════════════════════════════════════════════════
def determine_verdict(row):
"""
Assign a triage verdict based on passive signals.

Note:
  This does not prove that a credential works.
  It only prioritizes records based on risk indicators.
"""
score = 0
reasons = []

if not row.get("loginid_valid", False):
    reasons.append("Invalid LoginID format")

if row.get("domain_live", False):
    score += 2
    reasons.append(f"Domain is live HTTP {row.get('domain_status_code', '?')}")
else:
    reasons.append("Domain unreachable or dead")

if row.get("url_live", False):
    score += 1
    reasons.append(f"URL is live HTTP {row.get('url_status_code', '?')}")

if row.get("login_page_found", False):
    score += 2
    reasons.append(f"Login page found: {row.get('login_page_url', '')}")

if row.get("mx_exists", False):
    score += 1
    reasons.append("Email domain has MX records")

hibp_count = row.get("hibp_breach_count", 0)

if row.get("hibp_pwned", False):
    if hibp_count > 100000:
        score += 3
        reasons.append(f"Password appears in {hibp_count:,} breach records CRITICAL")
    elif hibp_count > 1000:
        score += 2
        reasons.append(f"Password appears in {hibp_count:,} breach records HIGH")
    else:
        score += 1
        reasons.append(f"Password appears in {hibp_count:,} breach records")

pw_strength = row.get("pw_strength", "Unknown")

if pw_strength in ("Very Weak", "Weak"):
    score += 1
    reasons.append(f"Weak password entropy {row.get('pw_entropy', 0)} bits")

if row.get("credential_reused", False):
    score += 1
    reasons.append(f"Credential reused across {row.get('reuse_count', 2)} records")

if not row.get("loginid_valid", True) and score < 3:
    verdict = "FALSE POSITIVE"
elif score >= 7:
    verdict = "TRUE POSITIVE"
elif score >= 5:
    verdict = "LIKELY TRUE POSITIVE"
elif score >= 3:
    verdict = "NEEDS REVIEW"
else:
    verdict = "FALSE POSITIVE"

reason_text = " | ".join(reasons) if reasons else "No signals found"

return verdict, reason_text, score
═════════════════════════════════════════════════════════════════════════════
PART 6 — Main Pipeline
═════════════════════════════════════════════════════════════════════════════
def run_triage(input_paths):
"""
Main triage pipeline.
"""
log.info("=" * 65)
log.info(" CrowdStrike Recon — Credential Exposure Triage")
log.info(f" Files: {len(input_paths)} | Started: {datetime.now():%Y-%m-%d %H:%M}")
log.info("=" * 65)

df = load_all_files(input_paths)
df = flag_credential_reuse(df)

total = len(df)

log.info(f"Starting triage of {total} credential rows...")

results = []

for _, row in tqdm(df.iterrows(), total=total, desc="Triaging", unit="cred"):
    loginid = str(row.get("loginid", "")).strip()
    password = str(row.get("password", "")).strip()
    domain = str(row.get("domain", "")).strip()
    url = str(row.get("url", "")).strip()

    result = {
        "LoginID": loginid,
        "Domain": domain,
        "URL": url,
        "Password": "***REDACTED***",
        "source_file": row.get("source_file", "")
    }

    result.update(check_loginid_format(loginid))
    result.update(check_domain_reachable(domain))
    result.update(check_url_reachable(url))
    result.update(check_login_page_exists(domain))
    result.update(check_mx_record(result.get("email_domain", "")))
    result.update(check_hibp_password(password))
    result.update(check_password_strength(password))

    result["credential_reused"] = row.get("credential_reused", False)
    result["reuse_count"] = row.get("reuse_count", 1)

    verdict, reason, score = determine_verdict(result)

    result["verdict"] = verdict
    result["verdict_reason"] = reason
    result["risk_score"] = score

    results.append(result)

out_df = pd.DataFrame(results)

col_order = [
    "verdict",
    "risk_score",
    "verdict_reason",
    "LoginID",
    "Domain",
    "URL",
    "source_file",
    "loginid_is_email",
    "loginid_valid",
    "email_domain",
    "domain_live",
    "domain_status_code",
    "url_live",
    "url_status_code",
    "login_page_found",
    "login_page_url",
    "mx_exists",
    "hibp_pwned",
    "hibp_breach_count",
    "pw_strength",
    "pw_entropy",
    "pw_length",
    "credential_reused",
    "reuse_count",
    "Password"
]

existing = [c for c in col_order if c in out_df.columns]
out_df = out_df[existing].sort_values("risk_score", ascending=False)

tp = len(out_df[out_df["verdict"] == "TRUE POSITIVE"])
likely = len(out_df[out_df["verdict"] == "LIKELY TRUE POSITIVE"])
review = len(out_df[out_df["verdict"] == "NEEDS REVIEW"])
fp = len(out_df[out_df["verdict"] == "FALSE POSITIVE"])

summary_df = pd.DataFrame({
    "Metric": [
        "Run Date",
        "Input Files",
        "Total Credential Rows",
        "TRUE POSITIVES",
        "LIKELY TRUE POSITIVES",
        "NEEDS REVIEW",
        "FALSE POSITIVES",
        "Unique Domains Checked",
        "Unique Passwords Checked vs HIBP",
        "Credential Reuse Rows",
        "DNS Library Available"
    ],
    "Value": [
        datetime.now().strftime("%Y-%m-%d %H:%M"),
        len(input_paths),
        total,
        tp,
        likely,
        review,
        fp,
        len(_domain_cache),
        len(_hibp_pw_cache),
        int(out_df["credential_reused"].sum()) if "credential_reused" in out_df.columns else 0,
        "Yes" if DNS_AVAILABLE else "No"
    ]
})

write_excel_output(summary_df, out_df)

print("\n" + "=" * 65)
print(f"  Triage Complete — Output: {OUTPUT_FILE}")
print(f"  Total Credential Rows : {total}")
print(f"  TRUE POSITIVE         : {tp}")
print(f"  LIKELY TRUE POSITIVE  : {likely}")
print(f"  NEEDS REVIEW          : {review}")
print(f"  FALSE POSITIVE        : {fp}")
print("=" * 65 + "\n")

return out_df
def write_excel_output(summary_df, out_df):
"""
Write the output Excel workbook with color-coded verdicts.
"""
from openpyxl.styles import PatternFill, Font, Alignment
from openpyxl.utils import get_column_letter

with pd.ExcelWriter(OUTPUT_FILE, engine="openpyxl") as writer:
    summary_df.to_excel(writer, sheet_name="Summary", index=False)
    out_df.to_excel(writer, sheet_name="All Results", index=False)

    verdict_sheets = [
        ("TRUE POSITIVE", "True Positives"),
        ("LIKELY TRUE POSITIVE", "Likely TPs"),
        ("NEEDS REVIEW", "Needs Review"),
        ("FALSE POSITIVE", "False Positives")
    ]

    for label, sheet in verdict_sheets:
        subset = out_df[out_df["verdict"] == label]

        if not subset.empty:
            subset.to_excel(writer, sheet_name=sheet, index=False)

    # Style All Results sheet
    ws = writer.sheets["All Results"]

    if "verdict" in out_df.columns:
        verdict_col = list(out_df.columns).index("verdict") + 1

        fill_map = {
            "TRUE POSITIVE": ("FF3B30", "FFFFFF"),
            "LIKELY TRUE POSITIVE": ("FF9500", "FFFFFF"),
            "NEEDS REVIEW": ("FFD60A", "000000"),
            "FALSE POSITIVE": ("34C759", "FFFFFF")
        }

        for row_idx in range(2, len(out_df) + 2):
            cell = ws.cell(row=row_idx, column=verdict_col)
            val = str(cell.value or "")

            if val in fill_map:
                bg, fg = fill_map[val]
                cell.fill = PatternFill(
                    start_color=bg,
                    end_color=bg,
                    fill_type="solid"
                )
                cell.font = Font(bold=True, color=fg)

    # Auto-fit All Results columns
    for col in ws.columns:
        max_len = max((len(str(c.value or "")) for c in col), default=10)
        ws.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 4, 60)

    # Style Summary sheet
    ws_sum = writer.sheets["Summary"]
    ws_sum.column_dimensions["A"].width = 32
    ws_sum.column_dimensions["B"].width = 28

    for row in ws_sum.iter_rows():
        for cell in row:
            cell.alignment = Alignment(wrap_text=True)

    # Auto-fit other sheets
    for sheet_name, sheet_obj in writer.sheets.items():
        if sheet_name in ("Summary", "All Results"):
            continue

        for col in sheet_obj.columns:
            max_len = max((len(str(c.value or "")) for c in col), default=10)
            sheet_obj.column_dimensions[get_column_letter(col[0].column)].width = min(max_len + 4, 60)
═════════════════════════════════════════════════════════════════════════════
Entry Point
═════════════════════════════════════════════════════════════════════════════
if name == "main":
parser = argparse.ArgumentParser(
description="CrowdStrike Recon Credential Triage — CSV Input, No API Key Required"
)

parser.add_argument(
    "files",
    nargs="*",
    help="CSV file(s) to process"
)

parser.add_argument(
    "--folder",
    "-f",
    default=None,
    help="Folder containing CSV files"
)

parser.add_argument(
    "--output",
    "-o",
    default=OUTPUT_FILE,
    help="Output Excel filename"
)

args = parser.parse_args()

OUTPUT_FILE = args.output

input_files = list(args.files)

if args.folder:
    found = list(Path(args.folder).glob("*.csv"))
    input_files.extend([str(p) for p in found])
    log.info(f"Found {len(found)} CSV file(s) in: {args.folder}")

if not input_files:
    auto = [p for p in Path(".").glob("*.csv")]

    if auto:
        log.info(f"Auto-discovered {len(auto)} CSV file(s) in current folder.")
        input_files = [str(p) for p in auto]
    else:
        log.error("No CSV files found. Pass filenames as arguments or use --folder.")
        sys.exit(1)

run_triage(input_files)
