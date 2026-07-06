"""
CrowdStrike Falcon Recon - Credential Exposure Validator
=========================================================
DEFENSIVE USE ONLY — No active login attempts are made.

This script:
1. Ingests credentials from CrowdStrike Recon API OR an exported Excel file
2. Checks each email/domain against Azure AD Sign-In Logs (read-only)
3. Checks if credentials appear in known breach databases (HaveIBeenPwned)
4. Outputs a results Excel with True Positive / False Positive verdicts

TRUE POSITIVE  = Credential confirmed active/used in your environment (found in audit logs)
FALSE POSITIVE = Credential not found in your environment's sign-in history

Requirements:
    pip install falconpy pandas openpyxl requests msal python-dotenv

Setup:
    Create a .env file with:
        FALCON_CLIENT_ID=your_client_id
        FALCON_CLIENT_SECRET=your_client_secret
        AZURE_TENANT_ID=your_tenant_id
        AZURE_CLIENT_ID=your_app_client_id
        AZURE_CLIENT_SECRET=your_app_client_secret
        HIBP_API_KEY=your_haveibeenpwned_api_key  (optional)
"""

import os
import sys
import time
import hashlib
import logging
import requests
import pandas as pd
from datetime import datetime, timedelta
from dotenv import load_dotenv

# ── Logging ──────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("recon_validator.log")
    ]
)
log = logging.getLogger(__name__)

load_dotenv()

# ── Config ────────────────────────────────────────────────────────────────────
FALCON_CLIENT_ID     = os.getenv("FALCON_CLIENT_ID")
FALCON_CLIENT_SECRET = os.getenv("FALCON_CLIENT_SECRET")
FALCON_BASE_URL      = os.getenv("FALCON_BASE_URL", "https://api.crowdstrike.com")

AZURE_TENANT_ID      = os.getenv("AZURE_TENANT_ID")
AZURE_CLIENT_ID      = os.getenv("AZURE_CLIENT_ID")
AZURE_CLIENT_SECRET  = os.getenv("AZURE_CLIENT_SECRET")

HIBP_API_KEY         = os.getenv("HIBP_API_KEY", "")  # Optional

EXCEL_INPUT_PATH     = os.getenv("EXCEL_INPUT_PATH", "recon_export.xlsx")
OUTPUT_PATH          = "recon_validation_results.xlsx"

# Expected column names in the exported Excel (adjust to match your export)
COL_EMAIL    = "email"
COL_PASSWORD = "password"
COL_DOMAIN   = "domain"


# ═════════════════════════════════════════════════════════════════════════════
# PART 1 — CrowdStrike Recon API Ingest
# ═════════════════════════════════════════════════════════════════════════════

def get_falcon_token() -> str:
    """Obtain a CrowdStrike OAuth2 token."""
    url = f"{FALCON_BASE_URL}/oauth2/token"
    resp = requests.post(url, data={
        "client_id":     FALCON_CLIENT_ID,
        "client_secret": FALCON_CLIENT_SECRET
    })
    resp.raise_for_status()
    token = resp.json().get("access_token")
    log.info("✅ CrowdStrike OAuth2 token obtained.")
    return token


def fetch_recon_exposed_records(token: str, max_records: int = 500) -> list[dict]:
    """
    Fetch exposed credential records from Falcon Recon API.
    Uses GetNotificationsExposedDataRecordsV1 endpoint.
    Returns a list of dicts with email, password, domain fields.
    """
    headers = {"Authorization": f"Bearer {token}"}
    records = []

    # Step 1: Query for IDs
    query_url = f"{FALCON_BASE_URL}/recon/queries/notifications-exposed-data-records/v1"
    params = {"limit": max_records, "sort": "created_date|desc"}
    resp = requests.get(query_url, headers=headers, params=params)

    if resp.status_code != 200:
        log.warning(f"Recon query returned {resp.status_code}: {resp.text}")
        return []

    ids = resp.json().get("resources", [])
    log.info(f"Found {len(ids)} exposed data record IDs in Recon.")

    if not ids:
        return []

    # Step 2: Fetch details for those IDs (in batches of 100)
    detail_url = f"{FALCON_BASE_URL}/recon/entities/notifications-exposed-data-records/v1"
    for i in range(0, len(ids), 100):
        batch = ids[i:i+100]
        resp = requests.get(detail_url, headers=headers, params=[("ids", id_) for id_ in batch])
        if resp.status_code != 200:
            log.warning(f"Batch fetch failed: {resp.status_code}")
            continue
        for item in resp.json().get("resources", []):
            # Extract fields — adjust keys based on actual API response
            records.append({
                "source":   "CrowdStrike Recon API",
                "email":    item.get("email_address", item.get("user_name", "")),
                "password": item.get("password", ""),
                "domain":   item.get("domain", item.get("site", "")),
                "bot_id":   item.get("bot_id", ""),
                "found_on": item.get("created_date", ""),
            })

    log.info(f"Fetched {len(records)} exposed credential records from Recon API.")
    return records


# ═════════════════════════════════════════════════════════════════════════════
# PART 2 — Excel Import (fallback / supplement)
# ═════════════════════════════════════════════════════════════════════════════

def load_from_excel(path: str) -> list[dict]:
    """Load credentials from a CrowdStrike Recon exported Excel file."""
    if not os.path.exists(path):
        log.warning(f"Excel file not found: {path}")
        return []

    df = pd.read_excel(path, engine="openpyxl")
    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

    required = [COL_EMAIL, COL_DOMAIN]
    missing = [c for c in required if c not in df.columns]
    if missing:
        log.error(f"Excel missing columns: {missing}. Available: {list(df.columns)}")
        return []

    if COL_PASSWORD not in df.columns:
        df[COL_PASSWORD] = ""

    records = df[[COL_EMAIL, COL_PASSWORD, COL_DOMAIN]].fillna("").to_dict("records")
    records = [{**r, "source": "Excel Export"} for r in records]
    log.info(f"Loaded {len(records)} records from Excel: {path}")
    return records


# ═════════════════════════════════════════════════════════════════════════════
# PART 3 — Azure AD Sign-In Log Check (Read-Only / Defensive)
# ═════════════════════════════════════════════════════════════════════════════

def get_azure_token() -> str | None:
    """Get Microsoft Graph API token using client credentials."""
    if not all([AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET]):
        log.warning("Azure credentials not configured — skipping Azure checks.")
        return None

    url = f"https://login.microsoftonline.com/{AZURE_TENANT_ID}/oauth2/v2.0/token"
    resp = requests.post(url, data={
        "grant_type":    "client_credentials",
        "client_id":     AZURE_CLIENT_ID,
        "client_secret": AZURE_CLIENT_SECRET,
        "scope":         "https://graph.microsoft.com/.default"
    })
    if resp.status_code != 200:
        log.warning(f"Azure token failed: {resp.text}")
        return None
    log.info("✅ Azure Graph API token obtained.")
    return resp.json().get("access_token")


def check_email_in_azure_signin_logs(email: str, azure_token: str, days_back: int = 90) -> dict:
    """
    Check Azure AD Sign-In Logs (read-only) for activity by this email.
    Returns presence info — does NOT attempt a login.

    Requires: AuditLog.Read.All permission on the Azure App Registration.
    """
    if not azure_token or not email:
        return {"azure_found": False, "azure_last_signin": None, "azure_signin_count": 0}

    since = (datetime.utcnow() - timedelta(days=days_back)).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
    headers = {"Authorization": f"Bearer {azure_token}"}
    params = {
        "$filter": f"userPrincipalName eq '{email}' and createdDateTime ge {since}",
        "$top": 10,
        "$orderby": "createdDateTime desc",
        "$select": "userPrincipalName,createdDateTime,appDisplayName,ipAddress,status,location"
    }

    try:
        resp = requests.get(url, headers=headers, params=params, timeout=15)
        if resp.status_code == 200:
            entries = resp.json().get("value", [])
            if entries:
                last = entries[0]
                return {
                    "azure_found":       True,
                    "azure_last_signin": last.get("createdDateTime", ""),
                    "azure_signin_count": len(entries),
                    "azure_last_app":    last.get("appDisplayName", ""),
                    "azure_last_ip":     last.get("ipAddress", ""),
                    "azure_status":      last.get("status", {}).get("errorCode", 0),
                }
            return {"azure_found": False, "azure_last_signin": None, "azure_signin_count": 0}
        elif resp.status_code == 403:
            log.warning("Azure: Insufficient permissions for sign-in logs (need AuditLog.Read.All).")
        else:
            log.warning(f"Azure sign-in log check failed for {email}: {resp.status_code}")
    except Exception as e:
        log.error(f"Azure check error for {email}: {e}")

    return {"azure_found": False, "azure_last_signin": None, "azure_signin_count": 0}


def check_user_exists_in_azure(email: str, azure_token: str) -> bool:
    """Check if the user account exists in your Entra ID tenant."""
    if not azure_token or not email:
        return False
    url = f"https://graph.microsoft.com/v1.0/users/{email}"
    headers = {"Authorization": f"Bearer {azure_token}"}
    try:
        resp = requests.get(url, headers=headers, timeout=10)
        return resp.status_code == 200
    except Exception:
        return False


# ═════════════════════════════════════════════════════════════════════════════
# PART 4 — HaveIBeenPwned Check (Password Hash Check — k-Anonymity)
# ═════════════════════════════════════════════════════════════════════════════

def check_hibp_password(password: str) -> dict:
    """
    Check password against HaveIBeenPwned using k-Anonymity (safe — only
    first 5 chars of SHA1 hash are sent, never the actual password).
    """
    if not password:
        return {"hibp_pwned": False, "hibp_count": 0}

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},
            timeout=10
        )
        if resp.status_code == 200:
            for line in resp.text.splitlines():
                h, count = line.split(":")
                if h == suffix:
                    return {"hibp_pwned": True, "hibp_count": int(count)}
        return {"hibp_pwned": False, "hibp_count": 0}
    except Exception as e:
        log.warning(f"HIBP check failed: {e}")
        return {"hibp_pwned": False, "hibp_count": 0}


def check_hibp_email(email: str) -> dict:
    """Check if email appears in HIBP breach database (requires API key)."""
    if not HIBP_API_KEY or not email:
        return {"hibp_email_breached": False, "hibp_breach_count": 0, "hibp_breaches": ""}

    try:
        resp = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers={
                "hibp-api-key":  HIBP_API_KEY,
                "User-Agent":    "CrowdStrike-Recon-Validator/1.0"
            },
            timeout=10
        )
        if resp.status_code == 200:
            breaches = resp.json()
            names = ", ".join([b.get("Name", "") for b in breaches])
            return {
                "hibp_email_breached": True,
                "hibp_breach_count":   len(breaches),
                "hibp_breaches":       names
            }
        elif resp.status_code == 404:
            return {"hibp_email_breached": False, "hibp_breach_count": 0, "hibp_breaches": ""}
        else:
            log.warning(f"HIBP email check returned {resp.status_code} for {email}")
    except Exception as e:
        log.warning(f"HIBP email check failed: {e}")

    return {"hibp_email_breached": False, "hibp_breach_count": 0, "hibp_breaches": ""}


# ═════════════════════════════════════════════════════════════════════════════
# PART 5 — Verdict Engine
# ═════════════════════════════════════════════════════════════════════════════

def determine_verdict(row: dict) -> tuple[str, str]:
    """
    Determine TRUE POSITIVE or FALSE POSITIVE based on evidence.

    TRUE POSITIVE criteria (any one sufficient):
      - User exists in your Azure tenant AND has recent sign-in activity
      - Password found in HIBP with high breach count AND user exists in tenant

    FALSE POSITIVE:
      - User not found in tenant
      - No sign-in activity in last 90 days
    """
    reasons = []

    user_in_tenant  = row.get("user_exists_in_tenant", False)
    azure_found     = row.get("azure_found", False)
    signin_count    = row.get("azure_signin_count", 0)
    hibp_pwned      = row.get("hibp_pwned", False)
    hibp_count      = row.get("hibp_count", 0)
    email_breached  = row.get("hibp_email_breached", False)

    score = 0

    if user_in_tenant:
        score += 2
        reasons.append("User exists in tenant")

    if azure_found and signin_count > 0:
        score += 3
        reasons.append(f"Active sign-ins found ({signin_count} in last 90d)")

    if hibp_pwned and hibp_count > 100:
        score += 1
        reasons.append(f"Password in {hibp_count:,} breach records")

    if email_breached:
        score += 1
        reasons.append("Email in known breach databases")

    if score >= 4:
        verdict = "✅ TRUE POSITIVE"
    elif score >= 2:
        verdict = "⚠️ LIKELY TRUE POSITIVE"
    elif score == 1:
        verdict = "🔶 POSSIBLE (Review)"
    else:
        verdict = "❌ FALSE POSITIVE"

    return verdict, " | ".join(reasons) if reasons else "No evidence found in tenant"


# ═════════════════════════════════════════════════════════════════════════════
# PART 6 — Main Pipeline
# ═════════════════════════════════════════════════════════════════════════════

def run_validation(use_api: bool = True, excel_path: str = EXCEL_INPUT_PATH):
    log.info("=" * 60)
    log.info("CrowdStrike Recon Credential Validator — Starting")
    log.info("=" * 60)

    # ── Step 1: Collect credentials ──────────────────────────────
    all_records = []

    if use_api and FALCON_CLIENT_ID and FALCON_CLIENT_SECRET:
        try:
            token = get_falcon_token()
            api_records = fetch_recon_exposed_records(token)
            all_records.extend(api_records)
        except Exception as e:
            log.error(f"Falcon API ingest failed: {e}")

    excel_records = load_from_excel(excel_path)
    all_records.extend(excel_records)

    # Deduplicate by email+password
    seen = set()
    unique_records = []
    for r in all_records:
        key = (r.get("email", "").lower(), r.get("password", ""))
        if key not in seen:
            seen.add(key)
            unique_records.append(r)

    log.info(f"Total unique credential records to validate: {len(unique_records)}")

    if not unique_records:
        log.warning("No records to process. Check your API credentials or Excel path.")
        return

    # ── Step 2: Get Azure token ───────────────────────────────────
    azure_token = get_azure_token()

    # ── Step 3: Validate each record ──────────────────────────────
    results = []
    total = len(unique_records)

    for i, record in enumerate(unique_records, 1):
        email    = str(record.get("email", "")).strip()
        password = str(record.get("password", "")).strip()
        domain   = str(record.get("domain", "")).strip()

        log.info(f"[{i}/{total}] Checking: {email} @ {domain}")

        row = {
            "email":    email,
            "domain":   domain,
            "password": "***REDACTED***",   # Never log actual passwords
            "source":   record.get("source", ""),
            "found_on": record.get("found_on", ""),
        }

        # Azure checks
        if azure_token:
            row["user_exists_in_tenant"] = check_user_exists_in_azure(email, azure_token)
            azure_result = check_email_in_azure_signin_logs(email, azure_token)
            row.update(azure_result)
        else:
            row["user_exists_in_tenant"] = False
            row.update({"azure_found": False, "azure_last_signin": None, "azure_signin_count": 0})

        # HIBP checks (password — k-anonymity safe)
        hibp_pw = check_hibp_password(password)
        row.update(hibp_pw)

        # HIBP email breach check
        hibp_email = check_hibp_email(email)
        row.update(hibp_email)

        # Verdict
        verdict, reason = determine_verdict(row)
        row["verdict"] = verdict
        row["verdict_reason"] = reason

        results.append(row)

        # Rate limiting — be respectful to APIs
        time.sleep(0.5)

    # ── Step 4: Export Results ────────────────────────────────────
    df = pd.DataFrame(results)

    # Reorder columns for readability
    col_order = [
        "verdict", "verdict_reason", "email", "domain", "source", "found_on",
        "user_exists_in_tenant", "azure_found", "azure_signin_count",
        "azure_last_signin", "azure_last_app", "azure_last_ip", "azure_status",
        "hibp_pwned", "hibp_count", "hibp_email_breached",
        "hibp_breach_count", "hibp_breaches", "password"
    ]
    existing_cols = [c for c in col_order if c in df.columns]
    df = df[existing_cols]

    # Summary stats
    total_records   = len(df)
    true_positives  = len(df[df["verdict"].str.contains("TRUE POSITIVE", na=False)])
    likely_tp       = len(df[df["verdict"].str.contains("LIKELY", na=False)])
    false_positives = len(df[df["verdict"].str.contains("FALSE POSITIVE", na=False)])
    review_needed   = len(df[df["verdict"].str.contains("POSSIBLE", na=False)])

    summary_df = pd.DataFrame([{
        "Run Date":             datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC"),
        "Total Records":        total_records,
        "✅ True Positives":    true_positives,
        "⚠️ Likely True Pos":  likely_tp,
        "🔶 Needs Review":     review_needed,
        "❌ False Positives":  false_positives,
        "Azure Connected":      "Yes" if azure_token else "No",
        "HIBP Connected":       "Yes" if HIBP_API_KEY else "No (password hash check only)",
    }])

    # Write to Excel with formatting
    with pd.ExcelWriter(OUTPUT_PATH, engine="openpyxl") as writer:
        summary_df.to_excel(writer, sheet_name="Summary", index=False)
        df.to_excel(writer, sheet_name="Results", index=False)

        # Color code verdict column
        wb = writer.book
        ws = writer.sheets["Results"]

        from openpyxl.styles import PatternFill, Font
        verdict_col = df.columns.get_loc("verdict") + 1  # 1-indexed

        color_map = {
            "TRUE POSITIVE":  "FF4444",  # Red — active threat
            "LIKELY TRUE":    "FF8C00",  # Orange
            "POSSIBLE":       "FFD700",  # Yellow
            "FALSE POSITIVE": "90EE90",  # Green
        }

        for row_idx in range(2, len(df) + 2):
            cell = ws.cell(row=row_idx, column=verdict_col)
            val = str(cell.value or "")
            for key, color in color_map.items():
                if key in val:
                    cell.fill = PatternFill(start_color=color, end_color=color, fill_type="solid")
                    cell.font = Font(bold=True)
                    break

        # Auto-width columns
        for col in ws.columns:
            max_len = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 50)

    log.info("=" * 60)
    log.info(f"✅ Validation complete. Results saved to: {OUTPUT_PATH}")
    log.info(f"   Total: {total_records} | True Positive: {true_positives} | "
             f"Likely TP: {likely_tp} | Review: {review_needed} | False Positive: {false_positives}")
    log.info("=" * 60)

    return df


# ═════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="CrowdStrike Recon Credential Exposure Validator"
    )
    parser.add_argument(
        "--excel", default=EXCEL_INPUT_PATH,
        help="Path to CrowdStrike exported Excel file (default: recon_export.xlsx)"
    )
    parser.add_argument(
        "--no-api", action="store_true",
        help="Skip CrowdStrike Recon API — use Excel only"
    )
    parser.add_argument(
        "--output", default=OUTPUT_PATH,
        help="Output Excel file path (default: recon_validation_results.xlsx)"
    )

    args = parser.parse_args()
    OUTPUT_PATH = args.output

    run_validation(
        use_api=not args.no_api,
        excel_path=args.excel
    )
