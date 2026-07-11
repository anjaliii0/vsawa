import os
import json
import time
import socket
import sqlite3
import threading
import datetime
import ipaddress
import hashlib
import requests
from urllib.parse import urlparse
from datetime import timedelta

from flask import Flask, request, jsonify, make_response
from flask_cors import CORS

from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import (
    JWTManager, create_access_token,
    jwt_required, get_jwt_identity
)

from werkzeug.utils import secure_filename
from androguard.core.apk import APK
import re

from db import get_conn
from rag.rag import get_cwe_context, is_ready as rag_is_ready


def load_env_file(path: str) -> None:
    if not os.path.exists(path):
        return

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key and (key.startswith("GEMINI_") or key.startswith("GOOGLE_") or key not in os.environ):
                os.environ[key] = value


load_env_file(os.path.join(os.path.dirname(__file__), ".env"))

# ZAP primitives ---------------------------------------------------------------------------------------------------
from zap_client import (
    zap_version,
    access_url,
    spider_scan, spider_status,
    ascan_scan, ascan_status,
    spider_stop, ascan_stop,
    fetch_alerts
)

app = Flask(__name__)
app.url_map.strict_slashes = False

CORS(app)

app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", "dev-change-me")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = False
jwt = JWTManager(app)

ALLOWED_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}
ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "0") == "1"
STOPPED_SCAN_IDS = set()
STOPPED_SCAN_LOCK = threading.Lock()

UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/data/uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "100"))
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

# -----------------------------------------------------------------------------------------------------------------
# helpers

def now_iso():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def migrate_ai_columns():
    """Safely add ai_analysis columns to an existing DB without losing data."""
    conn = get_conn()
    try:
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(findings)").fetchall()}
        if "ai_analysis" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN ai_analysis TEXT")
        if "ai_analysis_at" not in cols:
            conn.execute("ALTER TABLE findings ADD COLUMN ai_analysis_at TEXT")
        conn.commit()
    finally:
        conn.close()


migrate_ai_columns()


def normalize_severity(zap_risk: str) -> str:
    r = (zap_risk or "").strip().lower()
    if "critical" in r:
        return "CRITICAL"
    if "high" in r:
        return "HIGH"
    if "medium" in r:
        return "MEDIUM"
    if "low" in r:
        return "LOW"
    return "INFO"


def safe_update_scan(conn, scan_id: int, **fields):
   
    if not fields:
        return

    with STOPPED_SCAN_LOCK:
        if scan_id in STOPPED_SCAN_IDS and fields.get("phase") != "STOPPED":
            return

    try:
        current = conn.execute(
            "SELECT status, phase, error_message FROM scans WHERE scan_id=?",
            (scan_id,)
        ).fetchone()
        if (
            current
            and current["status"] == "FAILED"
            and current["phase"] == "STOPPED"
            and current["error_message"] == "STOPPED_BY_USER"
            and fields.get("phase") != "STOPPED"
        ):
            return
    except sqlite3.OperationalError:
        pass

    cols = []
    vals = []
    for k, v in fields.items():
        cols.append(f"{k}=?")
        vals.append(v)

    vals.append(scan_id)
    sql = f"UPDATE scans SET {', '.join(cols)} WHERE scan_id=?"

    try:
        conn.execute(sql, tuple(vals))
        conn.commit()
    except sqlite3.OperationalError as e:
        # If columns not migrated, don't kill scanning
        conn.execute(
            "UPDATE scans SET error_message=? WHERE scan_id=?",
            (f"PROGRESS_UPDATE_SKIPPED: {e}", scan_id),
        )
        conn.commit()


def get_or_create_url_target(conn, user_id: int, url: str) -> int:
    row = conn.execute("SELECT target_id FROM url_targets WHERE url=?", (url,)).fetchone()
    if row:
        return int(row["target_id"])

    conn.execute("INSERT INTO targets(user_id, target_type) VALUES(?, 'URL')", (user_id,))
    target_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    parsed = urlparse(url)
    protocol = parsed.scheme or None
    domain = parsed.hostname or None
    path = parsed.path or "/"

    conn.execute("""
        INSERT INTO url_targets(target_id, url, url_type, protocol, domain, path)
        VALUES(?, ?, 'WEB', ?, ?, ?)
    """, (target_id, url, protocol, domain, path))

    return int(target_id)

def create_apk_target(conn, user_id: int, file_name: str, file_size: int) -> int:
    # Always create a new APK target (v1)
    conn.execute("INSERT INTO targets(user_id, target_type) VALUES(?, 'APK')", (user_id,))
    target_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

    conn.execute("""
        INSERT INTO apk_files(target_id, file_name, file_size)
        VALUES(?, ?, ?)
    """, (target_id, file_name, int(file_size)))

    return int(target_id)

# ------------------------------------------------------------------------------------------------------------------
# SSRF guard (MVP-level safety)

def _is_private_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_multicast
        )
    except ValueError:
        return True


def validate_target_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http/https URLs are allowed")
    if not parsed.netloc:
        raise ValueError("Invalid URL (missing host)")

    host = parsed.hostname
    if not host:
        raise ValueError("Invalid URL (missing hostname)")

    if not ALLOW_PRIVATE_TARGETS:
        if host.lower() in ("localhost",):
            raise ValueError("Refusing to scan localhost")

        try:
            ipaddress.ip_address(host)
            ip = host
            if _is_private_ip(ip):
                raise ValueError("Refusing to scan private/link-local/reserved IP targets")
            return
        except ValueError:
            try:
                ip = socket.gethostbyname(host)
            except Exception:
                raise ValueError("Could not resolve hostname")

            if _is_private_ip(ip):
                raise ValueError("Refusing to scan targets resolving to private/link-local/reserved IPs")


# -----------------------------------------------------------------------------------------------------------------
# Streaming ingest (dedupe)

def _fingerprint(alert: dict, inst: dict) -> str:
    """
    Stable key so we don't insert duplicates every poll.
    Uses alert title + risk + instance url + param + method.
    """
    parts = [
        (alert.get("alert") or "").strip(),
        (alert.get("risk") or "").strip(),
        (inst.get("url") or inst.get("uri") or alert.get("url") or "").strip(),
        (inst.get("param") or "").strip(),
        (inst.get("method") or "").strip(),
    ]
    raw = "|".join(parts).encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()


def ingest_alerts_incremental(conn, scan_id: int, alerts: list) -> int:
    """
    Inserts only NEW findings for this scan.
    Stores a wrapper JSON in findings.raw_json: {"_fp":..., "zap_alert":..., "zap_instance":...}
    Returns number of new findings inserted on this call.
    """
    # existing fingerprints for this scan
    existing = set()
    rows = conn.execute("SELECT raw_json FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
    for r in rows:
        try:
            obj = json.loads(r["raw_json"]) if r["raw_json"] else {}
            fp = obj.get("_fp")
            if fp:
                existing.add(fp)
        except Exception:
            pass

    next_no = conn.execute(
        "SELECT COALESCE(MAX(finding_no), 0) AS m FROM findings WHERE scan_id=?",
        (scan_id,)
    ).fetchone()["m"] or 0

    new_count = 0

    for a in (alerts or []):
        instances = a.get("instances")
        if not instances:
            instances = [{"url": a.get("url"), "method": None, "param": None, "evidence": None}]

        for inst in instances:
            fp = _fingerprint(a, inst)
            if fp in existing:
                continue

            existing.add(fp)
            next_no += 1
            new_count += 1

            title = (a.get("alert") or "Unknown").strip()
            severity = normalize_severity(a.get("risk"))

            desc = (a.get("desc") or a.get("description") or "").strip()
            sol = (a.get("solution") or "").strip()
            if sol:
                desc = f"{desc}\n\nSolution:\n{sol}" if desc else f"Solution:\n{sol}"

            cwe = int(a.get("cweid") or 0) or None
            wasc = int(a.get("wascid") or 0) or None

            raw_obj = {"_fp": fp, "zap_alert": a, "zap_instance": inst}
            raw_json = json.dumps(raw_obj)

            conn.execute("""
                INSERT INTO findings(
                    scan_id, finding_no, title, severity, cvss_score,
                    description, owasp_code, cwe_id, raw_json
                )
                VALUES(?, ?, ?, ?, NULL, ?, ?, ?, ?)
            """, (scan_id, next_no, title, severity, desc, wasc, cwe, raw_json))

            finding_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

            # affected endpoint from instance
            u = (inst.get("url") or inst.get("uri") or a.get("url") or "").strip()
            if u:
                conn.execute("""
                    INSERT INTO affected_endpoints(finding_id, method, path, status_code)
                    VALUES (?, ?, ?, NULL)
                """, (finding_id, inst.get("method"), u))

            # evidence best-effort
            ev = (
                inst.get("evidence")
                or a.get("evidence")
                or a.get("attack")
                or a.get("otherinfo")
                or a.get("param")
            )
            if ev:
                conn.execute("""
                    INSERT INTO evidence(finding_id, evidence_type, url, content)
                    VALUES (?, 'TEXT', ?, ?)
                """, (finding_id, u, str(ev).strip()))

            # remediation best-effort
            if sol:
                conn.execute("""
                    INSERT INTO remediations(finding_id, source, text, reference_url)
                    VALUES (?, 'ZAP', ?, ?)
                """, (finding_id, sol, a.get("reference")))

    if new_count:
        total = conn.execute("SELECT COUNT(*) AS c FROM findings WHERE scan_id=?", (scan_id,)).fetchone()["c"]
        conn.execute("UPDATE scans SET total_findings=? WHERE scan_id=?", (int(total), scan_id))

    return new_count


def _boolish(v):
    if v is None:
        return None
    return str(v).strip().lower() == "true"

from androguard.misc import AnalyzeAPK

def analyze_apk_static(apk_path: str) -> dict:
    # Use AnalyzeAPK to get APK + DEX objects in one call
    a, d_list, dx = AnalyzeAPK(apk_path)

    package_name = a.get_package() or None
    version_name = a.get_androidversion_name() or None
    version_code = a.get_androidversion_code() or None
    perms        = sorted(set(a.get_permissions() or []))

    findings = []

    # ── Robust attribute helpers using lxml + androguard's own helper ────
    def app_attr(attr_name):
        try:
            xml    = a.get_android_manifest_xml()
            app_el = xml.find("application")
            if app_el is None:
                return None
            return a.get_value_from_tag(app_el, attr_name.lstrip("android:"))
        except Exception:
            pass
        try:
            return a.get_attribute_value("application", attr_name.lstrip("android:"))
        except Exception:
            return None

    def comp_attr(tag, comp_name, attr_name):
        try:
            xml = a.get_android_manifest_xml()
            for el in xml.iter(tag):
                el_name = a.get_value_from_tag(el, "name")
                if el_name == comp_name or (comp_name or "").endswith(el_name or "@@"):
                    return a.get_value_from_tag(el, attr_name.lstrip("android:"))
        except Exception:
            pass
        return None

    def comp_exported(kind, name):
        ex = comp_attr(kind, name, "exported")
        if ex is None:
            try:
                result = a.get_intent_filters(kind, name)
                if not result:
                    result = a.get_intent_filters(kind + "s", name)
                if result:
                    return True
            except Exception:
                pass
            return False
        return str(ex).strip().lower() == "true"

    def comp_permission(kind, name):
        return comp_attr(kind, name, "permission")

    # ── android:debuggable ───────────────────────────────────────────────
    dbg = _boolish(app_attr("android:debuggable"))
    if dbg is True:
        findings.append({
            "title": "Debuggable build enabled (android:debuggable=true)",
            "severity": "HIGH",
            "description": (
                "The app is built with debugging enabled. This can expose internal behaviour "
                "and makes reverse-engineering / runtime inspection easier in production.\n"
                "Impact: attackers may abuse debug functionality, extract sensitive info, or weaken protections."
            ),
            "cwe_id": 489,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": 'android:debuggable="true"',
            "remediation_text": "Disable debugging for release builds. Ensure release buildTypes set debuggable false.",
            "ref_url": "https://cwe.mitre.org/data/definitions/489.html",
        })

    # ── android:allowBackup ──────────────────────────────────────────────
    allow_backup = _boolish(app_attr("android:allowBackup"))
    if allow_backup is True:
        findings.append({
            "title": "App backups enabled (android:allowBackup=true)",
            "severity": "MEDIUM",
            "description": (
                "Backups can allow an attacker with device access to extract app data. "
                "If the app stores tokens or PII locally this becomes a data-theft risk."
            ),
            "cwe_id": None,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": 'android:allowBackup="true"',
            "remediation_text": (
                'Set android:allowBackup="false" if the app handles sensitive data, '
                "or adopt Android's selective backup APIs."
            ),
            "ref_url": "https://developer.android.com/privacy-and-security/risks/backup-best-practices",
        })

    # ── android:usesCleartextTraffic ─────────────────────────────────────
    cleartext = _boolish(app_attr("android:usesCleartextTraffic"))
    if cleartext is True:
        findings.append({
            "title": "Cleartext traffic allowed (android:usesCleartextTraffic=true)",
            "severity": "HIGH",
            "description": (
                "Allowing cleartext traffic can expose sensitive data over HTTP.\n"
                "Impact: network attackers (same Wi-Fi, ISP, compromised router) can sniff/modify traffic."
            ),
            "cwe_id": 319,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": 'android:usesCleartextTraffic="true"',
            "remediation_text": "Disable cleartext traffic and enforce HTTPS with a proper Network Security Config.",
            "ref_url": "https://cwe.mitre.org/data/definitions/319.html",
        })

    # ── exported components (CWE-926) — now includes providers ───────────
    for kind, getter in [
        ("activity", a.get_activities),
        ("service",  a.get_services),
        ("receiver", a.get_receivers),
        ("provider", a.get_providers),   # ← was missing
    ]:
        for cname in (getter() or []):
            if comp_exported(kind, cname):
                perm = comp_permission(kind, cname)
                if not perm:
                    findings.append({
                        "title": f"Exported {kind} without permission restriction",
                        "severity": "HIGH",
                        "description": (
                            f"The component '{cname}' is exported and declares no access permission.\n"
                            "Impact: other apps may invoke this component and reach sensitive logic or data."
                        ),
                        "cwe_id": 926,
                        "evidence_url": "AndroidManifest.xml",
                        "evidence_text": (
                            f'{kind} name="{cname}" exported=true (or implied) '
                            "without android:permission"
                        ),
                        "remediation_text": (
                            'Set android:exported="false" for internal components, or enforce a '
                            "signature-level permission for external entry points."
                        ),
                        "ref_url": "https://cwe.mitre.org/data/definitions/926.html",
                    })

    # ── dangerous permissions ────────────────────────────────────────────
    dangerous = [p for p in perms if any(x in p for x in [
        "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION"
    ])]
    if dangerous:
        findings.append({
            "title": "Potentially sensitive permissions requested",
            "severity": "INFO",
            "description": (
                "The app requests sensitive permissions. Not automatically a vulnerability, "
                "but increases privacy/security risk and should be justified."
            ),
            "cwe_id": None,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": ", ".join(dangerous),
            "remediation_text": "Minimise permissions. Use runtime prompts and least-privilege principles.",
            "ref_url": None,
        })

    # ── hardcoded secret heuristic — uses DalvikVMFormat.get_strings() ───
    try:
        all_strings_list = []
        for dex in (d_list or []):
            for s in (dex.get_strings() or []):
                all_strings_list.append(s)
        all_strings = " ".join(all_strings_list)

        patterns = [
            (r"AKIA[0-9A-Z]{16}",                "Possible AWS Access Key ID pattern"),
            (r"AIza[0-9A-Za-z\-_]{35}",          "Possible Google API key pattern"),
            (r"-----BEGIN(?:.*?)PRIVATE KEY-----","Possible embedded private key"),
        ]
        hits = []
        for pat, label in patterns:
            if re.search(pat, all_strings):
                hits.append(label)
        if hits:
            findings.append({
                "title": "Possible hardcoded secret material (heuristic)",
                "severity": "MEDIUM",
                "description": (
                    "Static string patterns suggest secrets may be embedded in the APK. "
                    "This can enable API abuse if the keys are valid."
                ),
                "cwe_id": None,
                "evidence_url": "DEX strings",
                "evidence_text": "; ".join(hits),
                "remediation_text": (
                    "Never ship secrets in the APK. Move them server-side or use short-lived tokens."
                ),
                "ref_url": None,
            })
    except Exception as e:
        print(f"[WARN] DEX string analysis failed: {e}")

    return {
        "meta": {
            "package_name": package_name,
            "app_version": version_name or (str(version_code) if version_code else None),
            "permissions": perms,
        },
        "findings": findings,
    }


# ----------------------------------------------------------------------------------------------------------------
# worker

class ScanStopped(Exception):
    pass


def scan_stop_requested(conn, scan_id: int) -> bool:
    with STOPPED_SCAN_LOCK:
        if scan_id in STOPPED_SCAN_IDS:
            return True

    row = conn.execute(
        "SELECT status, phase, error_message FROM scans WHERE scan_id=?",
        (scan_id,)
    ).fetchone()
    if not row:
        return True
    return (
        row["phase"] == "STOPPED"
        or row["error_message"] == "STOPPED_BY_USER"
        or (row["status"] == "FAILED" and row["phase"] == "STOPPED")
    )


def raise_if_scan_stopped(conn, scan_id: int) -> None:
    if scan_stop_requested(conn, scan_id):
        raise ScanStopped()


def scan_worker(scan_id: int, target_url: str):
    conn = get_conn()
    try:
        raise_if_scan_stopped(conn, scan_id)
        safe_update_scan(
            conn, scan_id,
            error_message="WORKER_STARTED",
            phase="INIT",
            spider_progress=0,
            ascan_progress=0
        )

        # Retry wrapper 
        last_err = None
        for attempt in range(1, 6):
            try:
                # seed
                raise_if_scan_stopped(conn, scan_id)
                safe_update_scan(conn, scan_id, phase="SEED", error_message="ACCESS_URL")
                access_url(target_url)

                # SPIDER 
                raise_if_scan_stopped(conn, scan_id)
                safe_update_scan(conn, scan_id, phase="SPIDER", spider_progress=0, error_message="SPIDER_START")
                sid = spider_scan(target_url)
                safe_update_scan(conn, scan_id, zap_spider_id=sid)
                if scan_stop_requested(conn, scan_id):
                    try:
                        spider_stop(sid)
                    except Exception:
                        pass
                    raise ScanStopped()

                while True:
                    raise_if_scan_stopped(conn, scan_id)
                    pct = int(spider_status(sid))
                    safe_update_scan(conn, scan_id, spider_progress=pct, error_message=f"SPIDER {pct}%")
                    raise_if_scan_stopped(conn, scan_id)

                    # STREAM: fetch & ingest while spider runs
                    alerts = fetch_alerts(target_url)
                    conn.execute("BEGIN")
                    ingest_alerts_incremental(conn, scan_id, alerts)
                    conn.execute("COMMIT")
                    conn.commit()

                    if pct >= 100:
                        break
                    time.sleep(5)

                # ACTIVE SCAN 
                raise_if_scan_stopped(conn, scan_id)
                safe_update_scan(conn, scan_id, phase="ASCAN", ascan_progress=0, error_message="ASCAN_START")
                aid = ascan_scan(target_url)
                safe_update_scan(conn, scan_id, zap_ascan_id=aid)
                if scan_stop_requested(conn, scan_id):
                    try:
                        ascan_stop(aid)
                    except Exception:
                        pass
                    raise ScanStopped()

                while True:
                    raise_if_scan_stopped(conn, scan_id)
                    pct = int(ascan_status(aid))
                    safe_update_scan(conn, scan_id, ascan_progress=pct, error_message=f"ASCAN {pct}%")
                    raise_if_scan_stopped(conn, scan_id)

                    # STREAM: fetch & ingest while ascan runs
                    alerts = fetch_alerts(target_url)
                    conn.execute("BEGIN")
                    ingest_alerts_incremental(conn, scan_id, alerts)
                    conn.execute("COMMIT")
                    conn.commit()

                    if pct >= 100:
                        break
                    time.sleep(5)

                # final fetch 
                raise_if_scan_stopped(conn, scan_id)
                safe_update_scan(conn, scan_id, phase="FINALIZE", error_message="FINAL_FETCH_ALERTS")
                alerts = fetch_alerts(target_url)
                conn.execute("BEGIN")
                ingest_alerts_incremental(conn, scan_id, alerts)
                conn.execute("COMMIT")
                conn.commit()

                last_err = None
                break

            except Exception as e:
                if isinstance(e, ScanStopped):
                    raise
                last_err = e
                safe_update_scan(
                    conn,
                    scan_id,
                    phase="RETRY",
                    error_message=f"ZAP_RETRY_{attempt}: {type(e).__name__}: {e}"
                )
                time.sleep(2 * attempt)

        if last_err is not None:
            raise last_err

        # mark done
        raise_if_scan_stopped(conn, scan_id)
        safe_update_scan(conn, scan_id, phase="DONE", spider_progress=100, ascan_progress=100, error_message=None)
        conn.execute("""
            UPDATE scans
            SET status='COMPLETED',
                finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE scan_id=?
        """, (scan_id,))
        conn.commit()

    except ScanStopped:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass

    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass

        safe_update_scan(
            conn,
            scan_id,
            status="FAILED",
            finished_at=datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            phase="FAILED",
            error_message=f"{type(e).__name__}: {e}"
        )

    finally:
        conn.close()


def apk_scan_worker(scan_id: int, target_id: int, apk_path: str):
    conn = get_conn()
    try:
        raise_if_scan_stopped(conn, scan_id)
        safe_update_scan(conn, scan_id, phase="APK_INIT", error_message="APK_WORKER_STARTED")
        raise_if_scan_stopped(conn, scan_id)
        safe_update_scan(conn, scan_id, phase="APK_ANALYZE", error_message="PARSING_APK")

        report = analyze_apk_static(apk_path)  # uses AnalyzeAPK — see previous fix
        raise_if_scan_stopped(conn, scan_id)

        meta = report["meta"]
        perms_json = json.dumps(meta.get("permissions") or [])

        # Update apk_files with parsed metadata
        conn.execute("""
            UPDATE apk_files
            SET package_name=?, app_version=?, permissions=?
            WHERE target_id=?
        """, (meta.get("package_name"), meta.get("app_version"), perms_json, target_id))
        conn.commit()

        # ── Insert all findings in ONE transaction ────────────────────────
        next_no = conn.execute(
            "SELECT COALESCE(MAX(finding_no), 0) AS m FROM findings WHERE scan_id=?",
            (scan_id,)
        ).fetchone()["m"] or 0

        conn.execute("BEGIN")
        try:
            inserted = 0
            for f in report["findings"]:
                raise_if_scan_stopped(conn, scan_id)
                next_no += 1
                inserted += 1

                raw_json = json.dumps(
                    {"apk_check": True, "data": f}, ensure_ascii=False
                )

                conn.execute("""
                    INSERT INTO findings(
                        scan_id, finding_no, title, severity, cvss_score,
                        description, owasp_code, cwe_id, raw_json
                    )
                    VALUES(?, ?, ?, ?, NULL, ?, NULL, ?, ?)
                """, (
                    scan_id, next_no,
                    f["title"], f["severity"],
                    f.get("description"),
                    f.get("cwe_id"),
                    raw_json
                ))

                finding_id = conn.execute(
                    "SELECT last_insert_rowid()"
                ).fetchone()[0]

                # evidence
                ev_text = f.get("evidence_text")
                ev_url  = f.get("evidence_url")
                if ev_text:
                    conn.execute("""
                        INSERT INTO evidence(finding_id, evidence_type, url, content)
                        VALUES (?, 'TEXT', ?, ?)
                    """, (finding_id, ev_url, str(ev_text)))

                # remediation
                rem = f.get("remediation_text")
                if rem:
                    conn.execute("""
                        INSERT INTO remediations(finding_id, source, text, reference_url)
                        VALUES (?, 'APK_STATIC', ?, ?)
                    """, (finding_id, rem, f.get("ref_url")))

            conn.execute("COMMIT")

        except Exception:
            conn.execute("ROLLBACK")
            raise

        # ── Update totals using real DB count ────────────────────────────
        real_total = conn.execute(
            "SELECT COUNT(*) AS c FROM findings WHERE scan_id=?", (scan_id,)
        ).fetchone()["c"]

        raise_if_scan_stopped(conn, scan_id)
        conn.execute("""
            UPDATE scans
            SET status        = 'COMPLETED',
                phase         = 'DONE',
                total_findings = ?,
                finished_at   = strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                error_message = NULL
            WHERE scan_id = ?
        """, (int(real_total), scan_id))
        conn.commit()

    except ScanStopped:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass

    except Exception as e:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        safe_update_scan(
            conn,
            scan_id,
            status="FAILED",
            finished_at=datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            phase="FAILED",
            error_message=f"{type(e).__name__}: {e}"
        )

    finally:
        conn.close()
        # ── Always clean up the uploaded APK file ─────────────────────────
        try:
            if os.path.exists(apk_path):
                os.remove(apk_path)
        except Exception as cleanup_err:
            print(f"[WARN] Could not remove APK file {apk_path}: {cleanup_err}")

# -----------------------------------------------------------------------------------------------------------------
# routes

@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        origin = request.headers.get("Origin", "")
        resp = make_response("", 204)

        if origin in ALLOWED_ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin

        resp.headers["Vary"] = "Origin"
        resp.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,OPTIONS"
        resp.headers["Access-Control-Allow-Headers"] = request.headers.get(
            "Access-Control-Request-Headers", "Content-Type, Authorization"
        )
        return resp


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "zap_version": zap_version()})


@app.post("/api/auth/signup")
def signup():
    body = request.get_json(force=True, silent=True) or {}

    name = (body.get("name") or "").strip()
    email = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "")

    if not name:
        return jsonify({"error": "name is required"}), 400
    if not email or "@" not in email:
        return jsonify({"error": "valid email is required"}), 400
    if len(password) < 8:
        return jsonify({"error": "password must be at least 8 characters"}), 400

    pw_hash = generate_password_hash(password, method="pbkdf2:sha256")

    conn = get_conn()
    try:
        try:
            conn.execute(
                "INSERT INTO users(name, email, password_hash, status) VALUES(?, ?, ?, 'ACTIVE')",
                (name, email, pw_hash),
            )
            conn.commit()
        except sqlite3.IntegrityError:
            return jsonify({"error": "email already exists"}), 409

        user_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        return jsonify({"user_id": int(user_id), "name": name, "email": email}), 201
    finally:
        conn.close()


@app.post("/api/auth/login")
def login():
    body = request.get_json(force=True, silent=True) or {}
    email = (body.get("email") or "").strip().lower()
    password = (body.get("password") or "")

    if not email or not password:
        return jsonify({"error": "email and password are required"}), 400

    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT user_id, name, email, password_hash, status FROM users WHERE email=?",
            (email,),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return jsonify({"error": "invalid credentials"}), 401
    if row["status"] != "ACTIVE":
        return jsonify({"error": "account not active"}), 403
    if not check_password_hash(row["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401

    access_token = create_access_token(identity=str(row["user_id"]))

    return jsonify({
        "access_token": access_token,
        "user": {"user_id": int(row["user_id"]), "name": row["name"], "email": row["email"]}
    }), 200


@app.get("/api/auth/me")
@jwt_required()
def me():
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT user_id, name, email, status, created_at FROM users WHERE user_id=?",
            (user_id,),
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return jsonify({"error": "user not found"}), 404
    return jsonify(dict(row)), 200


_chat_cache = {}
_user_rate_limit = {}

@app.post("/api/chat")
@jwt_required()
def chat():
    user_id = get_jwt_identity()
    body = request.get_json(force=True, silent=True) or {}
    message = (body.get("message") or "").strip()

    if not message:
        return jsonify({"error": "message is required"}), 400

    if len(message) > 200:
        return jsonify({"error": "message too long (max 200 chars)"}), 400

    cache_key = hashlib.md5(message.encode()).hexdigest()
    if cache_key in _chat_cache:
        return jsonify({"reply": _chat_cache[cache_key], "cached": True}), 200

    now = time.time()
    if user_id in _user_rate_limit:
        last_call = _user_rate_limit[user_id]
        if now - last_call < 2:
            return jsonify({"error": "too many requests (wait 2 sec)"}), 429
    _user_rate_limit[user_id] = now

    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        return jsonify({"error": "API key not configured"}), 500

    model = os.environ.get("GEMINI_MODEL", "gemini-2.0-flash-lite")

    payload = {
        "contents": [{
            "role": "user",
            "parts": [{"text": message}]
        }],
        "generationConfig": {
            "temperature": 0.3,
            "maxOutputTokens": 150,
        },
    }

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    
    try:
        resp = requests.post(url, json=payload, timeout=15)
        data = resp.json() if resp.content else {}
    except Exception as e:
        return jsonify({"error": "request failed"}), 502

    if resp.status_code >= 400:
        error_msg = data.get("error", {}).get("message", "API error")
        return jsonify({"error": error_msg}), 502

    try:
        reply = data["candidates"][0]["content"]["parts"][0]["text"].strip()
        _chat_cache[cache_key] = reply
    except Exception:
        reply = "Unable to process request."

    return jsonify({"reply": reply}), 200


@app.post("/api/scans")
@jwt_required()
def create_scan():
    user_id = int(get_jwt_identity())
    body = request.get_json(force=True, silent=True) or {}

    url = (body.get("url") or "").strip()
    if not url:
        return jsonify({"error": "url is required"}), 400

    try:
        validate_target_url(url)
    except ValueError as ve:
        return jsonify({"error": str(ve)}), 400

    conn = get_conn()
    try:
        target_id = get_or_create_url_target(conn, user_id, url)

        conn.execute("""
            INSERT INTO scans(user_id, target_id, status, phase, spider_progress, ascan_progress, error_message)
            VALUES(?, ?, 'RUNNING', 'QUEUED', 0, 0, 'QUEUED')
        """, (user_id, target_id))

        scan_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.commit()
    finally:
        conn.close()

    t = threading.Thread(target=scan_worker, args=(scan_id, url), daemon=True)
    t.start()

    return jsonify({"scan_id": int(scan_id), "status": "RUNNING"}), 202

@app.post("/api/apk-scans")
@jwt_required()
def create_apk_scan():
    user_id = int(get_jwt_identity())

    if "apk" not in request.files:
        return jsonify({
            "error": "apk file field is required (multipart/form-data, field name: apk)"
        }), 400

    f = request.files["apk"]
    if not f.filename:
        return jsonify({"error": "empty filename"}), 400

    filename = secure_filename(f.filename)
    if not filename.lower().endswith(".apk"):
        return jsonify({"error": "only .apk files are allowed"}), 400

    # Save file BEFORE opening DB connection
    save_path = os.path.join(UPLOAD_DIR, f"{int(time.time())}_{filename}")
    f.save(save_path)
    file_size = os.path.getsize(save_path)

    conn = get_conn()
    try:
        # Insert targets row
        conn.execute(
            "INSERT INTO targets(user_id, target_type) VALUES(?, 'APK')",
            (user_id,)
        )
        target_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

        # Insert apk_files row immediately — file_name MUST be set here
        conn.execute("""
            INSERT INTO apk_files(target_id, file_name, file_size)
            VALUES(?, ?, ?)
        """, (target_id, filename, int(file_size)))

        # Insert scan row — provide ALL non-null columns explicitly
        conn.execute("""
            INSERT INTO scans(
                user_id, target_id, status, phase,
                spider_progress, ascan_progress,
                total_findings, error_message
            )
            VALUES(?, ?, 'RUNNING', 'QUEUED', 0, 0, 0, 'QUEUED')
        """, (user_id, target_id))

        scan_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.commit()  # ← commit BEFORE spawning thread

    except Exception as e:
        conn.rollback()
        conn.close()
        # Clean up the saved file if DB insert failed
        try:
            os.remove(save_path)
        except Exception:
            pass
        return jsonify({"error": f"Failed to create scan record: {e}"}), 500
    finally:
        conn.close()

    # Spawn worker thread AFTER commit so it can see the rows
    t = threading.Thread(
        target=apk_scan_worker,
        args=(scan_id, target_id, save_path),
        daemon=True
    )
    t.start()

    return jsonify({
        "scan_id": int(scan_id),
        "target_id": int(target_id),
        "file_name": filename,
        "status": "RUNNING"
    }), 202


@app.get("/api/scans/<int:scan_id>")
@jwt_required()
def get_scan(scan_id: int):
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM scans WHERE scan_id=? AND user_id=?",
            (scan_id, user_id)
        ).fetchone()
    finally:
        conn.close()

    if not row:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(row)), 200


@app.post("/api/scans/<int:scan_id>/stop")
@jwt_required()
def stop_scan(scan_id: int):
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT * FROM scans WHERE scan_id=? AND user_id=?",
            (scan_id, user_id)
        ).fetchone()

        if not row:
            return jsonify({"error": "not found"}), 404

        if row["status"] == "FAILED" and row["phase"] == "STOPPED":
            with STOPPED_SCAN_LOCK:
                STOPPED_SCAN_IDS.add(scan_id)
            return jsonify({
                "scan_id": int(scan_id),
                "status": "FAILED",
                "phase": "STOPPED",
                "message": "Scan is already stopped."
            }), 200

        if row["status"] != "RUNNING":
            return jsonify({
                "scan_id": int(scan_id),
                "status": row["status"],
                "message": "Scan is not running."
            }), 409

        with STOPPED_SCAN_LOCK:
            STOPPED_SCAN_IDS.add(scan_id)

        conn.execute("""
            UPDATE scans
            SET status='FAILED',
                phase='STOPPED',
                error_message='STOPPED_BY_USER',
                finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE scan_id=? AND user_id=?
        """, (scan_id, user_id))
        conn.commit()

        stop_errors = []
        if row["zap_spider_id"]:
            try:
                spider_stop(str(row["zap_spider_id"]))
            except Exception as e:
                stop_errors.append(f"spider: {type(e).__name__}: {e}")

        if row["zap_ascan_id"]:
            try:
                ascan_stop(str(row["zap_ascan_id"]))
            except Exception as e:
                stop_errors.append(f"active scan: {type(e).__name__}: {e}")

        return jsonify({
            "scan_id": int(scan_id),
            "status": "FAILED",
            "phase": "STOPPED",
            "message": "Scan stopped by user.",
            "zap_stop_errors": stop_errors
        }), 200
    finally:
        conn.close()


@app.get("/api/scans/<int:scan_id>/findings")
@jwt_required()
def get_findings(scan_id: int):
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        scan = conn.execute(
            "SELECT 1 FROM scans WHERE scan_id=? AND user_id=?",
            (scan_id, user_id)
        ).fetchone()
        if not scan:
            return jsonify({"error": "not found"}), 404

        rows = conn.execute(
            "SELECT * FROM findings WHERE scan_id=? ORDER BY finding_no ASC",
            (scan_id,)
        ).fetchall()
    finally:
        conn.close()

    return jsonify([dict(r) for r in rows]), 200


# ─── AI VULNERABILITY ANALYSIS (Gemini) ──────────────────────────────────────

AI_ANALYSIS_FIELDS = [
    "vulnerability_name", "severity", "plain_explanation", "technical_description",
    "exploitation_method", "business_impact", "cvss_score", "exploitation_likelihood",
    "priority_ranking", "recommended_fixes", "code_mitigation", "best_practices", "location",
]

_ai_analysis_rate_limit = {}


def _gather_finding_context(conn, finding_id: int, user_id: int):
    """Pulls everything we already know about a finding from the DB so the
    model has real, grounded context instead of inventing details."""
    row = conn.execute("""
        SELECT f.*, s.user_id AS scan_user_id, t.target_id, ut.url AS target_url
        FROM findings f
        JOIN scans s ON s.scan_id = f.scan_id
        LEFT JOIN targets t ON t.target_id = s.target_id
        LEFT JOIN url_targets ut ON ut.target_id = t.target_id
        WHERE f.finding_id = ? AND s.user_id = ?
    """, (finding_id, user_id)).fetchone()
    if not row:
        return None

    endpoints = conn.execute(
        "SELECT method, path, status_code FROM affected_endpoints WHERE finding_id=?",
        (finding_id,)
    ).fetchall()

    evidence = conn.execute(
        "SELECT evidence_type, url, content FROM evidence WHERE finding_id=? LIMIT 3",
        (finding_id,)
    ).fetchall()

    remediations = conn.execute(
        "SELECT text FROM remediations WHERE finding_id=? LIMIT 3",
        (finding_id,)
    ).fetchall()

    remediation = _finding_remediation(row)
    description = _finding_description(row, remediation)

    return {
        "title": row["title"],
        "severity": row["severity"],
        "cvss_score": row["cvss_score"],
        "cwe_id": row["cwe_id"],
        "owasp_code": row["owasp_code"],
        "description": (description or "")[:1500],
        "existing_remediation": (remediation or "")[:800],
        "target_url": row["target_url"],
        "locations": [
            f"{e['method'] or 'GET'} {e['path']}" + (f" (HTTP {e['status_code']})" if e["status_code"] else "")
            for e in endpoints
        ][:5],
        "evidence_snippets": [str(e["content"])[:300] for e in evidence],
        "raw_remediation_notes": [str(r["text"])[:300] for r in remediations],
    }


def _build_ai_analysis_prompt(ctx: dict, cwe_context: str = "") -> str:
    locations_str = "; ".join(ctx["locations"]) if ctx["locations"] else (ctx["target_url"] or "Not specified")
    evidence_str = "\n".join(ctx["evidence_snippets"]) if ctx["evidence_snippets"] else "None captured"
    existing_fix_str = ctx["existing_remediation"] or "None provided by scanner"

    # RAG context block — only included when retrieval found something
    rag_block = ""
    if cwe_context.strip():
        rag_block = f"""
AUTHORITATIVE CWE REFERENCE (from MITRE CWE database — use this to ground your technical_description, recommended_fixes, and best_practices fields with accurate, authoritative detail rather than relying on general knowledge):
{cwe_context}
"""

    return f"""You are a senior application security engineer writing a vulnerability report section for a scan report tool. You will be given real scan data for ONE vulnerability finding. Use ONLY the facts given below — do not invent specifics (no fake URLs, parameter names, or company names) that are not present in the data.

SCAN DATA:
- Vulnerability title: {ctx['title']}
- Scanner-assigned severity: {ctx['severity']}
- CVSS score from scanner: {ctx['cvss_score'] if ctx['cvss_score'] is not None else 'Not provided'}
- CWE ID: {ctx['cwe_id'] if ctx['cwe_id'] else 'Not provided'}
- OWASP/WASC code: {ctx['owasp_code'] if ctx['owasp_code'] else 'Not provided'}
- Target: {ctx['target_url'] or 'Not specified'}
- Affected location(s)/endpoint(s): {locations_str}
- Scanner description: {ctx['description'] or 'Not provided'}
- Evidence captured by scanner: {evidence_str}
- Scanner's own suggested fix: {existing_fix_str}
{rag_block}
TASK:
Produce a beginner-friendly AND technically accurate analysis of this single vulnerability. Respond with ONLY a single valid JSON object (no markdown fences, no commentary before or after) with EXACTLY these keys:

{{
  "vulnerability_name": "short clear name",
  "severity": "Critical | High | Medium | Low (use scanner severity unless data clearly justifies otherwise)",
  "plain_explanation": "2-4 sentences explaining the issue in plain English a non-technical person can understand, using an analogy if helpful",
  "technical_description": "2-4 sentences with the precise technical detail a developer/security professional needs",
  "exploitation_method": "concrete description of how an attacker would exploit this, step by step in prose, based on the evidence given",
  "business_impact": "what could realistically happen to the business/users if this is exploited (data loss, downtime, compliance, reputation, etc.)",
  "cvss_score": "use the provided score if given, else estimate a realistic score as a string like '7.5' and note '(estimated)'",
  "exploitation_likelihood": "Low | Medium | High, with a 1-sentence justification",
  "priority_ranking": "P1 | P2 | P3 | P4 (P1 = fix immediately) with a 1-sentence justification",
  "recommended_fixes": "clear actionable remediation steps, prioritizing the scanner's own suggested fix if one was given",
  "code_mitigation": "a short, concrete code-level example or pattern (in the most relevant language/framework you can infer, otherwise generic pseudocode) showing the fix",
  "best_practices": "2-3 bullet-style sentences on how to prevent this class of vulnerability in future development",
  "location": "{locations_str}"
}}

Use simple, clear language throughout but keep technical accuracy. Do not wrap the JSON in markdown code fences. Output JSON only."""

def _extract_json_object(text: str) -> str:
    """Strips markdown fences and grabs the outermost {...} block, since local
    models sometimes add a sentence before/after the JSON despite instructions."""
    text = text.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()
    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return text[start:end + 1]
    return text


def _call_ollama_for_analysis(prompt: str) -> dict:
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("OLLAMA_MODEL", "llama3.2")
    timeout_sec = int(os.environ.get("OLLAMA_TIMEOUT_SEC", "300"))

    payload = {
        "model": model,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {
            "temperature": 0.3,
            "num_predict": 700,   # caps output length so CPU generation finishes faster
        },
    }

    try:
        resp = requests.post(f"{host}/api/generate", json=payload, timeout=timeout_sec)
    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            "Could not reach Ollama. Make sure it's installed and running "
            "('ollama serve', and 'ollama pull " + model + "')."
        )
    except requests.exceptions.ReadTimeout:
        raise RuntimeError(
            f"Ollama took longer than {timeout_sec}s to respond. On CPU-only machines the "
            "first request after starting Ollama is slow because it loads the model into "
            "memory — try again, it should be faster the second time. You can also raise "
            "OLLAMA_TIMEOUT_SEC in .env, or switch to a smaller model."
        )

    if resp.status_code >= 400:
        raise RuntimeError(f"Ollama error: {resp.text[:300]}")

    data = resp.json() if resp.content else {}
    text = (data.get("response") or "").strip()
    if not text:
        raise RuntimeError("Ollama returned an empty response")

    parsed = json.loads(_extract_json_object(text))
    for key in AI_ANALYSIS_FIELDS:
        parsed.setdefault(key, "Not available")
    return parsed


def _call_gemini_for_analysis(prompt: str) -> dict:
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        raise RuntimeError("API key not configured")

    model = os.environ.get("GEMINI_ANALYSIS_MODEL") or os.environ.get("GEMINI_MODEL", "gemini-2.0-flash")

    payload = {
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "generationConfig": {
            "temperature": 0.3,
            "maxOutputTokens": 1500,
            "responseMimeType": "application/json",
        },
    }

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
    resp = requests.post(url, json=payload, timeout=30)
    data = resp.json() if resp.content else {}

    if resp.status_code >= 400:
        msg = (data.get("error") or {}).get("message", "Gemini API error")
        raise RuntimeError(msg)

    text = data["candidates"][0]["content"]["parts"][0]["text"].strip()
    # Strip accidental markdown fences just in case the model adds them.
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:].strip()

    parsed = json.loads(text)
    # Guarantee all expected keys exist so the frontend never breaks.
    for key in AI_ANALYSIS_FIELDS:
        parsed.setdefault(key, "Not available")
    return parsed


def _call_ai_for_analysis(prompt: str) -> dict:
    """Dispatches to the configured AI provider. Defaults to Ollama (free,
    local, no API key, no rate limits) — set AI_PROVIDER=gemini in .env to
    use the cloud fallback instead."""
    provider = os.environ.get("AI_PROVIDER", "ollama").strip().lower()
    if provider == "gemini":
        return _call_gemini_for_analysis(prompt)
    return _call_ollama_for_analysis(prompt)


@app.post("/api/scans/<int:scan_id>/findings/<int:finding_id>/ai-analysis")
@jwt_required()
def get_ai_analysis(scan_id: int, finding_id: int):
    user_id = int(get_jwt_identity())
    body = request.get_json(force=True, silent=True) or {}
    force = bool(body.get("force"))

    # light per-user rate limit so a buggy frontend can't burn through free quota
    now = time.time()
    last_call = _ai_analysis_rate_limit.get(user_id, 0)
    if now - last_call < 2:
        return jsonify({"error": "too many requests (wait 2 sec)"}), 429
    _ai_analysis_rate_limit[user_id] = now

    conn = get_conn()
    try:
        scan_check = conn.execute(
            "SELECT 1 FROM scans WHERE scan_id=? AND user_id=?", (scan_id, user_id)
        ).fetchone()
        if not scan_check:
            return jsonify({"error": "not found"}), 404

        finding_row = conn.execute(
            "SELECT ai_analysis FROM findings WHERE finding_id=? AND scan_id=?",
            (finding_id, scan_id)
        ).fetchone()
        if not finding_row:
            return jsonify({"error": "finding not found"}), 404

        if finding_row["ai_analysis"] and not force:
            try:
                cached = json.loads(finding_row["ai_analysis"])
                return jsonify({"analysis": cached, "cached": True, "rag_used": None, "cwe_retrieved": None}), 200
            except Exception:
                pass  # fall through and regenerate if cache is corrupt

        ctx = _gather_finding_context(conn, finding_id, user_id)
        if ctx is None:
            return jsonify({"error": "finding not found"}), 404

        # RAG: retrieve authoritative CWE reference text and inject into prompt
        cwe_context = get_cwe_context(
            cwe_id=ctx.get("cwe_id"),
            fallback_text=f"{ctx['title']} {ctx['description']}"
        )
        rag_used = bool(cwe_context.strip())
        prompt = _build_ai_analysis_prompt(ctx, cwe_context=cwe_context)

        try:
            analysis = _call_ai_for_analysis(prompt)
        except Exception as e:
            return jsonify({"error": f"AI analysis failed: {e}"}), 502

        conn.execute(
            "UPDATE findings SET ai_analysis=?, ai_analysis_at=? WHERE finding_id=?",
            (json.dumps(analysis), now_iso(), finding_id)
        )
        conn.commit()

        return jsonify({"analysis": analysis, "cached": False, "rag_used": rag_used, "cwe_retrieved": f"CWE-{ctx.get('cwe_id')}" if rag_used and ctx.get('cwe_id') else None}), 200
    finally:
        conn.close()


@app.post("/api/scans/<int:scan_id>/ai-analysis/bulk")
@jwt_required()
def get_ai_analysis_bulk(scan_id: int):
    """Generates (or returns cached) AI analysis for every finding in a scan.
    Skips findings that already have a cached analysis unless force=true."""
    user_id = int(get_jwt_identity())
    body = request.get_json(force=True, silent=True) or {}
    force = bool(body.get("force"))

    conn = get_conn()
    try:
        scan_check = conn.execute(
            "SELECT 1 FROM scans WHERE scan_id=? AND user_id=?", (scan_id, user_id)
        ).fetchone()
        if not scan_check:
            return jsonify({"error": "not found"}), 404

        rows = conn.execute(
            "SELECT finding_id, ai_analysis FROM findings WHERE scan_id=? ORDER BY finding_no ASC",
            (scan_id,)
        ).fetchall()

        results = {}
        for row in rows:
            fid = row["finding_id"]
            if row["ai_analysis"] and not force:
                try:
                    results[fid] = json.loads(row["ai_analysis"])
                    continue
                except Exception:
                    pass

            ctx = _gather_finding_context(conn, fid, user_id)
            if ctx is None:
                continue

            cwe_context = get_cwe_context(
                cwe_id=ctx.get("cwe_id"),
                fallback_text=f"{ctx['title']} {ctx['description']}"
            )
            prompt = _build_ai_analysis_prompt(ctx, cwe_context=cwe_context)
            try:
                analysis = _call_ai_for_analysis(prompt)
            except Exception as e:
                results[fid] = {"error": str(e)}
                continue

            conn.execute(
                "UPDATE findings SET ai_analysis=?, ai_analysis_at=? WHERE finding_id=?",
                (json.dumps(analysis), now_iso(), fid)
            )
            conn.commit()
            results[fid] = analysis
            if os.environ.get("AI_PROVIDER", "ollama").strip().lower() == "gemini":
                time.sleep(1.2)  # stay comfortably under Gemini free-tier rate limits

        return jsonify({"results": results}), 200
    finally:
        conn.close()


@app.get("/api/rag/status")
@jwt_required()
def rag_status():
    """Check if ChromaDB RAG index loaded correctly after Flask starts."""
    from rag.rag import collection_count
    count = collection_count()
    ready = rag_is_ready()
    return jsonify({
        "rag_ready":        ready,
        "chromadb_docs":    count,
        "message": (
            f"ChromaDB loaded — {count} CWE documents ready. AI analysis will use authoritative MITRE context."
            if ready else
            "ChromaDB not loaded. Run 'python rag/parse_cwe.py' then 'python rag/build_index.py', then restart Flask."
        )
    })


    user_id = int(get_jwt_identity())
    body = request.get_json(force=True, silent=True) or {}
    current_pw = body.get("current_password", "")
    new_pw = body.get("new_password", "")

    if not current_pw or not new_pw:
        return jsonify({"error": "current_password and new_password are required"}), 400
    if len(new_pw) < 12:
        return jsonify({"error": "New password must be at least 12 characters"}), 400

    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE user_id=?", (user_id,)
        ).fetchone()
        if not row:
            return jsonify({"error": "User not found"}), 404
        if not check_password_hash(row["password_hash"], current_pw):
            return jsonify({"error": "Current password is incorrect"}), 401

        new_hash = generate_password_hash(new_pw, method="pbkdf2:sha256")
        conn.execute(
            "UPDATE users SET password_hash=? WHERE user_id=?", (new_hash, user_id)
        )
        conn.commit()
    finally:
        conn.close()

    return jsonify({"message": "Password updated successfully"}), 200


@app.delete("/api/auth/account")
@jwt_required()
def delete_account():
    user_id = int(get_jwt_identity())
    body = request.get_json(force=True, silent=True) or {}
    password = body.get("password", "")

    if not password:
        return jsonify({"error": "password is required to confirm deletion"}), 400

    conn = get_conn()
    try:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE user_id=?", (user_id,)
        ).fetchone()
        if not row:
            return jsonify({"error": "User not found"}), 404
        if not check_password_hash(row["password_hash"], password):
            return jsonify({"error": "Incorrect password"}), 401

        conn.execute("DELETE FROM users WHERE user_id=?", (user_id,))
        conn.commit()
    finally:
        conn.close()

    return jsonify({"message": "Account deleted"}), 200


@app.get("/api/scans")
@jwt_required()
def list_scans():
    """Return all scans for the logged-in user, newest first, with target info."""
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        rows = conn.execute("""
            SELECT
                s.scan_id,
                s.status,
                s.phase,
                s.total_findings,
                s.started_at,
                s.finished_at,
                s.error_message,
                t.target_type,
                COALESCE(u.url, af.file_name) AS target_name
            FROM scans s
            JOIN targets t ON t.target_id = s.target_id
            LEFT JOIN url_targets u ON u.target_id = t.target_id
            LEFT JOIN apk_files af ON af.target_id = t.target_id
            WHERE s.user_id = ?
            ORDER BY s.started_at DESC
        """, (user_id,)).fetchall()
    finally:
        conn.close()

    return jsonify([dict(r) for r in rows]), 200


@app.get("/api/dashboard/stats")
@jwt_required()
def dashboard_stats():
    """Aggregate stats for the dashboard: scan counts, vuln breakdown, trend, top threats."""
    user_id = int(get_jwt_identity())
    conn = get_conn()
    try:
        # --- basic counts ---
        total_scans = conn.execute(
            "SELECT COUNT(*) AS c FROM scans WHERE user_id=?", (user_id,)
        ).fetchone()["c"]

        today = datetime.datetime.utcnow().strftime("%Y-%m-%d")
        scans_today = conn.execute(
            "SELECT COUNT(*) AS c FROM scans WHERE user_id=? AND started_at LIKE ?",
            (user_id, f"{today}%")
        ).fetchone()["c"]

        total_vulns = conn.execute("""
            SELECT COUNT(f.finding_id) AS c
            FROM findings f
            JOIN scans s ON s.scan_id = f.scan_id
            WHERE s.user_id=?
        """, (user_id,)).fetchone()["c"]

        # --- severity breakdown ---
        sev_rows = conn.execute("""
            SELECT f.severity, COUNT(*) AS cnt
            FROM findings f
            JOIN scans s ON s.scan_id = f.scan_id
            WHERE s.user_id = ?
            GROUP BY f.severity
        """, (user_id,)).fetchall()
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for r in sev_rows:
            if r["severity"] in severity_counts:
                severity_counts[r["severity"]] = r["cnt"]

        # "high severity" badge = CRITICAL + HIGH combined
        critical_count = severity_counts["CRITICAL"] + severity_counts["HIGH"]

        # --- security score: 1–100 scale driven primarily by HIGH severity findings ---
        # Formula: start at 100, apply diminishing-penalty for HIGH vulns.
        # Each HIGH finding costs progressively less so the score never collapses
        # from a single large scan.  Score floor is 1 (never 0 — always actionable).
        def weighted_score(counts):
            high_n  = counts["HIGH"]
            med_n   = counts["MEDIUM"]
            low_n   = counts["LOW"]

            # HIGH: first 5 cost 8 pts each, next 5 cost 4 pts, rest cost 1 pt each
            high_penalty = (
                min(high_n, 5) * 8 +
                min(max(high_n - 5, 0), 5) * 4 +
                max(high_n - 10, 0) * 1
            )
            # Supporting penalties to reflect overall hygiene
            med_penalty = min(med_n, 10) * 1 + max(med_n - 10, 0) * 0.5
            low_penalty = min(low_n, 20) * 0.25

            total_penalty = high_penalty + med_penalty + low_penalty
            raw = 100 - total_penalty
            return max(1, min(100, round(raw)))   # clamp to [1, 100]

        security_score = weighted_score(severity_counts) if total_scans > 0 else None

        # --- avg scan time (completed scans only) ---
        time_rows = conn.execute("""
            SELECT started_at, finished_at FROM scans
            WHERE user_id=? AND status='COMPLETED'
              AND finished_at IS NOT NULL AND started_at IS NOT NULL
        """, (user_id,)).fetchall()
        avg_scan_secs = None
        if time_rows:
            deltas = []
            for r in time_rows:
                try:
                    s = datetime.datetime.fromisoformat(r["started_at"].rstrip("Z"))
                    f = datetime.datetime.fromisoformat(r["finished_at"].rstrip("Z"))
                    deltas.append((f - s).total_seconds())
                except Exception:
                    pass
            if deltas:
                avg_scan_secs = int(sum(deltas) / len(deltas))

        # --- OWASP Top 10 (2021) breakdown ---
        # ZAP stores wascid in owasp_code; we also mine the title text for OWASP keywords.
        # Best-effort mapping: A01–A10 labels come from finding titles / descriptions.
        OWASP_PATTERNS = {
            "A01": ["access control", "broken access", "idor", "privilege"],
            "A02": ["cryptograph", "sensitive data", "weak cipher", "ssl", "tls", "hash"],
            "A03": ["injection", "sql", "xss", "cross-site script", "command injection", "ldap"],
            "A04": ["insecure design", "design flaw"],
            "A05": ["misconfigur", "security misconfigur", "default credential", "directory listing", "x-frame", "csp"],
            "A06": ["vulnerable component", "outdated", "known vuln"],
            "A07": ["authentication", "session", "credential", "brute force", "weak password"],
            "A08": ["integrity", "deserialization", "software integrity"],
            "A09": ["logging", "monitoring", "log", "audit"],
            "A10": ["server-side request", "ssrf"],
        }
        owasp_map = {k: 0 for k in OWASP_PATTERNS}

        finding_rows = conn.execute("""
            SELECT f.title, f.description
            FROM findings f
            JOIN scans s ON s.scan_id = f.scan_id
            WHERE s.user_id=?
        """, (user_id,)).fetchall()

        for row in finding_rows:
            text = ((row["title"] or "") + " " + (row["description"] or "")).lower()
            matched = False
            for code, keywords in OWASP_PATTERNS.items():
                if any(kw in text for kw in keywords):
                    owasp_map[code] += 1
                    matched = True
                    break
            # Uncategorised findings contribute to A05 (Misconfiguration) as a catch-all
            if not matched:
                owasp_map["A05"] += 1

        # --- vulnerability trend: last 6 months ---
        trend_rows = conn.execute("""
            SELECT strftime('%Y-%m', s.started_at) AS month,
                   COALESCE(SUM(s.total_findings), 0) AS total
            FROM scans s
            WHERE s.user_id=?
              AND s.started_at >= date('now', '-6 months')
            GROUP BY month
            ORDER BY month ASC
        """, (user_id,)).fetchall()
        trend = [{"month": r["month"], "total": r["total"]} for r in trend_rows]

        # --- top threats: top 5 findings ordered purely by severity
        #     (HIGH first, then MEDIUM, LOW, INFO). No occurrence logic.
        threat_rows = conn.execute("""
            SELECT f.title,
                   f.severity,
                   f.owasp_code,
                   f.cwe_id,
                   f.description,
                   COALESCE(u.url, af.file_name) AS target_name,
                   COUNT(*) AS occurrence_count
            FROM findings f
            JOIN scans s ON s.scan_id = f.scan_id
            JOIN targets t ON t.target_id = s.target_id
            LEFT JOIN url_targets u ON u.target_id = t.target_id
            LEFT JOIN apk_files af ON af.target_id = t.target_id
            WHERE s.user_id = ?
            GROUP BY f.title, f.severity
            ORDER BY
                CASE f.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH'     THEN 2
                    WHEN 'MEDIUM'   THEN 3
                    WHEN 'LOW'      THEN 4
                    WHEN 'INFO'     THEN 5
                    ELSE                 6
                END ASC,
                MAX(f.finding_id) DESC
            LIMIT 5
        """, (user_id,)).fetchall()
        top_threats = [dict(r) for r in threat_rows]

        # --- recent scans (last 5) ---
        recent_rows = conn.execute("""
            SELECT
                s.scan_id,
                s.status,
                s.total_findings,
                s.started_at,
                COALESCE(u.url, af.file_name) AS target_name,
                t.target_type
            FROM scans s
            JOIN targets t ON t.target_id = s.target_id
            LEFT JOIN url_targets u ON u.target_id = t.target_id
            LEFT JOIN apk_files af ON af.target_id = t.target_id
            WHERE s.user_id=?
            ORDER BY s.started_at DESC
            LIMIT 5
        """, (user_id,)).fetchall()
        recent_scans = [dict(r) for r in recent_rows]

    finally:
        conn.close()

    return jsonify({
        "total_scans": total_scans,
        "scans_today": scans_today,
        "total_vulns": total_vulns,
        "critical_count": critical_count,
        "security_score": security_score,
        "avg_scan_secs": avg_scan_secs,
        "severity_counts": severity_counts,
        "owasp_map": owasp_map,
        "trend": trend,
        "top_threats": top_threats,
        "recent_scans": recent_scans,
    }), 200

from html import escape
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from io import BytesIO
from flask import send_file


def _finding_remediation(row):
    rem = row["remediation_text"] if "remediation_text" in row.keys() else None
    if rem:
        return rem

    raw_json = row["raw_json"] if "raw_json" in row.keys() else None
    if raw_json:
        try:
            raw = json.loads(raw_json)
            if raw.get("apk_check"):
                return (raw.get("data") or {}).get("remediation_text")
            return (raw.get("zap_alert") or {}).get("solution")
        except Exception:
            pass

    desc = row["description"] or ""
    if "Solution:" in desc:
        return desc.split("Solution:", 1)[1].strip()
    return None


def _finding_description(row, remediation):
    desc = row["description"] or "No description available."
    if remediation and "Solution:" in desc:
        desc = desc.split("Solution:", 1)[0].strip()
    if desc and desc != "No description available.":
        return desc

    raw_json = row["raw_json"] if "raw_json" in row.keys() else None
    if raw_json:
        try:
            raw = json.loads(raw_json)
            if raw.get("apk_check"):
                desc = (raw.get("data") or {}).get("description")
            else:
                zap_alert = raw.get("zap_alert") or {}
                desc = (
                    zap_alert.get("desc")
                    or zap_alert.get("description")
                    or zap_alert.get("other")
                    or zap_alert.get("otherinfo")
                )
            if desc:
                return str(desc).strip()
        except Exception:
            pass
    return desc or "No description available."


def _unique_findings(rows):
    by_title = {}
    severity_rank = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4, "INFO": 5}

    for row in rows:
        remediation = _finding_remediation(row) or "No remediation available."
        description = _finding_description(row, remediation)
        title = (row["title"] or "Untitled Finding").strip()
        key = title.lower()
        severity = (row["severity"] or "INFO").strip().upper()

        if key not in by_title:
            by_title[key] = {
                "title": title,
                "severity": severity,
                "cwe_id": row["cwe_id"],
                "description": description,
                "remediations": [],
                "_remediation_keys": set(),
            }
        else:
            current = by_title[key]
            if severity_rank.get(severity, 99) < severity_rank.get(current["severity"], 99):
                current["severity"] = severity
            if current["cwe_id"] is None and row["cwe_id"] is not None:
                current["cwe_id"] = row["cwe_id"]
            if current["description"] == "No description available." and description != current["description"]:
                current["description"] = description

        rem_key = remediation.strip().lower()
        if rem_key and rem_key not in by_title[key]["_remediation_keys"]:
            by_title[key]["_remediation_keys"].add(rem_key)
            by_title[key]["remediations"].append(remediation)

    unique = []
    for item in by_title.values():
        item["remediation"] = "\n\n".join(item["remediations"]) or "No remediation available."
        item.pop("remediations", None)
        item.pop("_remediation_keys", None)
        unique.append(item)

    return sorted(unique, key=lambda f: (severity_rank.get(f["severity"], 99), f["title"].lower()))

@app.get("/api/scans/<int:scan_id>/report/pdf")
@jwt_required()
def download_pdf(scan_id):
    user_id = int(get_jwt_identity())
    conn = get_conn()

    try:
        # Verify scan belongs to user
        scan = conn.execute(
            """
            SELECT
                s.*,
                t.target_type,
                COALESCE(u.url, af.file_name) AS target_name
            FROM scans s
            JOIN targets t ON t.target_id = s.target_id
            LEFT JOIN url_targets u ON u.target_id = t.target_id
            LEFT JOIN apk_files af ON af.target_id = t.target_id
            WHERE s.scan_id=? AND s.user_id=?
            """,
            (scan_id, user_id)
        ).fetchone()

        if not scan:
            return jsonify({"error": "Scan not found"}), 404

        rows = conn.execute(
            """
            SELECT
                f.*,
                GROUP_CONCAT(r.text, char(10) || char(10)) AS remediation_text
            FROM findings f
            LEFT JOIN remediations r ON r.finding_id = f.finding_id
            WHERE f.scan_id=?
            GROUP BY f.finding_id
            ORDER BY
                CASE f.severity
                    WHEN 'CRITICAL' THEN 1
                    WHEN 'HIGH' THEN 2
                    WHEN 'MEDIUM' THEN 3
                    WHEN 'LOW' THEN 4
                    WHEN 'INFO' THEN 5
                    ELSE 6
                END,
                f.finding_no ASC
            """,
            (scan_id,)
        ).fetchall()
        findings = _unique_findings(rows)

        # Create PDF
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            rightMargin=36,
            leftMargin=36,
            topMargin=36,
            bottomMargin=36,
            title=f"VSAWA Scan Report {scan_id}",
        )
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(
            name="Meta",
            parent=styles["Normal"],
            fontSize=9,
            textColor=colors.HexColor("#475569"),
            leading=12,
        ))
        styles.add(ParagraphStyle(
            name="FindingTitle",
            parent=styles["Heading3"],
            fontSize=12,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=4,
        ))
        styles.add(ParagraphStyle(
            name="Remediation",
            parent=styles["Normal"],
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#14532d"),
            backColor=colors.HexColor("#ecfdf5"),
            borderColor=colors.HexColor("#bbf7d0"),
            borderWidth=0.5,
            borderPadding=6,
            spaceBefore=4,
        ))

        content = []

        content.append(Paragraph("VSAWA Security Scan Report", styles["Title"]))
        content.append(Spacer(1, 8))
        content.append(Paragraph(f"<b>Scan ID:</b> #{scan_id}", styles["Meta"]))
        content.append(Paragraph(f"<b>Target:</b> {escape(scan['target_name'] or 'Unknown')}", styles["Meta"]))
        content.append(Paragraph(f"<b>Type:</b> {escape(scan['target_type'] or 'URL')} Scan", styles["Meta"]))
        content.append(Paragraph(f"<b>Status:</b> {escape(scan['status'])}", styles["Meta"]))
        content.append(Paragraph(f"<b>Started:</b> {escape(scan['started_at'] or '-')}", styles["Meta"]))
        content.append(Paragraph(f"<b>Finished:</b> {escape(scan['finished_at'] or '-')}", styles["Meta"]))
        content.append(Paragraph(f"<b>Unique Findings:</b> {len(findings)}", styles["Meta"]))
        content.append(Spacer(1, 18))

        if not findings:
            content.append(Paragraph("No vulnerabilities were found for this scan.", styles["Normal"]))
        else:
            for idx, f in enumerate(findings, start=1):
                cwe = f" CWE-{f['cwe_id']}" if f["cwe_id"] else ""
                content.append(Paragraph(
                    f"{idx}. {escape(f['title'] or 'Untitled Finding')}",
                    styles["FindingTitle"],
                ))
                content.append(Paragraph(
                    f"<b>Severity:</b> {escape(f['severity'] or 'INFO')}{escape(cwe)}",
                    styles["Meta"],
                ))
                content.append(Paragraph(
                    f"<b>Description:</b><br/>{escape(f['description']).replace(chr(10), '<br/>')}",
                    styles["Normal"],
                ))
                content.append(Paragraph(
                    f"<b>Remediation:</b><br/>{escape(f['remediation']).replace(chr(10), '<br/>')}",
                    styles["Remediation"],
                ))
                content.append(Spacer(1, 14))

        doc.build(content)
        buffer.seek(0)

        return send_file(
            buffer,
            as_attachment=request.args.get("download") == "1",
            download_name=f"report_{scan_id}.pdf",
            mimetype="application/pdf"
        )

    finally:
        conn.close()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
