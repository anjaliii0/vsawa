import os
import json
import time
import socket
import sqlite3
import threading
import datetime
import ipaddress
import hashlib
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
from androguard.core.bytecodes.apk import APK
import re

from db import get_conn

# ZAP primitives ---------------------------------------------------------------------------------------------------
from zap_client import (
    zap_version,
    access_url,
    spider_scan, spider_status,
    ascan_scan, ascan_status,
    fetch_alerts
)

app = Flask(__name__)
app.url_map.strict_slashes = False

CORS(
    app,
    resources={r"/api/*": {"origins": ["http://localhost:5173", "http://127.0.0.1:5173"]}},
    allow_headers=["Content-Type", "Authorization"],
    methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
)

app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", "dev-change-me")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(minutes=30)
jwt = JWTManager(app)

ALLOWED_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}
ALLOW_PRIVATE_TARGETS = os.environ.get("ALLOW_PRIVATE_TARGETS", "0") == "1"

UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "/data/uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", "100"))
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

# -----------------------------------------------------------------------------------------------------------------
# helpers

def now_iso():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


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

            desc = (a.get("desc") or "").strip()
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


def analyze_apk_static(apk_path: str) -> dict:
    """
    Returns:
      {
        "meta": {package_name, app_version, permissions[list]},
        "findings": [ {title, severity, description, cwe_id, evidence_url, evidence_text, remediation_text, ref_url}, ... ]
      }
    """
    a = APK(apk_path)

    package_name = a.get_package() or None
    version_name = a.get_androidversion_name() or None
    version_code = a.get_androidversion_code() or None

    perms = sorted(set(a.get_permissions() or []))

    findings = []

    # --- Manifest flags (application tag) ---
    dbg = _boolish(a.get_element("application", "android:debuggable"))
    if dbg is True:
        findings.append({
            "title": "Debuggable build enabled (android:debuggable=true)",
            "severity": "HIGH",
            "description": (
                "The app is built with debugging enabled. This can expose internal behavior "
                "and can make reverse engineering / runtime inspection easier in production.\n"
                "Impact: attackers may abuse debug functionality, extract sensitive info, or weaken protections."
            ),
            "cwe_id": 489,  # CWE-489 Active Debug Code :contentReference[oaicite:1]{index=1}
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": "android:debuggable=\"true\"",
            "remediation_text": "Disable debugging for release builds. Ensure release buildTypes set debuggable false.",
            "ref_url": "https://cwe.mitre.org/data/definitions/489.html",
        })

    allow_backup = _boolish(a.get_element("application", "android:allowBackup"))
    # Note: default can be true if not set; treat “true” explicitly as a finding
    if allow_backup is True:
        findings.append({
            "title": "App backups enabled (android:allowBackup=true)",
            "severity": "MEDIUM",
            "description": (
                "Backups can allow an attacker with device access (or adb backup style flows, depending on Android version) "
                "to extract app data. If the app stores tokens/PII locally, this becomes a data theft risk."
            ),
            "cwe_id": None,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": "android:allowBackup=\"true\"",
            "remediation_text": (
                "If the app handles sensitive data, set android:allowBackup=\"false\" and/or use Android backup best practices."
            ),
            "ref_url": "https://developer.android.com/privacy-and-security/risks/backup-best-practices",
        })

    cleartext = _boolish(a.get_element("application", "android:usesCleartextTraffic"))
    if cleartext is True:
        findings.append({
            "title": "Cleartext traffic allowed (android:usesCleartextTraffic=true)",
            "severity": "HIGH",
            "description": (
                "Allowing cleartext traffic can permit sensitive data exposure over HTTP.\n"
                "Impact: network attackers (same Wi-Fi, ISP, compromised router) can sniff/modify traffic."
            ),
            "cwe_id": 319,  # CWE-319 Cleartext Transmission of Sensitive Information :contentReference[oaicite:2]{index=2}
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": "android:usesCleartextTraffic=\"true\"",
            "remediation_text": "Disable cleartext traffic and enforce HTTPS with a proper Network Security Config.",
            "ref_url": "https://cwe.mitre.org/data/definitions/319.html",
        })

    # --- Exported components (CWE-926) ---
    def comp_exported(kind: str, name: str) -> bool:
        ex = a.get_element(kind, "android:exported", name)
        if ex is None:
            # If intent-filters exist, older Android defaults imply exported=true.
            try:
                if a.get_intent_filters(kind, name):
                    return True
            except Exception:
                pass
            return False
        return str(ex).strip().lower() == "true"

    def comp_permission(kind: str, name: str):
        return a.get_element(kind, "android:permission", name)

    for kind, getter in [
        ("activity", a.get_activities),
        ("service", a.get_services),
        ("receiver", a.get_receivers),
    ]:
        for cname in (getter() or []):
            if comp_exported(kind, cname):
                perm = comp_permission(kind, cname)
                if not perm:
                    findings.append({
                        "title": f"Exported {kind} without permission restriction",
                        "severity": "HIGH",
                        "description": (
                            f"The component '{cname}' appears exported and does not declare an access permission.\n"
                            "Impact: other apps may invoke this component and potentially reach sensitive logic or data."
                        ),
                        "cwe_id": 926,  # CWE-926 Improper Export of Android Application Components :contentReference[oaicite:3]{index=3}
                        "evidence_url": "AndroidManifest.xml",
                        "evidence_text": f"{kind} name=\"{cname}\" exported=true (or implied) without android:permission",
                        "remediation_text": (
                            "Set android:exported=\"false\" for internal components, or enforce a signature-level permission "
                            "for external entry points. Avoid unnecessary intent-filters on sensitive components."
                        ),
                        "ref_url": "https://cwe.mitre.org/data/definitions/926.html",
                    })

    # --- Quick “dangerous permissions” signal (not always a bug) ---
    dangerous = [p for p in perms if any(x in p for x in [
        "READ_SMS", "RECEIVE_SMS", "READ_CONTACTS", "RECORD_AUDIO", "ACCESS_FINE_LOCATION"
    ])]
    if dangerous:
        findings.append({
            "title": "Potentially sensitive permissions requested",
            "severity": "INFO",
            "description": (
                "The app requests sensitive permissions. This is not automatically a vulnerability, "
                "but it increases privacy/security risk and should be justified + protected."
            ),
            "cwe_id": None,
            "evidence_url": "AndroidManifest.xml",
            "evidence_text": ", ".join(dangerous),
            "remediation_text": "Minimize permissions. Use runtime permission prompts, least privilege, and justify usage.",
            "ref_url": None,
        })

    # --- Simple hardcoded secret heuristic (string patterns) ---
    # This is noisy; keep INFO/MEDIUM only.
    try:
        all_strings = " ".join(a.get_strings() or [])
        patterns = [
            (r"AKIA[0-9A-Z]{16}", "Possible AWS Access Key ID pattern"),
            (r"AIza[0-9A-Za-z\-_]{35}", "Possible Google API key pattern"),
            (r"-----BEGIN(.*?)PRIVATE KEY-----", "Possible embedded private key"),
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
                    "This can enable API abuse if keys are valid."
                ),
                "cwe_id": None,
                "evidence_url": "DEX strings",
                "evidence_text": "; ".join(hits),
                "remediation_text": "Never ship secrets in APK. Move secrets server-side or use short-lived tokens + attestation.",
                "ref_url": None,
            })
    except Exception:
        pass

    return {
        "meta": {
            "package_name": package_name,
            "app_version": version_name or (str(version_code) if version_code else None),
            "permissions": perms
        },
        "findings": findings
    }

# ----------------------------------------------------------------------------------------------------------------
# worker

def scan_worker(scan_id: int, target_url: str):
    conn = get_conn()
    try:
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
                safe_update_scan(conn, scan_id, phase="SEED", error_message="ACCESS_URL")
                access_url(target_url)

                # SPIDER 
                safe_update_scan(conn, scan_id, phase="SPIDER", spider_progress=0, error_message="SPIDER_START")
                sid = spider_scan(target_url)
                safe_update_scan(conn, scan_id, zap_spider_id=sid)

                while True:
                    pct = int(spider_status(sid))
                    safe_update_scan(conn, scan_id, spider_progress=pct, error_message=f"SPIDER {pct}%")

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
                safe_update_scan(conn, scan_id, phase="ASCAN", ascan_progress=0, error_message="ASCAN_START")
                aid = ascan_scan(target_url)
                safe_update_scan(conn, scan_id, zap_ascan_id=aid)

                while True:
                    pct = int(ascan_status(aid))
                    safe_update_scan(conn, scan_id, ascan_progress=pct, error_message=f"ASCAN {pct}%")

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
                safe_update_scan(conn, scan_id, phase="FINALIZE", error_message="FINAL_FETCH_ALERTS")
                alerts = fetch_alerts(target_url)
                conn.execute("BEGIN")
                ingest_alerts_incremental(conn, scan_id, alerts)
                conn.execute("COMMIT")
                conn.commit()

                last_err = None
                break

            except Exception as e:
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
        safe_update_scan(conn, scan_id, phase="DONE", spider_progress=100, ascan_progress=100, error_message=None)
        conn.execute("""
            UPDATE scans
            SET status='COMPLETED',
                finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE scan_id=?
        """, (scan_id,))
        conn.commit()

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
        safe_update_scan(conn, scan_id, phase="APK_INIT", error_message="APK_WORKER_STARTED")

        safe_update_scan(conn, scan_id, phase="APK_ANALYZE", error_message="PARSING_APK")
        report = analyze_apk_static(apk_path)

        meta = report["meta"]
        perms_json = json.dumps(meta.get("permissions") or [])

        conn.execute("""
            UPDATE apk_files
            SET package_name=?, app_version=?, permissions=?
            WHERE target_id=?
        """, (meta.get("package_name"), meta.get("app_version"), perms_json, target_id))
        conn.commit()

        # insert findings
        next_no = conn.execute(
            "SELECT COALESCE(MAX(finding_no), 0) AS m FROM findings WHERE scan_id=?",
            (scan_id,)
        ).fetchone()["m"] or 0

        inserted = 0
        for f in report["findings"]:
            next_no += 1
            inserted += 1

            raw_json = json.dumps({"apk_check": True, "data": f}, ensure_ascii=False)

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

            finding_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

            # evidence
            ev_url = f.get("evidence_url")
            ev_text = f.get("evidence_text")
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

        conn.execute("UPDATE scans SET total_findings=? WHERE scan_id=?", (inserted, scan_id))
        conn.execute("""
            UPDATE scans
            SET status='COMPLETED',
                phase='DONE',
                finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'),
                error_message=NULL
            WHERE scan_id=?
        """, (scan_id,))
        conn.commit()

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
        return jsonify({"error": "apk file field is required (multipart/form-data, field name: apk)"}), 400

    f = request.files["apk"]
    if not f.filename:
        return jsonify({"error": "empty filename"}), 400

    filename = secure_filename(f.filename)
    if not filename.lower().endswith(".apk"):
        return jsonify({"error": "only .apk files are allowed"}), 400

    # Save file
    save_path = os.path.join(UPLOAD_DIR, f"{int(time.time())}_{filename}")
    f.save(save_path)

    file_size = os.path.getsize(save_path)

    conn = get_conn()
    try:
        target_id = create_apk_target(conn, user_id, filename, file_size)

        conn.execute("""
            INSERT INTO scans(user_id, target_id, status, phase, error_message)
            VALUES(?, ?, 'RUNNING', 'QUEUED', 'QUEUED')
        """, (user_id, target_id))

        scan_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.commit()
    finally:
        conn.close()

    t = threading.Thread(target=apk_scan_worker, args=(scan_id, target_id, save_path), daemon=True)
    t.start()

    return jsonify({"scan_id": int(scan_id), "status": "RUNNING"}), 202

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

