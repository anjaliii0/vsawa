import React, { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import "./ScanPage.css";

const API_BASE = "http://127.0.0.1:5000";
const WEB_SCAN_KEY = "vsawa_current_web_scan_id";
const APK_SCAN_KEY = "vsawa_current_apk_scan_id";

const ScanPage = () => {
  const navigate = useNavigate();
  const [activeForm, setActiveForm] = useState("web");

  // Web scan state
  const [url, setUrl] = useState("");
  const [status, setStatus] = useState("");
  const [scanId, setScanId] = useState(null);
  const [loading, setLoading] = useState(false);
  const [stopping, setStopping] = useState(false);
  const [progress, setProgress] = useState({ phase: "", spider: 0, ascan: 0, scanStatus: "" });
  const pollTimerRef = useRef(null);

  // APK scan state
  const [apkFile, setApkFile] = useState(null);
  const [apkStatus, setApkStatus] = useState("");
  const [apkScanId, setApkScanId] = useState(null);
  const [apkLoading, setApkLoading] = useState(false);
  const [apkStopping, setApkStopping] = useState(false);
  const [apkProgress, setApkProgress] = useState({ phase: "", scanStatus: "" });
  const apkPollRef = useRef(null);

  const isScanRunning = progress.scanStatus === "RUNNING";
  const isApkRunning = apkProgress.scanStatus === "RUNNING";

  async function openPdfReport(id) {
    const token = localStorage.getItem("token");
    if (!token) { navigate("/auth"); return; }

    try {
      const res = await fetch(`${API_BASE}/api/scans/${id}/report/pdf`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("PDF preview failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch {
      navigate(`/reports/${id}`);
    }
  }

  useEffect(() => {
    async function restoreScan() {
      const token = localStorage.getItem("token");
      if (!token) { navigate("/auth"); return; }

      const savedWebId = localStorage.getItem(WEB_SCAN_KEY);
      const savedApkId = localStorage.getItem(APK_SCAN_KEY);

      if (savedWebId) {
        setActiveForm("web");
        setScanId(Number(savedWebId));
        setStatus(`Restoring scan #${savedWebId}...`);
        return;
      }

      if (savedApkId) {
        setActiveForm("android");
        setApkScanId(Number(savedApkId));
        setApkStatus(`Restoring APK scan #${savedApkId}...`);
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/api/scans`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) return;

        const scans = await res.json();
        const running = Array.isArray(scans)
          ? scans.find(s => s.status === "RUNNING" || s.status === "QUEUED")
          : null;
        if (!running) return;

        if (running.target_type === "APK") {
          localStorage.setItem(APK_SCAN_KEY, String(running.scan_id));
          setActiveForm("android");
          setApkScanId(running.scan_id);
          setApkStatus(`Restoring APK scan #${running.scan_id}...`);
        } else {
          localStorage.setItem(WEB_SCAN_KEY, String(running.scan_id));
          setActiveForm("web");
          setScanId(running.scan_id);
          setUrl(running.target_name || "");
          setStatus(`Restoring scan #${running.scan_id}...`);
        }
      } catch {
        // Leave the form usable if the restore request fails.
      }
    }

    restoreScan();
  }, [navigate]);

  // ── Web scan polling ──────────────────────────────────────────────────────
  function stopPolling() {
    if (pollTimerRef.current) { clearInterval(pollTimerRef.current); pollTimerRef.current = null; }
  }

  async function pollScan(id) {
    const token = localStorage.getItem("token");
    if (!token) { setStatus("Not logged in."); stopPolling(); return; }
    const res = await fetch(`${API_BASE}/api/scans/${id}`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      localStorage.removeItem(WEB_SCAN_KEY);
      setScanId(null);
      setStatus(data?.error || "Failed to fetch scan");
      stopPolling();
      return;
    }

    const phase = data.phase || data.error_message || "";
    const spider = data.spider_progress ?? 0;
    const ascan  = data.ascan_progress ?? 0;
    const scanStatus = data.status || "";
    setProgress({ phase, spider, ascan, scanStatus });

    if (scanStatus === "RUNNING") setStatus(`RUNNING • ${phase || "WORKING..."}`);
    else if (scanStatus === "COMPLETED") {
      setStatus("COMPLETED ✅");
      localStorage.setItem(WEB_SCAN_KEY, String(id));
      stopPolling();
    } else if (scanStatus === "FAILED" && (phase === "STOPPED" || data.error_message === "STOPPED_BY_USER")) {
      setStatus("STOPPED • Scan stopped by user.");
      localStorage.removeItem(WEB_SCAN_KEY);
      stopPolling();
    } else if (scanStatus === "FAILED") {
      setStatus(`FAILED ❌ • ${data.error_message || ""}`);
      localStorage.removeItem(WEB_SCAN_KEY);
      stopPolling();
    }
  }

  async function stopCurrentScan() {
    if (!scanId || stopping) return;
    const token = localStorage.getItem("token");
    if (!token) { setStatus("Not logged in."); return; }

    try {
      setStopping(true);
      setStatus("Stopping scan...");
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/stop`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus(data?.error || data?.message || `Failed to stop scan (HTTP ${res.status})`);
        return;
      }
      stopPolling();
      localStorage.removeItem(WEB_SCAN_KEY);
      setProgress(p => ({ ...p, phase: "STOPPED", scanStatus: "FAILED" }));
      setStatus(data?.message || "Scan stopped by user.");
    } catch {
      setStatus("Network error while stopping scan.");
    } finally {
      setStopping(false);
    }
  }

  useEffect(() => {
    stopPolling();
    if (!scanId) return;
    pollScan(scanId);
    pollTimerRef.current = setInterval(() => pollScan(scanId), 1500);
    return () => stopPolling();
  }, [scanId]);

  async function startScan() {
    if (isScanRunning) { alert("A scan is already in progress."); return; }
    const target = url.trim();
    if (!target) { setStatus("Please enter a target URL."); return; }
    const token = localStorage.getItem("token");
    if (!token) { setStatus("Not logged in."); return; }

    try {
      setLoading(true);
      setStatus("Starting...");
      setProgress({ phase: "QUEUED", spider: 0, ascan: 0, scanStatus: "RUNNING" });
      const res = await fetch(`${API_BASE}/api/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` },
        body: JSON.stringify({ url: target }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setStatus(data?.error || `Failed to start (HTTP ${res.status})`);
        setProgress(p => ({ ...p, scanStatus: "FAILED" }));
        return;
      }
      setScanId(data.scan_id);
      localStorage.setItem(WEB_SCAN_KEY, String(data.scan_id));
      setStatus(`RUNNING (scan_id=${data.scan_id})`);
    } catch {
      setStatus("Network error.");
      setProgress(p => ({ ...p, scanStatus: "FAILED" }));
    } finally {
      setLoading(false);
    }
  }

  // ── APK scan polling ──────────────────────────────────────────────────────
  function stopApkPoll() {
    if (apkPollRef.current) { clearInterval(apkPollRef.current); apkPollRef.current = null; }
  }

  async function pollApkScan(id) {
    const token = localStorage.getItem("token");
    if (!token) { stopApkPoll(); return; }
    const res = await fetch(`${API_BASE}/api/scans/${id}`, { headers: { Authorization: `Bearer ${token}` } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      localStorage.removeItem(APK_SCAN_KEY);
      setApkScanId(null);
      stopApkPoll();
      return;
    }

    const scanStatus = data.status || "";
    const phase = data.phase || "";
    setApkProgress({ phase, scanStatus });

    if (scanStatus === "COMPLETED") {
      setApkStatus(`COMPLETED ✅ — ${data.total_findings ?? 0} findings found`);
      localStorage.setItem(APK_SCAN_KEY, String(id));
      stopApkPoll();
    } else if (scanStatus === "FAILED" && (phase === "STOPPED" || data.error_message === "STOPPED_BY_USER")) {
      setApkStatus("STOPPED • APK scan stopped by user.");
      localStorage.removeItem(APK_SCAN_KEY);
      stopApkPoll();
    } else if (scanStatus === "FAILED") {
      setApkStatus(`FAILED ❌ — ${data.error_message || ""}`);
      localStorage.removeItem(APK_SCAN_KEY);
      stopApkPoll();
    } else {
      setApkStatus(`RUNNING • ${phase || "Analyzing APK..."}`);
    }
  }

  useEffect(() => {
    stopApkPoll();
    if (!apkScanId) return;
    pollApkScan(apkScanId);
    apkPollRef.current = setInterval(() => pollApkScan(apkScanId), 1500);
    return () => stopApkPoll();
  }, [apkScanId]);

  async function stopCurrentApkScan() {
    if (!apkScanId || apkStopping) return;
    const token = localStorage.getItem("token");
    if (!token) { setApkStatus("Not logged in."); return; }

    try {
      setApkStopping(true);
      setApkStatus("Stopping APK scan...");
      const res = await fetch(`${API_BASE}/api/scans/${apkScanId}/stop`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setApkStatus(data?.error || data?.message || `Failed to stop APK scan (HTTP ${res.status})`);
        return;
      }
      stopApkPoll();
      localStorage.removeItem(APK_SCAN_KEY);
      setApkProgress(p => ({ ...p, phase: "STOPPED", scanStatus: "FAILED" }));
      setApkStatus(data?.message || "APK scan stopped by user.");
    } catch {
      setApkStatus("Network error while stopping APK scan.");
    } finally {
      setApkStopping(false);
    }
  }

  async function startApkScan() {
    if (isApkRunning) { alert("An APK scan is already in progress."); return; }
    if (!apkFile) { setApkStatus("Please select an APK file."); return; }
    const token = localStorage.getItem("token");
    if (!token) { setApkStatus("Not logged in."); return; }

    const formData = new FormData();
    formData.append("apk", apkFile);

    try {
      setApkLoading(true);
      setApkStatus("Uploading APK...");
      setApkProgress({ phase: "QUEUED", scanStatus: "RUNNING" });

      const res = await fetch(`${API_BASE}/api/apk-scans`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: formData,
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setApkStatus(data?.error || `Failed to start APK scan (HTTP ${res.status})`);
        setApkProgress(p => ({ ...p, scanStatus: "FAILED" }));
        return;
      }
      setApkScanId(data.scan_id);
      localStorage.setItem(APK_SCAN_KEY, String(data.scan_id));
      setApkStatus(`APK scan started (ID=${data.scan_id})`);
    } catch {
      setApkStatus("Network error uploading APK.");
      setApkProgress(p => ({ ...p, scanStatus: "FAILED" }));
    } finally {
      setApkLoading(false);
    }
  }

  const displayPct = progress.scanStatus === "COMPLETED" ? 100
    : progress.phase === "SPIDER" ? progress.spider
    : progress.phase === "ASCAN" ? progress.ascan
    : Math.max(progress.spider, progress.ascan, 0);

  const scanTypes = [
    { id: "web",     icon: "🌐", label: "Website URL",  desc: "Scan any live web application" },
    { id: "code",    icon: "📁", label: "Code Files",   desc: "Static analysis (coming soon)" },
    { id: "android", icon: "🤖", label: "Android App",  desc: "APK security assessment" },
  ];

  return (
    <div className="scan-page">
      <div className="scan-header">
        <h1>New Security Scan</h1>
        <p>Analyze your web application or APK for vulnerabilities</p>
      </div>

      {/* SCAN TYPE SELECTOR */}
      <div className="scan-type-row">
        {scanTypes.map(({ id, icon, label, desc }) => (
          <div
            key={id}
            className={`scan-type-card ${activeForm === id ? "active" : ""} ${(isScanRunning || isApkRunning) ? "locked" : ""}`}
            onClick={() => {
              if (isScanRunning || isApkRunning) { alert("Please wait for the current scan to finish."); return; }
              setActiveForm(id);
            }}
          >
            <div className="scan-type-icon">{icon}</div>
            <div className="scan-type-text">
              <strong>{label}</strong>
              <span>{desc}</span>
            </div>
          </div>
        ))}
      </div>

      {/* FORM AREA */}
      <div className="scan-form-area">
        <p className="scan-form-title">⚡ Configure Scan</p>

        {/* WEB SCAN */}
        {activeForm === "web" && (
          <div className="scan-form-grid">
            <div className="scan-input-wrap">
              <label>Target URL</label>
              <input
                type="url"
                className="scan-input"
                placeholder="https://example.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                disabled={isScanRunning}
              />
            </div>

            <div className="scan-action-row">
              <button
                className={`scan-btn ${isScanRunning || loading ? "scan-btn-muted" : ""}`}
                onClick={startScan}
                disabled={loading || isScanRunning}
              >
                {loading ? "Initializing..." : isScanRunning ? "Scan in Progress..." : "Start Security Scan"}
                <span style={{ fontSize: "16px" }}>→</span>
              </button>
              {scanId && isScanRunning && (
                <button
                  className="scan-stop-btn"
                  onClick={stopCurrentScan}
                  disabled={stopping}
                >
                  {stopping ? "Stopping..." : "Stop Scan"}
                </button>
              )}
            </div>

            {(status || scanId) && (
              <div className="scan-status-box">
                {(loading || isScanRunning) && (
                  <div className="scan-running-note">
                    Please keep this website open. This scan can take several minutes, so do not close or refresh the page.
                  </div>
                )}
                {scanId && (
                  <>
                    <div className="scan-status-line">
                      Phase: <strong>{progress.phase || "..."}</strong>
                      &nbsp;&nbsp;Spider: <strong>{progress.spider}%</strong>
                      &nbsp;&nbsp;Active Scan: <strong>{progress.ascan}%</strong>
                    </div>
                    <div className="scan-progress-row">
                      <span className="scan-progress-label">Overall Progress</span>
                      <span className="scan-progress-pct">{displayPct}%</span>
                    </div>
                    <div className="scan-progress-track">
                      <div className="scan-progress-fill" style={{ width: `${displayPct}%` }} />
                    </div>
                  </>
                )}
                {status && (
                  <div className="scan-status-line" style={{ marginTop: scanId ? 12 : 0, marginBottom: 0 }}>
                    {status}
                  </div>
                )}
                {progress.scanStatus === "COMPLETED" && scanId && (
                  <button
                    style={{ marginTop: 12, background: "rgba(0,242,254,0.1)", border: "1px solid rgba(0,242,254,0.3)", color: "#00f2fe", padding: "8px 16px", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600 }}
                    onClick={() => openPdfReport(scanId)}
                  >
                    View PDF Report →
                  </button>
                )}
              </div>
            )}
          </div>
        )}

        {/* CODE SCAN (placeholder) */}
        {activeForm === "code" && (
          <div className="scan-form-grid">
            <div className="scan-input-wrap">
              <label>Scan Name</label>
              <input className="scan-input" placeholder="e.g. Backend Source Audit" disabled />
            </div>
            <div className="scan-input-wrap">
              <label>Upload Files</label>
              <input type="file" className="scan-input" disabled />
            </div>
            <div>
              <button className="scan-btn scan-btn-muted" disabled>
                Coming Soon
              </button>
            </div>
          </div>
        )}

        {/* APK SCAN */}
        {activeForm === "android" && (
          <div className="scan-form-grid">
            <div className="scan-input-wrap">
              <label>Upload APK File</label>
              <input
                type="file"
                className="scan-input"
                accept=".apk"
                disabled={isApkRunning}
                onChange={(e) => {
                  const f = e.target.files[0];
                  if (f && !f.name.toLowerCase().endsWith(".apk")) {
                    setApkStatus("Only .apk files are allowed.");
                    e.target.value = "";
                    return;
                  }
                  setApkFile(f || null);
                  setApkStatus("");
                }}
              />
              {apkFile && <p style={{ fontSize: 12, color: "#64748b", marginTop: 6 }}>Selected: {apkFile.name} ({(apkFile.size / 1024 / 1024).toFixed(2)} MB)</p>}
            </div>

            <div className="scan-action-row">
              <button
                className={`scan-btn ${isApkRunning || apkLoading ? "scan-btn-muted" : ""}`}
                onClick={startApkScan}
                disabled={apkLoading || isApkRunning}
              >
                {apkLoading ? "Uploading..." : isApkRunning ? "Analyzing APK..." : "Start APK Scan"}
                <span style={{ fontSize: "16px" }}>→</span>
              </button>
              {apkScanId && isApkRunning && (
                <button
                  className="scan-stop-btn"
                  onClick={stopCurrentApkScan}
                  disabled={apkStopping}
                >
                  {apkStopping ? "Stopping..." : "Stop Scan"}
                </button>
              )}
            </div>

            {apkStatus && (
              <div className="scan-status-box">
                {(apkLoading || isApkRunning) && (
                  <div className="scan-running-note">
                    Please keep this website open. This scan can take several minutes, so do not close or refresh the page.
                  </div>
                )}
                <div className="scan-status-line">{apkStatus}</div>
                {apkProgress.scanStatus === "RUNNING" && (
                  <div className="scan-progress-track" style={{ marginTop: 10 }}>
                    <div className="scan-progress-fill" style={{ width: "100%", animation: "pulse 1.5s ease-in-out infinite" }} />
                  </div>
                )}
                {apkProgress.scanStatus === "COMPLETED" && apkScanId && (
                  <button
                    style={{ marginTop: 12, background: "rgba(0,242,254,0.1)", border: "1px solid rgba(0,242,254,0.3)", color: "#00f2fe", padding: "8px 16px", borderRadius: 8, cursor: "pointer", fontSize: 13, fontWeight: 600 }}
                    onClick={() => openPdfReport(apkScanId)}
                  >
                    View APK PDF →
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};

export default ScanPage;
