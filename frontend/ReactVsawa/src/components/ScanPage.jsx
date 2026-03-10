import React, { useEffect, useRef, useState } from "react";

const API_BASE = "http://127.0.0.1:5000";

const ScanPage = () => {
  const [activeForm, setActiveForm] = useState("web");
  const [url, setUrl] = useState("");
  const [status, setStatus] = useState("");
  const [scanId, setScanId] = useState(null);
  const [loading, setLoading] = useState(false);

  // progress state
  const [progress, setProgress] = useState({
    phase: "",
    spider: 0,
    ascan: 0,
    scanStatus: "",
  });

  const pollTimerRef = useRef(null);

  function stopPolling() {
    if (pollTimerRef.current) {
      clearInterval(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  }

  async function pollScan(id) {
    const token = localStorage.getItem("token");
    if (!token) {
      setStatus("You are not logged in. Please sign in again.");
      stopPolling();
      return;
    }

    const res = await fetch(`${API_BASE}/api/scans/${id}`, {
      headers: { Authorization: `Bearer ${token}` },
    });

    const data = await res.json().catch(() => ({}));

    if (!res.ok) {
      setStatus(data?.error || `Failed to fetch scan status (HTTP ${res.status})`);
      if (res.status === 401) localStorage.removeItem("token");
      stopPolling();
      return;
    }

    const phase = data.phase || data.error_message || "";
    const spider = data.spider_progress ?? 0;
    const ascan = data.ascan_progress ?? 0;
    const scanStatus = data.status || "";

    setProgress({ phase, spider, ascan, scanStatus });

    // show a friendly line too
    if (scanStatus === "RUNNING") {
      setStatus(`RUNNING • ${phase || "WORKING..."}`);
    } else if (scanStatus === "COMPLETED") {
      setStatus("COMPLETED ✅");
      stopPolling();
    } else if (scanStatus === "FAILED") {
      setStatus(`FAILED ❌ • ${data.error_message || ""}`);
      stopPolling();
    }
  }

  // start polling
  useEffect(() => {
    stopPolling();

    if (!scanId) return;

    // updates instantly
    pollScan(scanId);

    pollTimerRef.current = setInterval(() => {
      pollScan(scanId);
    }, 1500);

    return () => stopPolling();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  async function startScan() {
    const target = url.trim();
    if (!target) {
      setStatus("Please enter a target URL.");
      return;
    }

    const token = localStorage.getItem("token");
    if (!token) {
      setStatus("You are not logged in. Please sign in again.");
      return;
    }

    try {
      setLoading(true);
      setStatus("Starting...");
      setProgress({ phase: "QUEUED", spider: 0, ascan: 0, scanStatus: "RUNNING" });

      const res = await fetch(`${API_BASE}/api/scans`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ url: target }),
      });

      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        const msg = data?.error || `Failed to start scan (HTTP ${res.status})`;
        setStatus(msg);
        if (res.status === 401) localStorage.removeItem("token");
        return;
      }

      setScanId(data.scan_id);
      setStatus(`RUNNING (scan_id=${data.scan_id})`);
    } catch (e) {
      setStatus("Network / Server error (is backend running on :5000?)");
    } finally {
      setLoading(false);
    }
  }

  // progress bar showing this
  const displayPct =
    progress.scanStatus === "COMPLETED"
      ? 100
      : progress.phase === "SPIDER"
      ? progress.spider
      : progress.phase === "ASCAN"
      ? progress.ascan
      : Math.max(progress.spider, progress.ascan, 0);

  return (
    <>
      <style>{`
.right-panel {
  width: 100%;
  max-width: 100%;
  flex: 1;
  margin: 0;
}

.scan-page {
  min-height: 100vh;
  width: 100vw;
  margin-left: calc(-1 * (100vw - 100%));
  background: linear-gradient(135deg, #050a17 0%, #0a0d13 100%);
  padding: 48px 64px;
  color: #ffffff;
}

.scan-header {
  margin-bottom: 32px;
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
}

.scan-header h1 {
  font-size: 32px;
  font-weight: 700;
  margin: 0;
  width: 100%;
}

.scan-header p {
  margin-top: 1px;
  color: #94a3b8;
  width: 100%;
  font-size: 18px;
  line-height: 1.5;
}

.scan-card {
  width: 100%;
  padding: 40px 56px;
  border-radius: 18px;
  background: #020617;
  border: 1px solid rgba(255,255,255,0.08);
  box-shadow:
    0 6px 18px rgba(56,189,248,0.10),
    0 0 0 1px rgba(56,189,248,0.05);
}

.scan-card-inner {
  max-width: 900px;
  margin: 0 auto;
}

.scan-card h5 {
  font-size: 20px;
  font-weight: 600;
  margin-bottom: 18px;
}

.scan-type-options {
  display: flex;
  background: #1e293b;
  padding: 6px;
  border-radius: 12px;
  margin-bottom: 28px;
}

.scan-option {
  flex: 1;
  padding: 12px;
  text-align: center;
  border-radius: 10px;
  cursor: pointer;
  color: #94a3b8;
  transition: all 0.25s ease;
}

.scan-option.active {
  background: linear-gradient(90deg, #1e40af, #0ea5e9);
  color: #ffffff;
}

.scan-form {
  max-width: 720px;
  margin: 0 auto;
}

.scan-form input,
.scan-form textarea {
  width: 100%;
  padding: 14px 16px;
  margin-bottom: 16px;
  background: #1e293b;
  border: 1px solid rgba(255,255,255,0.08);
  border-radius: 12px;
  color: #ffffff;
}

.scan-form input::placeholder,
.scan-form textarea::placeholder {
  color: #64748b;
}

.scan-btn {
  width: 100%;
  padding: 15px;
  margin-top: 12px;
  border: none;
  border-radius: 12px;
  background: linear-gradient(90deg, #3b82f6, #38bdf8);
  color: #ffffff;
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
}

.scan-btn:disabled {
  opacity: 0.7;
  cursor: not-allowed;
}

.status-text {
  margin-top: 12px;
  color: #94a3b8;
  text-align: left;
}

.progress-wrap {
  margin-top: 14px;
  background: rgba(255,255,255,0.06);
  border: 1px solid rgba(255,255,255,0.08);
  border-radius: 12px;
  padding: 12px;
}

.progress-bar-bg {
  height: 10px;
  background: #1e293b;
  border-radius: 999px;
  overflow: hidden;
}

.progress-bar-fill {
  height: 10px;
  width: 0%;
  background: linear-gradient(90deg, #3b82f6, #38bdf8);
  border-radius: 999px;
  transition: width 0.4s ease;
}
      `}</style>

      <div className="scan-page">
        <div className="scan-header">
          <h1>New Security Scan</h1>
          <p>Analyze your web application for OWASP Top 10 vulnerabilities</p>
        </div>

        <div className="scan-card">
          <div className="scan-card-inner">
            <h5>⚡ Choose Scan Type</h5>

            <div className="scan-type-options">
              <div
                className={`scan-option ${activeForm === "web" ? "active" : ""}`}
                onClick={() => setActiveForm("web")}
              >
                🌐 Website URL
              </div>
              <div
                className={`scan-option ${activeForm === "code" ? "active" : ""}`}
                onClick={() => setActiveForm("code")}
              >
                ⬆️ Code Files
              </div>
              <div
                className={`scan-option ${activeForm === "android" ? "active" : ""}`}
                onClick={() => setActiveForm("android")}
              >
                🤖 Android App
              </div>
            </div>

            {activeForm === "web" && (
              <div className="scan-form">
                <input placeholder="Scan Name (optional)" />
                <input
                  type="url"
                  placeholder="Target URL (https://example.com)"
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                />

                <button className="scan-btn" onClick={startScan} disabled={loading}>
                  {loading ? "Starting..." : "Start Security Scan"}
                </button>

                {status && <div className="status-text">{status}</div>}
                {scanId && <div className="status-text">Scan ID: {scanId}</div>}

                {scanId && (
                  <div className="progress-wrap">
                    <div className="status-text" style={{ marginTop: 0 }}>
                      Phase: <b>{progress.phase || "..."}</b> <br />
                      Spider: {progress.spider}% • Active Scan: {progress.ascan}%
                    </div>

                    <div className="progress-bar-bg" style={{ marginTop: 10 }}>
                      <div
                        className="progress-bar-fill"
                        style={{ width: `${displayPct}%` }}
                      />
                    </div>

                    <div className="status-text" style={{ marginTop: 8 }}>
                      Overall: {displayPct}%
                    </div>
                  </div>
                )}
              </div>
            )}

            {activeForm === "code" && (
              <div className="scan-form">
                <input placeholder="Scan Name" />
                <textarea rows="3" placeholder="Project Description" />
                <input type="file" />
                <button className="scan-btn" disabled>
                  Start Security Scan (not wired yet)
                </button>
              </div>
            )}

            {activeForm === "android" && (
              <div className="scan-form">
                <input placeholder="Scan Name" />
                <textarea rows="3" placeholder="App Description" />
                <input type="file" />
                <button className="scan-btn" disabled>
                  Start Security Scan (not wired yet)
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </>
  );
};

export default ScanPage;
