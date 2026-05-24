import React, { useEffect, useState } from "react";
import {
  Chart as ChartJS,
  ArcElement,
  BarElement,
  LineElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  PointElement,
} from "chart.js";
import { Doughnut, Bar, Line } from "react-chartjs-2";
import { useNavigate } from "react-router-dom";
import "./Dashboard.css";

ChartJS.register(
  ArcElement, BarElement, LineElement,
  CategoryScale, LinearScale,
  Tooltip, Legend, PointElement
);

const API_BASE = "http://127.0.0.1:5000";

const SEV_COLORS = {
  CRITICAL: "#ff3f3f",
  HIGH:     "#ff9800",
  MEDIUM:   "#00bfff",
  LOW:      "#00f2fe",
  INFO:     "#64748b",
};

function fmtSecs(s) {
  if (s == null) return "—";
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m ${s % 60}s`;
}

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" }) +
    ", " + d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

const Dashboard = () => {
  const navigate = useNavigate();
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    async function load() {
      const token = localStorage.getItem("token");
      if (!token) { navigate("/auth"); return; }
      try {
        const res = await fetch(`${API_BASE}/api/dashboard/stats`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) { localStorage.removeItem("token"); navigate("/auth"); return; }
        if (!res.ok) throw new Error("Failed to load stats");
        const data = await res.json();
        setStats(data);
      } catch (e) {
        setError(e.message);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [navigate]);

  const chartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { labels: { color: "white", font: { size: 11 } } } },
    scales: {
      x: { ticks: { color: "white" }, grid: { color: "rgba(255,255,255,0.07)" } },
      y: { ticks: { color: "white" }, grid: { color: "rgba(255,255,255,0.07)" } },
    },
  };

  const doughnutOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { labels: { color: "white", font: { size: 11 } } } },
  };

  // Build chart data from real stats
  const severityData = stats ? {
    labels: ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
    datasets: [{
      data: [
        stats.severity_counts.CRITICAL,
        stats.severity_counts.HIGH,
        stats.severity_counts.MEDIUM,
        stats.severity_counts.LOW,
        stats.severity_counts.INFO,
      ],
      backgroundColor: ["#ff3f3f", "#ff9800", "#00bfff", "#00f2fe", "#475569"],
    }],
  } : null;

  const owaspData = stats ? {
    labels: Object.keys(stats.owasp_map),
    datasets: [{
      data: Object.values(stats.owasp_map),
      backgroundColor: "#00f2fe",
    }],
  } : null;

  const trendData = stats && stats.trend.length > 0 ? {
    labels: stats.trend.map(t => t.month),
    datasets: [{
      label: "Vulnerabilities",
      data: stats.trend.map(t => t.total),
      borderColor: "#00f2fe",
      backgroundColor: "rgba(0,242,254,0.1)",
      tension: 0.4,
    }],
  } : {
    labels: ["No data"],
    datasets: [{ label: "Vulnerabilities", data: [0], borderColor: "#00f2fe", backgroundColor: "rgba(0,242,254,0.1)", tension: 0.4 }],
  };

  if (loading) {
    return (
      <div className="dashboard-container" style={{ display: "flex", alignItems: "center", justifyContent: "center", minHeight: "60vh" }}>
        <div style={{ textAlign: "center", color: "#00f2fe" }}>
          <div style={{ fontSize: 36, marginBottom: 16 }}>⟳</div>
          <p>Loading dashboard…</p>
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="dashboard-container">
        <div style={{ background: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.3)", borderRadius: 10, padding: "16px 20px", color: "#f87171" }}>
          ⚠ {error}
        </div>
      </div>
    );
  }

  return (
    <div className="dashboard-container">
      {/* HEADER */}
      <div className="dashboard-header">
        <div className="header-content">
          <h1>Security Command Center</h1>
          <p>Monitor, analyze, and secure your applications</p>
        </div>
        <div className="header-actions">
          <button className="action-btn new-scan-btn" onClick={() => navigate("/scan")}>New Security Scan</button>
          <button className="action-btn view-report-btn" onClick={() => navigate("/reports")}>View Reports</button>
        </div>
      </div>

      {/* STATS GRID */}
      <div className="stats-grid">
        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Total Scans</p>
                <h3 className="stat-value total-scans">{stats?.total_scans ?? 0}</h3>
                <p className="stat-note green">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"></polyline><polyline points="16 7 22 7 22 13"></polyline></svg>
                  {stats?.scans_today ?? 0} today
                </p>
              </div>
              <div className="stat-icon-container blue">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path></svg>
              </div>
            </div>
          </div>
        </div>

        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Vulnerabilities</p>
                <h3 className="stat-value vulnerabilities">{stats?.total_vulns ?? 0}</h3>
                <p className="stat-note red">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path><path d="M12 9v4"></path><path d="M12 17h.01"></path></svg>
                  {stats?.critical_count ?? 0} critical/high
                </p>
              </div>
              <div className="stat-icon-container red">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path><path d="M12 9v4"></path><path d="M12 17h.01"></path></svg>
              </div>
            </div>
          </div>
        </div>

        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Security Score</p>
                <h3 className="stat-value security-score">
                  {stats?.security_score != null ? `${stats.security_score}` : "—"}
                </h3>
                <p className="stat-note">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon"><path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"></path></svg>
                  out of 100
                </p>
              </div>
              <div className="stat-icon-container green">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large"><polyline points="22 7 13.5 15.5 8.5 10.5 2 17"></polyline><polyline points="16 7 22 7 22 13"></polyline></svg>
              </div>
            </div>
          </div>
        </div>

        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Avg Scan Time</p>
                <h3 className="stat-value scan-time">{fmtSecs(stats?.avg_scan_secs)}</h3>
                <p className="stat-note blue">
                  <svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
                  Fast analysis
                </p>
              </div>
              <div className="stat-icon-container blue">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* MAIN CONTENT */}
      <div className="dashboard-content">
        {/* LEFT — CHARTS */}
        <div className="charts-column">
          <div className="chart-card">
            <h5>Vulnerability Severity Distribution</h5>
            <div className="chart-container">
              {severityData ? <Doughnut data={severityData} options={doughnutOptions} /> : <p style={{ color: "#475569", textAlign: "center", paddingTop: 40 }}>No findings yet</p>}
            </div>
          </div>

          <div className="chart-card">
            <h5>OWASP Top 10 Distribution</h5>
            <div className="chart-container">
              {owaspData ? <Bar data={owaspData} options={chartOptions} /> : <p style={{ color: "#475569", textAlign: "center", paddingTop: 40 }}>No findings yet</p>}
            </div>
          </div>

          <div className="chart-card">
            <h5>Vulnerability Detection Trend</h5>
            <div className="chart-container">
              <Line data={trendData} options={chartOptions} />
            </div>
          </div>
        </div>

        {/* RIGHT — ACTIVITY */}
        <div className="activity-column">
          {/* Top Threats */}
          <div className="activity-card">
            <div className="activity-header">
              <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="activity-icon warning"><path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"></path></svg>
              <h3>Top Threats</h3>
            </div>
            <p className="activity-subtitle">Highest priority vulnerabilities from your scans</p>
            <div className="threats-list">
              {(!stats?.top_threats || stats.top_threats.length === 0) ? (
                <div style={{ textAlign: "center", padding: "32px 0", color: "#475569" }}>
                  <div style={{ fontSize: 28, marginBottom: 8 }}>🛡</div>
                  <p style={{ fontSize: 13 }}>No threats found yet — run a scan!</p>
                </div>
              ) : (
                stats.top_threats.map((t, i) => (
                  <div className="threat-item" key={i}>
                    <div className="threat-header">
                      <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={SEV_COLORS[t.severity] || "#ff9800"} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="threat-icon"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path><path d="M12 9v4"></path><path d="M12 17h.01"></path></svg>
                      <div className="threat-info">
                        <h4 title={t.title}>{t.title.length > 48 ? t.title.slice(0, 48) + "…" : t.title}</h4>
                        <p style={{ fontSize: 11, color: "#475569" }}>
                          {t.target_name ? `Target: ${t.target_name.slice(0, 40)}` : ""}
                          {t.cwe_id ? `  •  CWE-${t.cwe_id}` : ""}
                        </p>
                      </div>
                    </div>
                    <div className="threat-tags">
                      <span className="tag" style={{ background: `${SEV_COLORS[t.severity]}20`, color: SEV_COLORS[t.severity], border: `1px solid ${SEV_COLORS[t.severity]}40`, fontSize: 10, padding: "3px 8px", borderRadius: 5, fontWeight: 700 }}>
                        {t.severity}
                      </span>
                      <span className="confidence" style={{ color: "#475569", fontSize: 11 }}>
                        {t.occurrence_count}× found
                      </span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Recent Scans */}
          <div className="activity-card">
            <div className="activity-header">
              <h3>Recent Security Scans</h3>
              <button className="view-all-btn" onClick={() => navigate("/reports")}>View All →</button>
            </div>
            <div className="scans-list">
              {(!stats?.recent_scans || stats.recent_scans.length === 0) ? (
                <div style={{ textAlign: "center", padding: "32px 0", color: "#475569" }}>
                  <p style={{ fontSize: 13 }}>No scans yet — start your first scan!</p>
                </div>
              ) : (
                stats.recent_scans.map((s) => (
                  <div
                    className="scan-item"
                    key={s.scan_id}
                    style={{ cursor: "pointer" }}
                    onClick={() => navigate(`/reports/${s.scan_id}`)}
                  >
                    <div className="scan-icon">
                      {s.target_type === "APK" ? (
                        <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><rect width="14" height="20" x="5" y="2" rx="2" ry="2"></rect><path d="M12 18h.01"></path></svg>
                      ) : (
                        <svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"></circle><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path><path d="M2 12h20"></path></svg>
                      )}
                    </div>
                    <div className="scan-info">
                      <div className="scan-name" title={s.target_name}>
                        {(s.target_name || "Unknown").length > 30
                          ? (s.target_name || "Unknown").slice(0, 30) + "…"
                          : (s.target_name || "Unknown")}
                      </div>
                      <div className="scan-date">{fmtDate(s.started_at)}</div>
                    </div>
                    <div className="scan-status">
                      <span className={`status ${s.status?.toLowerCase()}`}>{s.status?.toLowerCase()}</span>
                      <span className="vuln-count">{s.total_findings ?? 0} vulns</span>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;