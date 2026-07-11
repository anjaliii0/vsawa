import React, { useState, useEffect, useRef } from "react";
import { useNavigate, useParams } from "react-router-dom";
import { Search, Globe, ShieldCheck, AlertTriangle, FileText, Calendar, Download, ArrowLeft, Smartphone, ChevronDown, ChevronUp, ExternalLink, Sparkles, RefreshCw, AlertCircle, Code2, Target, TrendingUp, BookOpen, MapPin } from "lucide-react";
import "./ReportsPage.css";

const API_BASE = "http://127.0.0.1:5000";

const SEV_COLOR = {
  CRITICAL: { color: "#f87171", bg: "rgba(239,68,68,0.08)", border: "rgba(239,68,68,0.2)" },
  HIGH:     { color: "#fbbf24", bg: "rgba(245,158,11,0.08)", border: "rgba(245,158,11,0.2)" },
  MEDIUM:   { color: "#60a5fa", bg: "rgba(59,130,246,0.08)",  border: "rgba(59,130,246,0.2)" },
  LOW:      { color: "#34d399", bg: "rgba(52,211,153,0.08)",  border: "rgba(52,211,153,0.2)" },
  INFO:     { color: "#94a3b8", bg: "rgba(148,163,184,0.06)", border: "rgba(148,163,184,0.15)" },
};

function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleDateString(undefined, { month: "short", day: "2-digit", year: "numeric" });
}

function fmtDateTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

// ─── PDF Generator (pure browser, no extra lib needed) ───────────────────────
function buildPdfContent(scan, findings) {
  const now = new Date().toLocaleString();
  const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  findings.forEach(f => { if (sevCounts[f.severity] !== undefined) sevCounts[f.severity]++; });

  const sevBadgeStyle = (sev) => {
    const c = { CRITICAL: "#ef4444", HIGH: "#f59e0b", MEDIUM: "#3b82f6", LOW: "#10b981", INFO: "#94a3b8" };
    return `background:${c[sev] || "#999"}22;color:${c[sev] || "#999"};border:1px solid ${c[sev] || "#999"}44;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;font-family:monospace;`;
  };

  const findingsHtml = findings.map((f, i) => {
    // parse remediation from description or raw_json
    let remediation = "";
    try {
      const raw = f.raw_json ? JSON.parse(f.raw_json) : {};
      if (raw.apk_check && raw.data?.remediation_text) {
        remediation = raw.data.remediation_text;
      } else if (raw.zap_alert?.solution) {
        remediation = raw.zap_alert.solution;
      }
    } catch (_) {}

    // fallback: extract "Solution:" section from description
    if (!remediation && f.description && f.description.includes("Solution:")) {
      const parts = f.description.split("Solution:");
      remediation = parts[1]?.trim() || "";
    }

    const desc = (f.description || "No description available.").replace("Solution:\n" + remediation, "").trim();

    return `
      <div style="margin-bottom:24px;padding:20px;background:#f8fafc;border-radius:8px;border-left:4px solid ${SEV_COLOR[f.severity]?.color || "#999"};page-break-inside:avoid;">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:10px;gap:12px;">
          <div style="font-size:15px;font-weight:700;color:#1e293b;flex:1;">${i + 1}. ${f.title}</div>
          <span style="${sevBadgeStyle(f.severity)}">${f.severity}</span>
        </div>
        ${f.cwe_id ? `<div style="font-size:11px;color:#64748b;margin-bottom:8px;">CWE-${f.cwe_id}</div>` : ""}
        <div style="font-size:13px;color:#475569;line-height:1.6;margin-bottom:${remediation ? "12px" : "0"};">${desc}</div>
        ${remediation ? `
          <div style="margin-top:12px;padding:12px 14px;background:#ecfdf5;border-radius:6px;border:1px solid #bbf7d0;">
            <div style="font-size:10px;font-weight:800;color:#166534;letter-spacing:1px;text-transform:uppercase;margin-bottom:6px;">✓ Remediation</div>
            <div style="font-size:13px;color:#14532d;line-height:1.6;">${remediation}</div>
          </div>
        ` : ""}
      </div>
    `;
  }).join("");

  return `<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8"/>
  <title>Security Scan Report — ${scan.scan_id}</title>
  <style>
    * { margin:0; padding:0; box-sizing:border-box; }
    body { font-family: 'Segoe UI', Arial, sans-serif; color: #1e293b; background: white; padding: 40px; }
    @media print {
      body { padding: 20px; }
      .no-print { display: none !important; }
    }
  </style>
</head>
<body>
  <!-- HEADER -->
  <div style="border-bottom:3px solid #0f172a;padding-bottom:24px;margin-bottom:32px;">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;">
      <div>
        <div style="font-size:11px;font-weight:800;letter-spacing:2px;color:#64748b;text-transform:uppercase;margin-bottom:6px;">VSAWA — Security Scan Report</div>
        <h1 style="font-size:26px;font-weight:800;color:#0f172a;letter-spacing:-0.5px;">Vulnerability Assessment</h1>
        <div style="font-size:13px;color:#64748b;margin-top:4px;">Scan ID: #${scan.scan_id} &nbsp;•&nbsp; Target: ${scan.target_name || "—"}</div>
      </div>
      <div style="text-align:right;">
        <div style="font-size:11px;color:#94a3b8;">Generated</div>
        <div style="font-size:13px;font-weight:600;color:#475569;">${now}</div>
        <div style="margin-top:8px;padding:4px 12px;background:${scan.status === "COMPLETED" ? "#dcfce7" : "#fef2f2"};color:${scan.status === "COMPLETED" ? "#166534" : "#991b1b"};border-radius:4px;font-size:11px;font-weight:700;display:inline-block;">${scan.status}</div>
      </div>
    </div>
  </div>

  <!-- SUMMARY -->
  <div style="display:grid;grid-template-columns:repeat(6,1fr);gap:12px;margin-bottom:32px;">
    ${["CRITICAL","HIGH","MEDIUM","LOW","INFO"].map(sev => {
      const c = { CRITICAL:"#ef4444", HIGH:"#f59e0b", MEDIUM:"#3b82f6", LOW:"#10b981", INFO:"#94a3b8" };
      return `<div style="text-align:center;padding:14px 8px;background:#f8fafc;border-radius:8px;border:1px solid #e2e8f0;">
        <div style="font-size:22px;font-weight:800;color:${c[sev]};">${sevCounts[sev]}</div>
        <div style="font-size:10px;color:#64748b;font-weight:600;margin-top:2px;">${sev}</div>
      </div>`;
    }).join("")}
    <div style="text-align:center;padding:14px 8px;background:#0f172a;border-radius:8px;">
      <div style="font-size:22px;font-weight:800;color:#00f2fe;">${findings.length}</div>
      <div style="font-size:10px;color:#94a3b8;font-weight:600;margin-top:2px;">TOTAL</div>
    </div>
  </div>

  <!-- SCAN META -->
  <div style="background:#f8fafc;border-radius:8px;padding:16px 20px;margin-bottom:32px;display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px;border:1px solid #e2e8f0;">
    <div><div style="font-size:10px;color:#94a3b8;font-weight:700;text-transform:uppercase;letter-spacing:1px;">Start Time</div><div style="font-size:13px;color:#475569;margin-top:3px;">${fmtDateTime(scan.started_at)}</div></div>
    <div><div style="font-size:10px;color:#94a3b8;font-weight:700;text-transform:uppercase;letter-spacing:1px;">End Time</div><div style="font-size:13px;color:#475569;margin-top:3px;">${fmtDateTime(scan.finished_at)}</div></div>
    <div><div style="font-size:10px;color:#94a3b8;font-weight:700;text-transform:uppercase;letter-spacing:1px;">Scan Type</div><div style="font-size:13px;color:#475569;margin-top:3px;">${scan.target_type || "URL"} Scan</div></div>
  </div>

  <!-- FINDINGS -->
  <h2 style="font-size:16px;font-weight:800;color:#0f172a;margin-bottom:16px;padding-bottom:8px;border-bottom:1px solid #e2e8f0;">
    Detailed Findings (${findings.length})
  </h2>
  ${findings.length === 0
    ? `<div style="text-align:center;padding:40px;color:#94a3b8;background:#f8fafc;border-radius:8px;">No vulnerabilities found — target appears clean.</div>`
    : findingsHtml
  }

  <!-- FOOTER -->
  <div style="margin-top:40px;padding-top:16px;border-top:1px solid #e2e8f0;display:flex;justify-content:space-between;font-size:11px;color:#94a3b8;">
    <span>VSAWA Vulnerability Scanner — Confidential</span>
    <span>Report generated ${now}</span>
  </div>

  <script class="no-print">window.onload = function(){ window.print(); }</script>
</body>
</html>`;
}

// ─── AI ANALYSIS PANEL ───────────────────────────────────────────────────────
const AI_SEV_COLOR = {
  Critical: "#f87171", High: "#fbbf24", Medium: "#60a5fa", Low: "#34d399",
  CRITICAL: "#f87171", HIGH: "#fbbf24", MEDIUM: "#60a5fa", LOW: "#34d399",
};

const AI_PRIORITY_COLOR = { P1: "#f87171", P2: "#fbbf24", P3: "#60a5fa", P4: "#34d399" };

function AiField({ icon, label, children, accent }) {
  if (!children) return null;
  return (
    <div style={{ marginBottom: 14 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 10.5, fontWeight: 800, color: accent || "#7dd3fc", textTransform: "uppercase", letterSpacing: "0.8px", marginBottom: 5 }}>
        {icon}{label}
      </div>
      <p style={{ fontSize: 13, color: "#cbd5e1", lineHeight: 1.65, margin: 0, whiteSpace: "pre-line" }}>{children}</p>
    </div>
  );
}

const AIAnalysisPanel = ({ analysis, onRegenerate, regenerating, ragMeta }) => {
  const a = analysis || {};
  const priorityColor = AI_PRIORITY_COLOR[(a.priority_ranking || "").slice(0, 2)] || "#7dd3fc";
  const ragUsed = ragMeta?.rag_used;
  const cweRetrieved = ragMeta?.cwe_retrieved;

  return (
    <div style={{
      marginTop: 12, padding: "16px 18px", borderRadius: 10,
      background: "linear-gradient(135deg, rgba(0,242,254,0.05), rgba(79,172,254,0.03))",
      border: "1px solid rgba(0,242,254,0.18)",
    }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 7, fontSize: 12, fontWeight: 800, color: "#00f2fe", textTransform: "uppercase", letterSpacing: "0.8px" }}>
          <Sparkles size={14} /> AI Vulnerability Insights
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
          {/* ChromaDB RAG badge */}
          {ragMeta && (
            <span title={ragUsed ? `Context retrieved from ChromaDB: ${cweRetrieved}` : "No ChromaDB context used (CWE not in index)"} style={{
              display: "flex", alignItems: "center", gap: 4,
              fontSize: 10, fontWeight: 700, padding: "3px 8px", borderRadius: 5,
              background: ragUsed ? "rgba(52,211,153,0.12)" : "rgba(148,163,184,0.1)",
              color: ragUsed ? "#34d399" : "#64748b",
              border: `1px solid ${ragUsed ? "rgba(52,211,153,0.3)" : "rgba(148,163,184,0.2)"}`,
              cursor: "help",
            }}>
              {ragUsed ? "✦" : "○"} ChromaDB {ragUsed ? `· ${cweRetrieved}` : "· not used"}
            </span>
          )}
          <button
            onClick={onRegenerate}
            disabled={regenerating}
            title="Regenerate analysis"
            style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11, color: "#64748b", background: "none", border: "none", cursor: regenerating ? "not-allowed" : "pointer", opacity: regenerating ? 0.5 : 1 }}
          >
            <RefreshCw size={12} /> {regenerating ? "Regenerating…" : "Regenerate"}
          </button>
        </div>
      </div>

      {/* Quick stat chips */}
      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
        {a.severity && (
          <span style={{ fontSize: 10.5, fontWeight: 700, padding: "4px 10px", borderRadius: 6, background: `${AI_SEV_COLOR[a.severity] || "#7dd3fc"}1a`, color: AI_SEV_COLOR[a.severity] || "#7dd3fc", border: `1px solid ${AI_SEV_COLOR[a.severity] || "#7dd3fc"}44` }}>
            {a.severity}
          </span>
        )}
        {a.cvss_score && (
          <span style={{ fontSize: 10.5, fontWeight: 700, padding: "4px 10px", borderRadius: 6, background: "rgba(148,163,184,0.1)", color: "#94a3b8", border: "1px solid rgba(148,163,184,0.25)" }}>
            CVSS {a.cvss_score}
          </span>
        )}
        {a.priority_ranking && (
          <span style={{ fontSize: 10.5, fontWeight: 700, padding: "4px 10px", borderRadius: 6, background: `${priorityColor}1a`, color: priorityColor, border: `1px solid ${priorityColor}44` }}>
            {a.priority_ranking}
          </span>
        )}
        {a.exploitation_likelihood && (
          <span style={{ fontSize: 10.5, fontWeight: 700, padding: "4px 10px", borderRadius: 6, background: "rgba(148,163,184,0.1)", color: "#94a3b8", border: "1px solid rgba(148,163,184,0.25)" }}>
            Likelihood: {String(a.exploitation_likelihood).split(/[-–]/)[0].trim()}
          </span>
        )}
      </div>

      <AiField icon={<BookOpen size={12} />} label="In Plain English">{a.plain_explanation}</AiField>
      <AiField icon={<FileText size={12} />} label="Technical Description">{a.technical_description}</AiField>
      <AiField icon={<Target size={12} />} label="How It Could Be Exploited">{a.exploitation_method}</AiField>
      <AiField icon={<TrendingUp size={12} />} label="Business Impact" accent="#fbbf24">{a.business_impact}</AiField>
      <AiField icon={<MapPin size={12} />} label="Location">{a.location}</AiField>
      <AiField icon={<ShieldCheck size={12} />} label="Recommended Fixes" accent="#34d399">{a.recommended_fixes}</AiField>

      {a.code_mitigation && (
        <div style={{ marginBottom: 14 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 10.5, fontWeight: 800, color: "#34d399", textTransform: "uppercase", letterSpacing: "0.8px", marginBottom: 5 }}>
            <Code2 size={12} /> Code-Level Mitigation
          </div>
          <pre style={{
            fontSize: 12.5, color: "#a7f3d0", background: "#0b1220", border: "1px solid rgba(52,211,153,0.2)",
            borderRadius: 6, padding: "10px 12px", overflowX: "auto", margin: 0, whiteSpace: "pre-wrap", fontFamily: "monospace",
          }}>{a.code_mitigation}</pre>
        </div>
      )}

      <AiField icon={<AlertCircle size={12} />} label="Best Practices Going Forward">{a.best_practices}</AiField>
    </div>
  );
};

// ─── SCAN DETAIL VIEW ────────────────────────────────────────────────────────
const ScanDetail = ({ scanId }) => {
  const navigate = useNavigate();
  const [scan, setScan] = useState(null);
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState({});
  const [aiAnalysis, setAiAnalysis] = useState({});      // { [finding_id]: analysisObject }
  const [aiLoading, setAiLoading] = useState({});         // { [finding_id]: true/false }
  const [aiError, setAiError] = useState({});             // { [finding_id]: errorString }
  const [ragMeta, setRagMeta] = useState({});             // { [finding_id]: {rag_used, cwe_retrieved} }


  useEffect(() => {
    async function load() {
      const token = localStorage.getItem("token");
      if (!token) { navigate("/auth"); return; }
      try {
        const [sRes, fRes] = await Promise.all([
          fetch(`${API_BASE}/api/scans/${scanId}`, { headers: { Authorization: `Bearer ${token}` } }),
          fetch(`${API_BASE}/api/scans/${scanId}/findings`, { headers: { Authorization: `Bearer ${token}` } }),
        ]);
        if (!sRes.ok) throw new Error("Scan not found");
        const [sData, fData] = await Promise.all([sRes.json(), fRes.json()]);
        setScan(sData);
        const list = Array.isArray(fData) ? fData : [];
        setFindings(list);

        // Seed any already-cached AI analyses (findings.ai_analysis is JSON text)
        const cached = {};
        list.forEach((f) => {
          if (f.ai_analysis) {
            try {
              cached[f.finding_id] = JSON.parse(f.ai_analysis);
            } catch (_) {}
          }
        });
        if (Object.keys(cached).length) setAiAnalysis(cached);
      } catch (e) {
        setError(e.message);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [scanId, navigate]);

  const handleDownloadPdf = async () => {
    const token = localStorage.getItem("token");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/report/pdf?download=1`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("PDF generation failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `report_${scanId}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleViewPdf = async () => {
    const token = localStorage.getItem("token");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/report/pdf`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("PDF preview failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (err) {
      setError(err.message);
    }
  };

  const toggleExpand = (id) => setExpanded(prev => ({ ...prev, [id]: !prev[id] }));

  const fetchAiAnalysis = async (findingId, force = false) => {
    if (aiLoading[findingId]) return;
    setAiLoading(prev => ({ ...prev, [findingId]: true }));
    setAiError(prev => ({ ...prev, [findingId]: "" }));
    try {
      const token = localStorage.getItem("token");
      const res = await fetch(
        `${API_BASE}/api/scans/${scanId}/findings/${findingId}/ai-analysis`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ force }),
        }
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || "AI analysis failed");
      setAiAnalysis(prev => ({ ...prev, [findingId]: data.analysis }));
      setRagMeta(prev => ({ ...prev, [findingId]: { rag_used: data.rag_used, cwe_retrieved: data.cwe_retrieved } }));
    } catch (e) {
      setAiError(prev => ({ ...prev, [findingId]: e.message }));
    } finally {
      setAiLoading(prev => ({ ...prev, [findingId]: false }));
    }
  };

  if (loading) return (
    <div className="reports-page">
      <div style={{ textAlign: "center", padding: "80px 0", color: "#00f2fe" }}>Loading report…</div>
    </div>
  );

  if (error) return (
    <div className="reports-page">
      <div style={{ background: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.3)", borderRadius: 10, padding: "16px 20px", color: "#f87171", margin: "20px 0" }}>⚠ {error}</div>
      <button className="reports-back-btn" onClick={() => navigate("/reports")}>← Back to Reports</button>
    </div>
  );

  const sevCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  findings.forEach(f => { if (sevCounts[f.severity] !== undefined) sevCounts[f.severity]++; });

  return (
    <div className="reports-page">
      {/* TOP BAR */}
      <div style={{ display: "flex", alignItems: "center", gap: 16, marginBottom: 24, flexWrap: "wrap" }}>
        <button className="reports-back-btn" onClick={() => navigate("/reports")}>
          <ArrowLeft size={14} /> Back
        </button>
        <div style={{ flex: 1 }}>
          <h1 style={{ fontSize: 22, fontWeight: 700, color: "#f1f5f9", margin: 0 }}>
            Scan Report #{scanId}
          </h1>
          <p style={{ color: "#64748b", fontSize: 13, margin: "2px 0 0" }}>
            {scan?.target_name || "—"} &nbsp;•&nbsp; {fmtDateTime(scan?.started_at)}
          </p>
        </div>
        <div style={{ display: "flex", gap: 10 }}>
          <button className="pdf-view-btn" onClick={handleViewPdf}>
            <ExternalLink size={14} /> View PDF
          </button>
          <button className="pdf-download-btn" onClick={handleDownloadPdf}>
            <Download size={14} /> Download PDF
          </button>
        </div>
      </div>

      {/* SEVERITY SUMMARY */}
      <div style={{ display: "flex", gap: 10, marginBottom: 24, flexWrap: "wrap" }}>
        {Object.entries(sevCounts).map(([sev, cnt]) => {
          const m = SEV_COLOR[sev] || SEV_COLOR.INFO;
          return (
            <div key={sev} style={{ padding: "10px 18px", borderRadius: 8, background: m.bg, border: `1px solid ${m.border}`, textAlign: "center", minWidth: 80 }}>
              <div style={{ fontSize: 20, fontWeight: 800, color: m.color }}>{cnt}</div>
              <div style={{ fontSize: 10, color: m.color, fontWeight: 700, marginTop: 2 }}>{sev}</div>
            </div>
          );
        })}
      </div>

      {/* FINDINGS LIST */}
      <div className="reports-card">
        <div className="reports-card-header">
          <h2><FileText size={16} color="#00f2fe" /> Findings ({findings.length})</h2>
        </div>

        {findings.length === 0 ? (
          <div className="reports-empty">
            <ShieldCheck size={48} strokeWidth={1} color="#10b981" />
            <div className="reports-empty-text">No vulnerabilities found — target is clean!</div>
          </div>
        ) : (
          <div style={{ padding: "0 20px 20px" }}>
            {findings.map((f) => {
              const m = SEV_COLOR[f.severity] || SEV_COLOR.INFO;
              const isOpen = expanded[f.finding_id];

              // Extract remediation from raw_json or description
              let remediation = "";
              try {
                const raw = f.raw_json ? JSON.parse(f.raw_json) : {};
                if (raw.apk_check && raw.data?.remediation_text) remediation = raw.data.remediation_text;
                else if (raw.zap_alert?.solution) remediation = raw.zap_alert.solution;
              } catch (_) {}
              if (!remediation && f.description?.includes("Solution:")) {
                remediation = f.description.split("Solution:")[1]?.trim() || "";
              }
              const descClean = (f.description || "").replace("Solution:\n" + remediation, "").trim();

              return (
                <div key={f.finding_id} style={{ borderRadius: 10, border: `1px solid ${m.border}`, marginBottom: 10, overflow: "hidden", background: "rgba(255,255,255,0.01)" }}>
                  {/* COLLAPSED ROW */}
                  <div
                    style={{ display: "flex", alignItems: "center", gap: 12, padding: "14px 16px", cursor: "pointer" }}
                    onClick={() => toggleExpand(f.finding_id)}
                  >
                    <div style={{ width: 3, height: 36, borderRadius: 2, background: m.color, flexShrink: 0 }} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <div style={{ fontWeight: 600, color: "#e2e8f0", fontSize: 14 }}>{f.title}</div>
                      {f.cwe_id && <div style={{ fontSize: 11, color: "#475569", marginTop: 2 }}>CWE-{f.cwe_id}</div>}
                    </div>
                    <span style={{ fontSize: 10, fontWeight: 700, padding: "3px 10px", borderRadius: 5, background: m.bg, color: m.color, border: `1px solid ${m.border}`, flexShrink: 0 }}>
                      {f.severity}
                    </span>
                    {isOpen ? <ChevronUp size={14} color="#64748b" /> : <ChevronDown size={14} color="#64748b" />}
                  </div>

                  {/* EXPANDED DETAIL */}
                  {isOpen && (
                    <div style={{ padding: "0 16px 16px 31px", borderTop: `1px solid ${m.border}` }}>
                      {descClean && (
                        <div style={{ marginTop: 12 }}>
                          <div style={{ fontSize: 11, fontWeight: 700, color: "#475569", textTransform: "uppercase", letterSpacing: "0.8px", marginBottom: 6 }}>Description</div>
                          <p style={{ fontSize: 13, color: "#94a3b8", lineHeight: 1.6, whiteSpace: "pre-line" }}>{descClean}</p>
                        </div>
                      )}
                      {remediation && (
                        <div style={{ marginTop: 14, padding: "12px 14px", background: "rgba(16,185,129,0.06)", border: "1px solid rgba(16,185,129,0.2)", borderRadius: 8 }}>
                          <div style={{ fontSize: 11, fontWeight: 700, color: "#10b981", textTransform: "uppercase", letterSpacing: "0.8px", marginBottom: 6 }}>✓ Remediation</div>
                          <p style={{ fontSize: 13, color: "#86efac", lineHeight: 1.6 }}>{remediation}</p>
                        </div>
                      )}

                      {/* AI INSIGHTS */}
                      <div style={{ marginTop: 14 }}>
                        {!aiAnalysis[f.finding_id] && (
                          <button
                            onClick={(e) => { e.stopPropagation(); fetchAiAnalysis(f.finding_id); }}
                            disabled={aiLoading[f.finding_id]}
                            style={{
                              display: "flex", alignItems: "center", gap: 8,
                              padding: "9px 16px", borderRadius: 8, border: "1px solid rgba(0,242,254,0.3)",
                              background: "rgba(0,242,254,0.08)", color: "#00f2fe", fontSize: 12.5, fontWeight: 700,
                              cursor: aiLoading[f.finding_id] ? "not-allowed" : "pointer", opacity: aiLoading[f.finding_id] ? 0.6 : 1,
                            }}
                          >
                            <Sparkles size={14} />
                            {aiLoading[f.finding_id] ? "Analyzing with AI…" : "Get AI Insights"}
                          </button>
                        )}

                        {aiLoading[f.finding_id] && (
                          <p style={{ marginTop: 6, fontSize: 11, color: "#64748b" }}>
                            This can take 1–3 minutes on a CPU-only machine, especially the first request after starting Ollama. No need to refresh.
                          </p>
                        )}

                        {aiError[f.finding_id] && (
                          <div style={{ marginTop: 10, padding: "10px 14px", background: "rgba(239,68,68,0.08)", border: "1px solid rgba(239,68,68,0.25)", borderRadius: 8, color: "#f87171", fontSize: 12.5 }}>
                            ⚠ {aiError[f.finding_id]}
                          </div>
                        )}

                        {aiAnalysis[f.finding_id] && (
                          <AIAnalysisPanel
                            analysis={aiAnalysis[f.finding_id]}
                            onRegenerate={(e) => { e.stopPropagation(); fetchAiAnalysis(f.finding_id, true); }}
                            regenerating={aiLoading[f.finding_id]}
                            ragMeta={ragMeta[f.finding_id]}
                          />
                        )}
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};

// ─── REPORTS LIST VIEW ───────────────────────────────────────────────────────
const ReportsList = () => {
  const navigate = useNavigate();
  const [scans, setScans] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [searchTerm, setSearchTerm] = useState("");

  const viewPdf = async (scanId) => {
    const token = localStorage.getItem("token");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/report/pdf`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("PDF preview failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (e) {
      setError(e.message);
    }
  };

  const downloadPdf = async (scanId) => {
    const token = localStorage.getItem("token");
    try {
      const res = await fetch(`${API_BASE}/api/scans/${scanId}/report/pdf?download=1`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) throw new Error("PDF generation failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `report_${scanId}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e.message);
    }
  };

  useEffect(() => {
    async function load() {
      const token = localStorage.getItem("token");
      if (!token) { navigate("/auth"); return; }
      try {
        const res = await fetch(`${API_BASE}/api/scans`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401) { localStorage.removeItem("token"); navigate("/auth"); return; }
        if (!res.ok) throw new Error("Failed to load scans");
        const data = await res.json();
        setScans(Array.isArray(data) ? data : []);
      } catch (e) {
        setError(e.message);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, [navigate]);

  const filtered = scans.filter(s =>
    (s.target_name || "").toLowerCase().includes(searchTerm.toLowerCase()) ||
    String(s.scan_id).includes(searchTerm)
  );

  return (
    <div className="reports-page">
      <div className="reports-header">
        <h1>All Scan Reports</h1>
        <p>Review and analyze security audit history for all registered assets.</p>
      </div>

      {error && (
        <div style={{ background: "rgba(239,68,68,0.1)", border: "1px solid rgba(239,68,68,0.3)", borderRadius: 10, padding: "12px 18px", color: "#f87171", marginBottom: 20 }}>
          ⚠ {error}
        </div>
      )}

      <div className="reports-card">
        <div className="reports-card-header">
          <h2>
            <FileText size={18} color="#00f2fe" />
            Audit History
            <span style={{ color: "#475569", fontWeight: 500, fontSize: "12px" }}>
              ({filtered.length} Total)
            </span>
          </h2>
          <div className="reports-search-wrap">
            <Search className="reports-search-icon" size={16} />
            <input
              className="reports-search"
              placeholder="Search by target or scan ID…"
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
            />
          </div>
        </div>

        <div className="reports-table">
          <div className="reports-table-head">
            <span>Asset Detail</span>
            <span>Audit Date</span>
            <span>Findings</span>
            <span>Status</span>
            <span>Type</span>
            <span>Report</span>
          </div>

          {loading ? (
            <div className="reports-empty">
              <div style={{ color: "#00f2fe", fontSize: 32 }}>⟳</div>
              <div className="reports-empty-text">Loading scans…</div>
            </div>
          ) : filtered.length === 0 ? (
            <div className="reports-empty">
              <AlertTriangle size={48} strokeWidth={1} />
              <div className="reports-empty-text">
                {scans.length === 0 ? "No scans yet — run your first scan!" : "No records matching your query."}
              </div>
            </div>
          ) : (
            filtered.map((scan) => {
              const isClean = scan.total_findings === 0 && scan.status === "COMPLETED";
              const isFailed = scan.status === "FAILED";
              return (
                <div
                  className="reports-table-row"
                  key={scan.scan_id}
                  onClick={() => navigate(`/reports/${scan.scan_id}`)}
                  style={{ cursor: "pointer" }}
                >
                  <div className="scan-name-cell">
                    <strong title={scan.target_name}>
                      {(scan.target_name || "Unknown").length > 36
                        ? (scan.target_name || "Unknown").slice(0, 36) + "…"
                        : (scan.target_name || "Unknown")}
                    </strong>
                    <span style={{ color: "#475569", fontSize: 11 }}>ID: #{scan.scan_id}</span>
                  </div>

                  <div className="reports-date">
                    <Calendar size={12} style={{ marginRight: 6 }} />
                    {fmtDate(scan.started_at)}
                  </div>

                  <div className={`reports-vulns ${scan.total_findings > 0 ? "has-vulns" : ""}`}>
                    {scan.total_findings > 0 ? <AlertTriangle size={14} /> : <ShieldCheck size={14} />}
                    {scan.total_findings ?? 0} Issues
                  </div>

                  <div>
                    <span
                      className="badge-secure"
                      style={
                        isFailed
                          ? { color: "#f87171", borderColor: "#f87171", background: "rgba(248,113,113,0.05)" }
                          : scan.status === "RUNNING"
                          ? { color: "#00f2fe", borderColor: "#00f2fe", background: "rgba(0,242,254,0.05)" }
                          : scan.total_findings > 0
                          ? { color: "#fbbf24", borderColor: "#fbbf24", background: "rgba(251,191,36,0.05)" }
                          : {}
                      }
                    >
                      {isFailed ? "Failed" : scan.status === "RUNNING" ? "Running…" : isClean ? "Clean" : `${scan.total_findings} Found`}
                    </span>
                  </div>

                  <div className="reports-type">
                    {scan.target_type === "APK" ? <Smartphone size={14} /> : <Globe size={14} />}
                    {scan.target_type || "URL"} Scan
                  </div>

                  <div className="reports-actions" onClick={(e) => e.stopPropagation()}>
                    {scan.status === "COMPLETED" ? (
                      <>
                        <button
                          className="report-action-btn"
                          title="View PDF"
                          onClick={() => viewPdf(scan.scan_id)}
                        >
                          <ExternalLink size={14} />
                        </button>
                        <button
                          className="report-action-btn"
                          title="Download PDF"
                          onClick={() => downloadPdf(scan.scan_id)}
                        >
                          <Download size={14} />
                        </button>
                      </>
                    ) : (
                      <span className="report-unavailable">
                        {scan.status === "RUNNING" ? "After scan" : "Unavailable"}
                      </span>
                    )}
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};

// ─── ROOT ROUTER ─────────────────────────────────────────────────────────────
const ReportsPage = () => {
  const { id } = useParams();
  if (id) return <ScanDetail scanId={id} />;
  return <ReportsList />;
};

export default ReportsPage;
