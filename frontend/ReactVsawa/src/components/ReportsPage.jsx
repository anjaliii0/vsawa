import React from "react";

const ReportsPage = () => {
  const scans = [
    {
      name: "tests",
      url: "https://secure-guard-ai-b9a2f422.base44.app/login",
      date: "Jan 08, 2026",
      vulns: 0,
      severity: "Secure",
      type: "Url",
    },
    {
      name: "BirthdaySite",
      url: "https://68c08cc9125332c9a5359867--spectacular-zucutto",
      date: "Sep 11, 2025",
      vulns: 0,
      severity: "Secure",
      type: "Url",
    },
    {
      name: "WordPress BWA",
      url: "http://10.253.245.246/wordpress/",
      date: "Sep 04, 2025",
      vulns: 0,
      severity: "Secure",
      type: "Url",
    },
  ];

  return (
    <>
      {/* ===== STYLES (INLINE FILE) ===== */}
      <style>{`
        .reports-container {
        min-height: 100vh;
        padding: 32px 48px;        /* more side padding */
        color: #ffffff;

    background: linear-gradient(135deg, #050a17 0%, #0a0d13 100%);

      width: 100%;
    }


        .reports-header h1 {
          font-size: 33px;
          font-weight: 700;
          margin-bottom: 6px;
        }

        .reports-header p {
          color: #94a3b8;
          margin-bottom: 32px;
        }

       .reports-card {
        width: 100%;               /* ✅ FULL WIDTH */
        max-width: 100%;           /* remove constraints */
         margin: 0;                 /* no centering */
      
        background: linear-gradient(180deg, #020617, #020617);
        border: 1px solid rgba(255, 255, 255, 0.08);
        border-radius: 16px;
        padding: 28px;
      
        box-shadow:
    0 4px 12px rgba(56, 189, 248, 0.10),
    0 0 0 1px rgba(56, 189, 248, 0.06);
      }


        .reports-card-header {
          display: flex;
          justify-content: space-between;
          align-items: center;
          margin-bottom: 24px;
        }

        .reports-card-header h2 {
          font-size: 22px;
          font-weight: 600;
        }

        .search-input {
          background: #1e293b;
          border: 1px solid rgba(255, 255, 255, 0.1);
          color: #fff;
          padding: 10px 14px;
          border-radius: 8px;
          width: 260px;
          outline: none;
        }

        .reports-table {
          width: 100%;
        }

        .table-head,
        .table-row {
          display: grid;
          grid-template-columns: 3fr 1.3fr 1.2fr 1.4fr 1fr;
          align-items: center;
          padding: 14px 0;
        }

        .table-head {
          color: #94a3b8;
          font-size: 14px;
          border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        }

        .table-row {
          border-bottom: 1px solid rgba(255, 255, 255, 0.05);
        }

        .scan-name strong {
          display: block;
          font-size: 15px;
        }

        .scan-name span {
          display: block;
          font-size: 12px;
          color: #64748b;
          margin-top: 2px;
          overflow: hidden;
          text-overflow: ellipsis;
          white-space: nowrap;
          max-width: 420px;
        }

        .vuln {
          color: #facc15;
        }

        .badge-secure {
          background: rgba(34, 197, 94, 0.15);
          color: #22c55e;
          padding: 4px 12px;
          border-radius: 999px;
          font-size: 12px;
          width: fit-content;
        }

        .scan-type {
          color: #60a5fa;
        }

        @media (max-width: 900px) {
          .table-head,
          .table-row {
            grid-template-columns: 2fr 1fr 1fr;
            gap: 12px;
          }

          .table-head span:nth-child(n+4),
          .table-row span:nth-child(n+4) {
            display: none;
          }
        }
      `}</style>

      {/* ===== PAGE ===== */}
      <div className="reports-container">
        <div className="reports-header">
          <h1>All Scan Reports</h1>
          <p>Review and analyze all completed security scans</p>
        </div>

        <div className="reports-card">
          <div className="reports-card-header">
            <h2>Completed Scans</h2>
            <input
              className="search-input"
              placeholder="Search reports..."
            />
          </div>

          <div className="reports-table">
            <div className="table-head">
              <span>Scan Name</span>
              <span>Date</span>
              <span>Vulnerabilities</span>
              <span>Highest Severity</span>
              <span>Scan Type</span>
            </div>

            {scans.map((scan, index) => (
              <div className="table-row" key={index}>
                <div className="scan-name">
                  <strong>{scan.name}</strong>
                  <span>{scan.url}</span>
                </div>

                <span>{scan.date}</span>

                <span className="vuln">⚠ {scan.vulns}</span>

                <span className="badge-secure">{scan.severity}</span>

                <span className="scan-type">🌐 {scan.type}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </>
  );
};

export default ReportsPage;
