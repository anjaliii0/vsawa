import React from "react";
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
import "./Dashboard.css";

ChartJS.register(
  ArcElement,
  BarElement,
  LineElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  PointElement
);

const Dashboard = ({ setCurrentPage }) => {
  /* ===================== CHART DATA ===================== */
  const severityData = {
    labels: ["Low", "Medium", "High", "Critical"],
    datasets: [
      {
        data: [10, 5, 3, 2],
        backgroundColor: [
          "#00f2fe",
          "#00bfff",
          "#ff9800",
          "#ff3f3f",
        ],
      },
    ],
  };

  const owaspData = {
    labels: ["A1","A2","A3","A4","A5","A6","A7","A8","A9","A10"],
    datasets: [
      {
        data: [5, 2, 3, 1, 4, 2, 3, 1, 0, 2],
        backgroundColor: "#00f2fe",
      },
    ],
  };

  const trendData = {
    labels: ["Jan", "Feb", "Mar", "Apr", "May", "Jun"],
    datasets: [
      {
        label: "Vulnerabilities",
        data: [12, 19, 15, 25, 22, 30],
        borderColor: "#00f2fe",
        backgroundColor: "rgba(0,242,254,0.1)",
        tension: 0.4,
      },
    ],
  };

  const options = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        labels: { color: "white" },
      },
    },
    scales: {
      x: { 
        ticks: { color: "white" },
        grid: { color: "rgba(255,255,255,0.1)" }
      },
      y: { 
        ticks: { color: "white" },
        grid: { color: "rgba(255,255,255,0.1)" }
      },
    },
  };

  return (
    <div className="dashboard-container">
      {/* ===== HEADER SECTION ===== */}
      <div className="dashboard-header">
        <div className="header-content">
          <h1>Security Command Center</h1>
          <p>Monitor, analyze, and secure your applications</p>
        </div>
        
        {/* New Scan and View Report Buttons - Right Corner */}
        <div className="header-actions">
          <button 
            className="action-btn new-scan-btn"
            onClick={() => setCurrentPage('scan')}
          >
            New Security Scan
          </button>
          <button 
            className="action-btn view-report-btn"
            onClick={() => setCurrentPage('reports')}
          >
            View Reports
          </button>
        </div>
      </div>

      

      {/* ===== STATS GRID - MATCHING REFERENCE EXACTLY ===== */}
      <div className="stats-grid">
        {/* Total Scans Card */}
        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Total Scans</p>
                <h3 className="stat-value total-scans">6</h3>
                <p className="stat-note green">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon">
                    <polyline points="22 7 13.5 15.5 8.5 10.5 2 17"></polyline>
                    <polyline points="16 7 22 7 22 13"></polyline>
                  </svg>
                  0 today
                </p>
              </div>
              <div className="stat-icon-container blue">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large">
                  <path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"></path>
                </svg>
              </div>
            </div>
          </div>
        </div>

        {/* Vulnerabilities Card */}
        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Vulnerabilities</p>
                <h3 className="stat-value vulnerabilities">9</h3>
                <p className="stat-note red">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon">
                    <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
                    <path d="M12 9v4"></path>
                    <path d="M12 17h.01"></path>
                  </svg>
                  4 critical
                </p>
              </div>
              <div className="stat-icon-container red">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large">
                  <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
                  <path d="M12 9v4"></path>
                  <path d="M12 17h.01"></path>
                </svg>
              </div>
            </div>
          </div>
        </div>

        {/* Security Score Card */}
        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Security Score</p>
                <h3 className="stat-value security-score">0%</h3>
                <p className="stat-note">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon">
                    <path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"></path>
                  </svg>
                  AI Enhanced
                </p>
              </div>
              <div className="stat-icon-container green">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large">
                  <polyline points="22 7 13.5 15.5 8.5 10.5 2 17"></polyline>
                  <polyline points="16 7 22 7 22 13"></polyline>
                </svg>
              </div>
            </div>
          </div>
        </div>

        {/* Avg Scan Time Card */}
        <div className="stat-card cyber-glow">
          <div className="stat-card-content">
            <div className="stat-info">
              <div className="stat-text">
                <p className="stat-label">Avg Scan Time</p>
                <h3 className="stat-value scan-time">78s</h3>
                <p className="stat-note blue">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="stat-icon">
                    <circle cx="12" cy="12" r="10"></circle>
                    <polyline points="12 6 12 12 16 14"></polyline>
                  </svg>
                  Fast analysis
                </p>
              </div>
              <div className="stat-icon-container blue">
                <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="icon-large">
                  <circle cx="12" cy="12" r="10"></circle>
                  <polyline points="12 6 12 12 16 14"></polyline>
                </svg>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* ===== MAIN CONTENT - TWO COLUMNS ===== */}
      <div className="dashboard-content">
        {/* LEFT COLUMN - CHARTS */}
        <div className="charts-column">
          <div className="chart-card">
            <h5>Vulnerability Severity Distribution</h5>
            <div className="chart-container">
              <Doughnut data={severityData} options={options} />
            </div>
          </div>

          <div className="chart-card">
            <h5>OWASP Top 10 Distribution</h5>
            <div className="chart-container">
              <Bar data={owaspData} options={options} />
            </div>
          </div>

          <div className="chart-card">
            <h5>Vulnerability Detection Trend</h5>
            <div className="chart-container">
              <Line data={trendData} options={options} />
            </div>
          </div>
        </div>

        {/* RIGHT COLUMN - ACTIVITY CARDS */}
        <div className="activity-column">
          {/* Critical Threats Card */}
          <div className="activity-card">
            <div className="activity-header">
              <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="activity-icon warning">
                <path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"></path>
              </svg>
              <h3>Critical Threats</h3>
            </div>
            <p className="activity-subtitle">Highest priority vulnerabilities</p>
            <div className="threats-list">
              <div className="threat-item">
                <div className="threat-header">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="threat-icon">
                    <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
                    <path d="M12 9v4"></path>
                    <path d="M12 17h.01"></path>
                  </svg>
                  <div className="threat-info">
                    <h4>Hardcoded API Keys in Configuration</h4>
                    <p>A02:2021 – Cryptographic Failures</p>
                  </div>
                </div>
                <div className="threat-tags">
                  <span className="tag critical">critical</span>
                  <span className="confidence">100% confidence</span>
                </div>
              </div>

              <div className="threat-item">
                <div className="threat-header">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="threat-icon">
                    <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
                    <path d="M12 9v4"></path>
                    <path d="M12 17h.01"></path>
                  </svg>
                  <div className="threat-info">
                    <h4>SQL Injection in Login Form</h4>
                    <p>A03:2021 – Injection</p>
                  </div>
                </div>
                <div className="threat-tags">
                  <span className="tag critical">critical</span>
                  <span className="confidence">95% confidence</span>
                </div>
              </div>

              <div className="threat-item">
                <div className="threat-header">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" className="threat-icon">
                    <path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"></path>
                    <path d="M12 9v4"></path>
                    <path d="M12 17h.01"></path>
                  </svg>
                  <div className="threat-info">
                    <h4>Missing Authorization Check</h4>
                    <p>A01:2021 – Broken Access Control</p>
                  </div>
                </div>
                <div className="threat-tags">
                  <span className="tag critical">critical</span>
                  <span className="confidence">92% confidence</span>
                </div>
              </div>
            </div>
          </div>

          {/* Recent Security Scans Card */}
          <div className="activity-card">
            <div className="activity-header">
              <h3>Recent Security Scans</h3>
              <button className="view-all-btn">View All →</button>
            </div>
            <div className="scans-list">
              <div className="scan-item">
                <div className="scan-icon">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
                    <path d="M2 12h20"></path>
                  </svg>
                </div>
                <div className="scan-info">
                  <div className="scan-name">WordPress BWA</div>
                  <div className="scan-date">Sep 4, 6:59 AM</div>
                </div>
                <div className="scan-status">
                  <span className="status completed">completed</span>
                  <span className="vuln-count">0 vulns</span>
                </div>
              </div>

              <div className="scan-item">
                <div className="scan-icon">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
                    <path d="M2 12h20"></path>
                  </svg>
                </div>
                <div className="scan-info">
                  <div className="scan-name">Banking API Security Re...</div>
                  <div className="scan-date">Aug 27, 3:24 PM</div>
                </div>
                <div className="scan-status">
                  <span className="status completed">completed</span>
                  <span className="vuln-count">8 vulns</span>
                </div>
              </div>

              <div className="scan-item">
                <div className="scan-icon">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
                    <path d="M2 12h20"></path>
                  </svg>
                </div>
                <div className="scan-info">
                  <div className="scan-name">Corporate Portal Scan</div>
                  <div className="scan-date">Aug 27, 3:24 PM</div>
                </div>
                <div className="scan-status">
                  <span className="status completed">completed</span>
                  <span className="vuln-count">5 vulns</span>
                </div>
              </div>

              <div className="scan-item">
                <div className="scan-icon">
                  <svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
                    <circle cx="12" cy="12" r="10"></circle>
                    <path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path>
                    <path d="M2 12h20"></path>
                  </svg>
                </div>
                <div className="scan-info">
                  <div className="scan-name">E-commerce Platform S...</div>
                  <div className="scan-date">Aug 27, 3:24 PM</div>
                </div>
                <div className="scan-status">
                  <span className="status completed">completed</span>
                  <span className="vuln-count">12 vulns</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;