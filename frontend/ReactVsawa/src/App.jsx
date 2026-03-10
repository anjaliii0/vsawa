import React, { useState } from 'react';
import Sidebar from './components/Sidebar.jsx';
import Dashboard from './components/Dashboard.jsx';
import ScanPage from './components/ScanPage.jsx';
import ReportsPage from './components/ReportsPage.jsx';
import NotFoundPage from './components/NotFoundPage.jsx';
import AuthPage from './components/AuthPage.jsx';
import ProfilePage from './components/ProfilePage.jsx'
import VulnerabilityDB from './components/VulnerabilityDB.jsx'


const App = () => {
  const [isLoggedIn, setIsLoggedIn] = useState(false);``
  const [currentPage, setCurrentPage] = useState('dashboard');

  const renderPage = () => {
  switch (currentPage) {
    case "dashboard":
      return <Dashboard setCurrentPage={setCurrentPage} />;

    case "scan":
      return <ScanPage />;

    case "reports":
      return <ReportsPage />;

    case "profile":
      return <ProfilePage />;
      
      case "vulnerability":
      return <VulnerabilityDB />;

    default:
      return (
        <div className="flex-1 flex items-center justify-center text-gray-400">
          Page not found
        </div>
      );
  }
};


  // If not logged in, show AuthPage only
  if (!isLoggedIn) {
    return <AuthPage setIsLoggedIn={setIsLoggedIn} />;
  }

  // If logged in, show your ORIGINAL dashboard structure and CSS
  return (
    <>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet" />
      <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" />
      <link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600&display=swap" rel="stylesheet" />
      
      <style>{`
        /* YOUR ORIGINAL CSS - UNTOUCHED */
        body { margin: 0; font-family: 'Poppins', sans-serif; background: #0b0f1a; color: white; }
        .d-flex { min-height: 100vh; display: flex; }
        .sidebar { width: 240px; background: #000; display: flex; flex-direction: column; border-right: 1px solid #1f2933; }
        .sidebar-header { padding: 15px; font-size: 18px; font-weight: 600; color: #00f2fe; display: flex; gap: 8px; align-items: center; border-bottom: 1px solid #1f2933; }
        .menu-item { padding: 10px 15px; display: flex; gap: 10px; cursor: pointer; color: #cbd5e1; transition: .3s; }
        .menu-item:hover { background: #111827; color: #00f2fe; }
        .menu-item.active { background: linear-gradient(135deg, #00f2fe, #4facfe); color: black; }
        .metrics-section { border-top: 1px solid #1f2933; margin-top: auto; }
        .metric-box { background: #111; margin: 8px; padding: 8px; border-radius: 8px; text-align: center; font-size: 13px; }
        .right-panel { flex: 1; padding: 15px; display: flex; flex-direction: column; gap: 20px; }
        .right-top-card { background: #111; padding: 20px; border-radius: 12px; }
        .options { display: flex; gap: 15px; flex-wrap: wrap; }
        .option-card { flex: 1; min-width: 200px; background: #1b1f2a; padding: 15px; border-radius: 10px; text-align: center; cursor: pointer; transition: .3s; }
        .option-card:hover { background: linear-gradient(135deg, #00f2fe, #4facfe); color: black; transform: translateY(-4px); }
        .right-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }
        .stat-card { background: #111; padding: 18px; border-radius: 12px; text-align: center; }
        .chart-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .chart-card { background: #111; padding: 18px; border-radius: 12px; transition: .3s; border: 1px solid transparent; }
        .chart-card:hover { border: 1px solid #00f2fe; box-shadow: 0 0 20px rgba(0, 242, 254, .4); }
        .activity-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .activity-card { background: #111; padding: 18px; border-radius: 12px; border: 1px solid transparent; transition: .3s; }
        .activity-item { display: flex; justify-content: space-between; padding: 8px 0; border-bottom: 1px solid #1f2933; font-size: 14px; }
      
      /* ================= SCAN PAGE SCOPED CSS ================= */
.scan-page .scan-header { 
  display: flex; 
  gap: 15px; 
  align-items: center; 
}

.scan-page .scan-card {
  background: #111;
  padding: 20px;
  border-radius: 12px;
}

.scan-page .scan-type-options {
  display: flex;
  gap: 15px;
  margin-top: 15px;
}

.scan-page .scan-option {
  flex: 1;
  background: #1b1f2a;
  padding: 15px;
  border-radius: 10px;
  cursor: pointer;
  text-align: center;
  transition: 0.3s;
}

.scan-page .scan-option.active,
.scan-page .scan-option:hover {
  background: linear-gradient(135deg, #00f2fe, #4facfe);
  color: black;
}

.scan-page .scan-form input,
.scan-page .scan-form textarea {
  width: 100%;
  margin-bottom: 10px;
  padding: 10px;
  background: #000;
  border: 1px solid #1f2933;
  color: white;
  border-radius: 8px;
}

.scan-page .scan-btn {
  background: #00f2fe;
  border: none;
  padding: 12px;
  width: 100%;
  font-weight: 600;
  border-radius: 10px;
  cursor: pointer;
}
/* ================= REPORTS PAGE SCOPED CSS ================= */
.reports-page .page-header {
  margin-bottom: 20px;
}

.reports-page .metrics-header {
  display: flex;
  gap: 15px;
}

.reports-page .metric-box {
  background: #111;
  padding: 15px;
  border-radius: 10px;
}

.reports-page .report-list {
  display: flex;
  flex-direction: column;
  gap: 15px;
}

.reports-page .report-card {
  background: #111;
  padding: 15px;
  border-radius: 12px;
  display: grid;
  grid-template-columns: 2fr 1fr 1fr 1fr 2fr 1fr;
  gap: 10px;
  align-items: center;
}

.reports-page .badge-type {
  padding: 6px 10px;
  border-radius: 6px;
  font-size: 12px;
}

.reports-page .badge-type.web { background: #00f2fe; color: black; }
.reports-page .badge-type.android { background: #4facfe; color: black; }

.reports-page .severity span {
  display: block;
  font-size: 12px;
}

.reports-page .btn-report {
  border: none;
  padding: 6px 10px;
  border-radius: 6px;
  cursor: pointer;
}

.reports-page .btn-report.view { background: #00f2fe; }
.reports-page .btn-report.download { background: #1f2933; color: white; }

      `}</style>

      <div className="d-flex">
        <Sidebar currentPage={currentPage} setCurrentPage={setCurrentPage} />
        {renderPage()}
      </div>
    </>
  );
};

export default App;