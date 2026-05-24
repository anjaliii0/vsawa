import React, { useState } from 'react';
import { Routes, Route, Navigate } from 'react-router-dom';
import Sidebar from './components/Sidebar.jsx';
import Dashboard from './components/Dashboard.jsx';
import ScanPage from './components/ScanPage.jsx';
import ReportsPage from './components/ReportsPage.jsx';
import AuthPage from './components/AuthPage.jsx';
import ProfilePage from './components/ProfilePage.jsx';
import VulnerabilityDB from './components/VulnerabilityDB.jsx';
import FloatingChatbot from "./components/FloatingChatbot";

const App = () => {
  const [isLoggedIn, setIsLoggedIn] = useState(false);

  // If not logged in, show AuthPage only
  if (!isLoggedIn) {
    return <AuthPage setIsLoggedIn={setIsLoggedIn} />;
  }

  return (
    <>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css" rel="stylesheet" />
      <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" />
      <link href="https://fonts.googleapis.com/css2?family=DM+Sans:wght@300;400;500;600;700&family=Space+Grotesk:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet" />

      <style>{`
        *, *::before, *::after { box-sizing: border-box; }

        body {
          margin: 0;
          font-family: 'DM Sans', sans-serif;
          background: #020617;
          color: white;
          -webkit-font-smoothing: antialiased;
        }

        .app-shell {
          min-height: 100vh;
          display: flex;
          background: #020617;
        }

        /* SIDEBAR */
        .sidebar {
          width: 256px;
          min-width: 256px;
          background: #080f1e;
          display: flex;
          flex-direction: column;
          border-right: 1px solid rgba(255,255,255,0.06);
          position: sticky;
          top: 0;
          height: 100vh;
          overflow-y: auto;
        }

        .sidebar-header {
          padding: 24px 20px 20px;
          font-size: 17px;
          font-weight: 700;
          color: #00f2fe;
          display: flex;
          gap: 10px;
          align-items: center;
          border-bottom: 1px solid rgba(255,255,255,0.06);
          font-family: 'Space Grotesk', sans-serif;
          letter-spacing: -0.3px;
        }

        .menu-section {
          padding: 16px 12px;
          flex: 1;
        }

        .menu-item {
          padding: 10px 14px;
          display: flex;
          gap: 11px;
          align-items: center;
          cursor: pointer;
          color: #94a3b8;
          border-radius: 8px;
          margin-bottom: 2px;
          font-size: 14px;
          font-weight: 500;
          transition: all 0.2s ease;
          letter-spacing: 0.1px;
          text-decoration: none; 
        }

        .menu-item:hover {
          background: rgba(255,255,255,0.05);
          color: #e2e8f0;
        }

        .menu-item.active {
          background: linear-gradient(135deg, rgba(0,242,254,0.12), rgba(79,172,254,0.08));
          color: #00f2fe;
          border: 1px solid rgba(0,242,254,0.15);
        }

        .menu-item i {
          width: 16px;
          text-align: center;
          font-size: 13px;
        }

        .metrics-section {
          padding: 16px 12px 12px;
          border-top: 1px solid rgba(255,255,255,0.06);
        }

        .metrics-section h4 {
          color: rgba(255,255,255,0.3);
          font-size: 10px;
          font-weight: 700;
          margin-bottom: 16px;
          text-transform: uppercase;
          letter-spacing: 1.5px;
          padding: 0 6px;
        }

        .metric-row {
          display: flex;
          justify-content: space-between;
          align-items: center;
          padding: 7px 6px;
          border-radius: 6px;
          margin-bottom: 2px;
        }

        .metric-row:hover {
          background: rgba(255,255,255,0.03);
        }

        .profile-section {
          padding: 12px;
          border-top: 1px solid rgba(255,255,255,0.06);
        }

        /* CONTENT AREA */
        .right-panel {
          flex: 1;
          min-width: 0;
          overflow-x: hidden;
        }

        /* GLOBAL SCROLLBAR */
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: rgba(255,255,255,0.1); border-radius: 3px; }
        ::-webkit-scrollbar-thumb:hover { background: rgba(255,255,255,0.2); }
      `}</style>

      <div className="app-shell">
        <Sidebar />
        <div className="right-panel">
          <Routes>
          {/* 2. Public Route: The Auth Page now has its own URL */}
          <Route 
            path="/auth" 
            element={!isLoggedIn ? <AuthPage setIsLoggedIn={setIsLoggedIn} /> : <Navigate to="/dashboard" />} 
          />

          {/* 3. Protected Routes: If not logged in, redirect to /auth */}
          <Route path="/dashboard" element={isLoggedIn ? <Dashboard /> : <Navigate to="/auth" />} />
          <Route path="/scan" element={isLoggedIn ? <ScanPage /> : <Navigate to="/auth" />} />
          <Route path="/reports" element={isLoggedIn ? <ReportsPage /> : <Navigate to="/auth" />} />
          <Route path="/reports/:id" element={isLoggedIn ? <ReportsPage /> : <Navigate to="/auth" />} />
          <Route path="/vulnerability" element={isLoggedIn ? <VulnerabilityDB /> : <Navigate to="/auth" />} />
          <Route path="/profile" element={isLoggedIn ? <ProfilePage setIsLoggedIn={setIsLoggedIn} /> : <Navigate to="/auth" />} />

          {/* 4. Default Redirects */}
          <Route path="/" element={<Navigate to={isLoggedIn ? "/dashboard" : "/auth"} />} />
          <Route path="*" element={<Navigate to={isLoggedIn ? "/dashboard" : "/auth"} />} />
        </Routes>
        </div>
      </div>
      <FloatingChatbot />
    </>
  );
};

export default App;
