import React, { useEffect, useState } from 'react';
import { useNavigate, useLocation } from 'react-router-dom'; // Added for routing

const API_BASE = "http://127.0.0.1:5000";

const Sidebar = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const [metrics, setMetrics] = useState({
    scansToday: 0,
    vulnsFound: 0,
    online: true,
  });

  useEffect(() => {
    let cancelled = false;

    async function loadMetrics() {
      const token = localStorage.getItem("token");
      if (!token) {
        if (!cancelled) {
          setMetrics({ scansToday: 0, vulnsFound: 0, online: false });
        }
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/api/dashboard/stats`, {
          headers: { Authorization: `Bearer ${token}` },
        });

        if (!res.ok) throw new Error("metrics unavailable");
        const data = await res.json();

        if (!cancelled) {
          setMetrics({
            scansToday: Number(data.scans_today ?? 0),
            vulnsFound: Number(data.total_vulns ?? 0),
            online: true,
          });
        }
      } catch {
        if (!cancelled) {
          setMetrics(prev => ({ ...prev, online: false }));
        }
      }
    }

    loadMetrics();
    const timer = window.setInterval(loadMetrics, 30000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [location.pathname]);

  // Helper to determine if a path is active
  const isActive = (id) => {
    if (id === 'dashboard' && location.pathname === '/') return true;
    return location.pathname.includes(id);
  };

  const menuItems = [
    { id: 'dashboard', icon: 'fas fa-chart-line', label: 'Dashboard', path: '/' },
    { id: 'scan', icon: 'fas fa-search', label: 'New Scan', path: '/scan' },
    { id: 'reports', icon: 'fas fa-file-alt', label: 'Reports', path: '/reports' },
    { id: 'vulnerability', icon: 'fas fa-database', label: 'Vulnerability DB', path: '/vulnerability' },
  ];

  return (
    <div className="sidebar" style={{ 
      position: 'sticky', 
      top: 0, 
      height: '100vh', 
      display: 'flex', 
      flexDirection: 'column',
      background: '#050a17'
    }}>
      {/* LOGO */}
      <div className="sidebar-header">
        <i className="fas fa-shield-halved" style={{ fontSize: '24px' }}></i>

        <span style={{
          fontSize: '22px',
          fontWeight: '900',
          letterSpacing: '.5px',
          color: '#ffffff',
          textTransform: 'uppercase',
          textShadow: '0 0 10px rgba(0, 242, 254, 0.3)'
        }}>
          VSAWA
        </span>
        <span style={{
          marginLeft: 'auto',
          fontSize: '10px',
          background: 'rgba(0,242,254,0.12)',
          color: '#00f2fe',
          padding: '2px 8px',
          borderRadius: '4px',
          fontWeight: '600',
          letterSpacing: '0.5px',
          border: '1px solid rgba(0,242,254,0.2)'
        }}>PRO</span>
      </div>

      {/* NAV */}
      <div className="menu-section">
        <p style={{
          fontSize: '10px',
          fontWeight: '700',
          color: 'rgba(255,255,255,0.25)',
          letterSpacing: '1.5px',
          textTransform: 'uppercase',
          padding: '8px 8px 12px',
          margin: 0
        }}>Navigation</p>

        {menuItems.map(item => (
          <div
            key={item.id}
            className={`menu-item ${isActive(item.id) ? 'active' : ''}`}
            onClick={() => navigate(item.path)} // Changed to navigate
          >
            <i className={item.icon}></i>
            <span>{item.label}</span>
            {isActive(item.id) && (
              <span style={{
                marginLeft: 'auto',
                width: '6px',
                height: '6px',
                borderRadius: '50%',
                background: '#00f2fe',
                boxShadow: '0 0 8px #00f2fe'
              }} />
            )}
          </div>
        ))}
      </div>

      {/* METRICS */}
      <div className="metrics-section">
        <h4>Security Metrics</h4>

        <div className="metric-row">
          <div style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
            <span style={{
              width: '7px', height: '7px', borderRadius: '50%',
              background: '#10b981',
              boxShadow: '0 0 6px #10b981',
              flexShrink: 0
            }}></span>
            <span style={{ color: '#94a3b8', fontSize: '13px' }}>System Status</span>
          </div>
          <span style={{ color: metrics.online ? '#0ea5e9' : '#ef4444', fontWeight: '600', fontSize: '12px' }}>
            {metrics.online ? 'Online' : 'Offline'}
          </span>
        </div>

        <div className="metric-row">
          <div style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
            <i className="fas fa-search" style={{ color: '#8b5cf6', fontSize: '11px', width: '7px' }}></i>
            <span style={{ color: '#94a3b8', fontSize: '13px', marginLeft: '2px' }}>Scans Today</span>
          </div>
          <span style={{ color: '#e2e8f0', fontWeight: '600', fontSize: '13px' }}>
            {metrics.scansToday}
          </span>
        </div>

        <div className="metric-row">
          <div style={{ display: 'flex', alignItems: 'center', gap: '9px' }}>
            <i className="fas fa-bug" style={{ color: '#ef4444', fontSize: '11px', width: '7px' }}></i>
            <span style={{ color: '#94a3b8', fontSize: '13px', marginLeft: '2px' }}>Vulns Found</span>
          </div>
          <span style={{ color: '#e2e8f0', fontWeight: '600', fontSize: '13px' }}>
            {metrics.vulnsFound}
          </span>
        </div>
      </div>

      {/* PROFILE */}
      <div className="profile-section">
        <div
          className={`menu-item ${location.pathname === '/profile' ? 'active' : ''}`}
          onClick={() => navigate('/profile')} // Changed to navigate
        >
          <div style={{
            width: '26px', height: '26px', borderRadius: '50%',
            background: 'linear-gradient(135deg, #0ea5e9, #6366f1)',
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            fontSize: '11px', fontWeight: '700', color: 'white', flexShrink: 0
          }}>U</div>
          <span>Profile</span>
          <i className="fas fa-chevron-right" style={{ marginLeft: 'auto', fontSize: '10px', opacity: 0.4 }}></i>
        </div>
      </div>
    </div>
  );
};

export default Sidebar;
