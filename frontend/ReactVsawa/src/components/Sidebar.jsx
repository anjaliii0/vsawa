import React, { useState } from 'react';
import { Chart as ChartJS, ArcElement, BarElement, LineElement, CategoryScale, LinearScale, Tooltip, Legend, PointElement } from 'chart.js';
import { Doughnut, Bar, Line } from 'react-chartjs-2';

ChartJS.register(ArcElement, BarElement, LineElement, CategoryScale, LinearScale, Tooltip, Legend, PointElement);

const Sidebar = ({ currentPage, setCurrentPage }) => {
  const menuItems = [
    { id: 'dashboard', icon: 'fas fa-chart-line', label: 'Dashboard' },
    { id: 'scan', icon: 'fas fa-search', label: 'New Scan' },
    { id: 'reports', icon: 'fas fa-file-alt', label: 'Reports' },
    { id: 'vulnerability', icon: 'fas fa-database', label: 'Vulnerability DB' },

  ];

  return (
    <div className="sidebar" style={{ position: 'sticky', top: 0, height: '100vh' }}>
      <div className="sidebar-header">
        <i className="fas fa-shield-halved"></i> Scanner
      </div>
      
      <div className="menu-section">
        {menuItems.map(item => (
          <div
            key={item.id}
            className={`menu-item ${currentPage === item.id ? 'active' : ''}`}
            onClick={() => setCurrentPage(item.id)}
          >
            <i className={item.icon}></i> {item.label}
          </div>
        ))}
      </div>
      
      {/* Updated Metrics Section - No Boxes */}
      <div className="metrics-section" style={{ 
        margin: '30px 20px',
        paddingTop: '20px',
        borderTop: '1px solid rgba(255, 255, 255, 0.1)'
      }}>
        <h4 style={{ 
          color: 'rgba(255, 255, 255, 0.5)', 
          fontSize: '12px', 
          fontWeight: '600', 
          marginBottom: '20px',
          textTransform: 'uppercase',
          letterSpacing: '1px'
        }}>
          SECURITY METRICS
        </h4>
        
        <div className="metric-row" style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '12px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <i className="fas fa-circle" style={{ color: '#10b981', fontSize: '8px' }}></i>
            <span style={{ color: 'rgba(255, 255, 255, 0.7)', fontSize: '14px' }}>System Status</span>
          </div>
          <span style={{ color: '#0ea5e9', fontWeight: '500', fontSize: '14px' }}>Online</span>
        </div>
        
        <div className="metric-row" style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: '12px'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <i className="fas fa-search" style={{ color: '#8b5cf6', fontSize: '12px' }}></i>
            <span style={{ color: 'rgba(255, 255, 255, 0.7)', fontSize: '14px' }}>Scans Today</span>
          </div>
          <span style={{ color: '#fff', fontWeight: '500', fontSize: '14px' }}>0</span>
        </div>
        
        <div className="metric-row" style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center'
        }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <i className="fas fa-bug" style={{ color: '#ef4444', fontSize: '12px' }}></i>
            <span style={{ color: 'rgba(255, 255, 255, 0.7)', fontSize: '14px' }}>Vulns Found</span>
          </div>
          <span style={{ color: '#fff', fontWeight: '500', fontSize: '14px' }}>0</span>
        </div>
      </div>
      
      {/* Profile at the very bottom */}
      <div className="profile-section" style={{ marginTop: 'auto', paddingTop: '20px' }}>
        <div
          className={`menu-item ${currentPage === 'profile' ? 'active' : ''}`}
          onClick={() => setCurrentPage('profile')}
          style={{ borderTop: '1px solid rgba(255,255,255,0.1)', paddingTop: '15px' }}
        >
          <i className="fas fa-user"></i> Profile
        </div>
      </div>
    </div>
  );
};

export default Sidebar;