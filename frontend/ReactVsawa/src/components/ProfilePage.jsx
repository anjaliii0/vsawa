import React, { useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:5000";

function formatJoinedDate(isoString) {
  if (!isoString) return "—";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return isoString; // fallback if unexpected format
  return d.toLocaleDateString(undefined, {
    month: "short",
    day: "2-digit",
    year: "numeric",
  });
}

const ProfilePage = () => {
  const [user, setUser] = useState(null);          // <- dynamic user from backend
  const [loading, setLoading] = useState(true);    // <- fetch state
  const [error, setError] = useState("");          // <- error state

  const [activeTab, setActiveTab] = useState("info");

  useEffect(() => {
    const controller = new AbortController();

    async function loadMe() {
      setLoading(true);
      setError("");

      const token = localStorage.getItem("token");
      if (!token) {
        setLoading(false);
        setError("Not authenticated. Please login again.");
        return;
      }

      try {
        const res = await fetch(`${API_BASE}/api/auth/me`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
          signal: controller.signal,
        });

        const data = await res.json().catch(() => ({}));

        if (!res.ok) {
          // If token is invalid/expired, force logout
          if (res.status === 401 || res.status === 422) {
            localStorage.removeItem("token");
            window.location.reload(); // App/AuthPage will show login again
            return;
          }
          throw new Error(data.error || `Failed to load profile (HTTP ${res.status})`);
        }

        setUser({
          name: data.name,
          email: data.email,
          joinedDate: formatJoinedDate(data.created_at),
          status: data.status || "ACTIVE",
        });
      } catch (e) {
        if (e.name !== "AbortError") {
          setError(e.message || "Something went wrong loading profile.");
        }
      } finally {
        setLoading(false);
      }
    }

    loadMe();
    return () => controller.abort();
  }, []);

  const handleLogout = () => {
    localStorage.removeItem("token");
    window.location.reload();
  };

  // UI-safe placeholders (so your layout doesn't break)
  const displayName = loading ? "Loading..." : (user?.name || "—");
  const displayEmail = loading ? "Loading..." : (user?.email || "—");
  const displayJoined = loading ? "Loading..." : (user?.joinedDate || "—");
  const status = loading ? "LOADING" : (user?.status || "—");

  const statusClass =
    status === "ACTIVE" ? "status-active"
    : status === "LOADING" ? "status-active"
    : "status-inactive";

  return (
    <>
      <style>{`
        .profile-page {
          min-height: 100vh;
          width: 100%;
          background: #020617; 
          padding: 48px 64px;
          color: #ffffff;
          box-sizing: border-box;
          font-family: 'Inter', sans-serif;
        }

        /* HEADER */
        .profile-header {
          margin-bottom: 40px;
        }

        .profile-header h3 {
          font-size: 32px;
          font-weight: 700;
          margin: 0;
        }

        /* TAB NAVIGATION - Simple horizontal options */
        .profile-tabs {
          display: flex;
          gap: 30px;
          margin-bottom: 32px;
          border-bottom: 1px solid rgba(255,255,255,0.1);
          padding-bottom: 10px;
        }

        .tab-item {
          cursor: pointer;
          color: #94a3b8;
          font-weight: 500;
          padding-bottom: 10px;
          position: relative;
          transition: all 0.2s;
        }

        .tab-item.active {
          color: #38bdf8;
        }

        .tab-item.active::after {
          content: '';
          position: absolute;
          bottom: -11px;
          left: 0;
          width: 100%;
          height: 2px;
          background: #38bdf8;
        }

        /* CONTENT CONTAINER */
        .profile-container {
          width: 100%;
          max-width: 900px;
        }

        .section-title {
          font-size: 24px;
          font-weight: 600;
          margin-bottom: 24px;
          display: flex;
          align-items: center;
          gap: 12px;
        }

        /* BOX TYPE ROWS - Matching Screenshot 2 */
        .info-bar {
          background: #1e293b;
          padding: 22px 32px;
          border-radius: 12px;
          display: flex;
          align-items: center;
          margin-bottom: 14px;
          width: 100%;
        }

        .info-label {
          flex: 0 0 220px;
          color: #94a3b8;
          font-size: 16px;
        }

        .info-value {
          color: #ffffff;
          font-size: 18px;
        }

        /* INPUT STYLING */
        .input-field {
          background: #0f172a;
          border: 1px solid rgba(255,255,255,0.1);
          padding: 12px 16px;
          border-radius: 8px;
          color: white;
          width: 320px;
          outline: none;
        }
        
        .input-field:focus {
          border-color: #38bdf8;
        }

        /* BUTTONS */
        .btn {
          padding: 12px 28px;
          border-radius: 8px;
          font-weight: 600;
          cursor: pointer;
          border: none;
          transition: opacity 0.2s;
        }

        .btn-primary { background: #38bdf8; color: #020617; }
        .btn-danger { background: #ef4444; color: white; }
        .btn-outline { background: transparent; border: 1px solid #ef4444; color: #ef4444; }

        .status-active { color: #4ade80; font-weight: 600; }
        .status-inactive { color: #f87171; font-weight: 600; }

        .error-banner {
          background: rgba(239, 68, 68, 0.12);
          border: 1px solid rgba(239, 68, 68, 0.25);
          color: #fecaca;
          padding: 12px 16px;
          border-radius: 10px;
          margin-bottom: 18px;
        }
      `}</style>

      <div className="profile-page">
        <div className="profile-header">
          <h3>Account Settings</h3>
        </div>

        {/* OPTIONS BAR */}
        <div className="profile-tabs">
          <div
            className={`tab-item ${activeTab === 'info' ? 'active' : ''}`}
            onClick={() => setActiveTab('info')}
          >
            Profile Info
          </div>
          <div
            className={`tab-item ${activeTab === 'password' ? 'active' : ''}`}
            onClick={() => setActiveTab('password')}
          >
            Change Password
          </div>
          <div
            className={`tab-item ${activeTab === 'danger' ? 'active' : ''}`}
            onClick={() => setActiveTab('danger')}
          >
            Danger Zone
          </div>
        </div>

        <div className="profile-container">
          {error && <div className="error-banner">{error}</div>}

          {/* PROFILE INFO SECTION */}
          {activeTab === 'info' && (
            <>
              <div className="section-title">
                <span style={{color: '#a855f7'}}>👤</span> Profile Information
              </div>

              <div className="info-bar">
                <div className="info-label">Full Name</div>
                <div className="info-value">{displayName}</div>
              </div>

              <div className="info-bar">
                <div className="info-label">Email Address</div>
                <div className="info-value">{displayEmail}</div>
              </div>

              <div className="info-bar">
                <div className="info-label">Account Created</div>
                <div className="info-value">{displayJoined}</div>
              </div>

              <div className="info-bar">
                <div className="info-label">Account Status</div>
                <div className={`info-value ${statusClass}`}>{status}</div>
              </div>

              <button
                className="btn btn-outline"
                style={{marginTop: '24px'}}
                onClick={handleLogout}
              >
                Logout
              </button>
            </>
          )}

          {/* CHANGE PASSWORD SECTION */}
          {activeTab === 'password' && (
            <>
              <div className="section-title"><span style={{color: '#38bdf8'}}>🔒</span> Update Password</div>
              
              <div className="info-bar">
                <div className="info-label">Current Password</div>
                <input type="password" className="input-field" placeholder="Enter current password" />
              </div>

              <div className="info-bar">
                <div className="info-label">New Password</div>
                <input type="password" className="input-field" placeholder="Enter new password" />
              </div>

              <div className="info-bar">
                <div className="info-label">Confirm New Password</div>
                <input type="password" className="input-field" placeholder="Confirm new password" />
              </div>

              <button className="btn btn-primary" style={{marginTop: '12px'}}>Save Changes</button>
            </>
          )}

          {/* DANGER ZONE SECTION */}
          {activeTab === 'danger' && (
            <>
              <div className="section-title"><span style={{color: '#ef4444'}}>⚠️</span> Danger Zone</div>
              <div className="info-bar" style={{border: '1px solid rgba(239, 68, 68, 0.2)'}}>
                <div className="info-label" style={{color: '#ef4444'}}>Delete Account</div>
                <div className="info-value" style={{fontSize: '14px', color: '#94a3b8', marginRight: '30px', flex: 1}}>
                  Permanently delete your account and all associated scan data. This action cannot be undone.
                </div>
                <button className="btn btn-danger">Delete Now</button>
              </div>
            </>
          )}
        </div>
      </div>
    </>
  );
};

export default ProfilePage;
