import React, { useEffect, useState } from "react";
import { Shield, Globe, Server, Zap, AlertCircle, ChevronRight } from "lucide-react";

const API_BASE = "http://127.0.0.1:5000";


const AuthPage = ({ setIsLoggedIn }) => {
  const [isSignUp, setIsSignUp] = useState(false);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [name, setName] = useState("");

  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  // Optional: keep user info in state (useful for debugging / future UI)
  const [user, setUser] = useState(null);

  // Restore session after refresh: if token exists, call /api/auth/me
  useEffect(() => {
    async function restoreSession() {
      const token = localStorage.getItem("token");
      if (!token) return;

      try {
        const res = await fetch(`${API_BASE}/api/auth/me`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${token}`,
          },
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || "Session expired");

        setUser(data);
        setIsLoggedIn(true);
      } catch {
        localStorage.removeItem("token");
        setUser(null);
        setIsLoggedIn(false);
      }
    }

    restoreSession();
  }, [setIsLoggedIn]);

  const handleAuth = async (e) => {
    e.preventDefault();
    setError("");

    // Basic frontend validation
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(email)) {
      setError("Invalid email address format.");
      return;
    }

    // Keep this aligned with backend rules if you changed them
    if (password.length < 12) {
      setError("Password must be at least 12 characters long.");
      return;
    }

    if (isSignUp) {
      if (!name.trim()) {
        setError("Please enter your full name.");
        return;
      }
      if (password !== confirmPassword) {
        setError("Passwords do not match.");
        return;
      }
    }

    setLoading(true);
    try {
      if (isSignUp) {
        // 1) Sign up
        const res = await fetch(`${API_BASE}/api/auth/signup`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            name: name.trim(),
            email: email.trim().toLowerCase(),
            password,
          }),
        });

        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.error || `Signup failed (HTTP ${res.status})`);
        }

        // After successful signup, switch to sign-in tab
        setIsSignUp(false);
        setPassword("");
        setConfirmPassword("");
        setError("Account created. Please sign in.");
        return;
      }

      // 2) Login
      const res = await fetch(`${API_BASE}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: email.trim().toLowerCase(),
          password,
        }),
      });

      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || `Login failed (HTTP ${res.status})`);
      }

      // 3) Store token (so refresh stays logged in)
      localStorage.setItem("token", data.access_token);

      // 4) Store user in state (optional, but useful)
      setUser(data.user);

      // 5) Tell parent "logged in"
      setIsLoggedIn(true);
    } catch (err) {
      setError(err.message || "Something went wrong.");
      localStorage.removeItem("token");
      setUser(null);
      setIsLoggedIn(false);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="auth-component-wrapper">
      {/* SCOPED CSS: Updated auth-card-box with blue shadow */}
      <style>{`
        .auth-component-wrapper {
          all: unset;
          display: block;
          min-height: 100vh;
          background-color: #0b1120 !important;
          font-family: 'Poppins', sans-serif;
          color: white;
        }

        .auth-container {
          max-width: 1200px;
          margin: 0 auto;
          padding: 0 20px;
        }

        .auth-nav {
          padding: 40px 0;
          display: flex;
          align-items: center;
          gap: 12px;
        }

        .auth-main-flex {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 50px;
          padding: 40px 0;
        }

        .auth-hero-section {
          flex: 1;
          display: block;
        }

        @media (max-width: 992px) {
          .auth-hero-section { display: none; }
          .auth-main-flex { justify-content: center; }
        }

        .auth-card-box {
          background: white;
          border-radius: 24px;
          color: #1e293b;
          padding: 40px;
          width: 100%;
          max-width: 450px;
          /* UPDATED #0ea5e9 BLUE SHADOW */
          box-shadow: 0 10px 40px -10px rgba(53, 174, 229, 0.5), 
                      0 0 20px 0px rgba(14, 165, 233, 0.2); }

        .auth-tab-switcher {
          background: #f1f5f9;
          padding: 6px;
          border-radius: 12px;
          display: flex;
          margin-bottom: 30px;
        }

        .auth-tab-btn {
          flex: 1;
          border: none;
          padding: 12px;
          border-radius: 8px;
          font-weight: 600;
          background: transparent;
          color: #64748b;
          cursor: pointer;
        }

        .auth-tab-btn.active {
          background: white;
          color: #0ea5e9;
          box-shadow: 0 4px 6px rgba(0,0,0,0.1);
        }

        .auth-input-group { margin-bottom: 20px; }
        .auth-input-group label {
          display: block;
          font-size: 14px;
          font-weight: 600;
          margin-bottom: 8px;
          color: #475569;
        }

        .auth-input-group input {
          width: 100%;
          padding: 12px 16px;
          border-radius: 10px;
          border: 1px solid #e2e8f0;
          background: #f8fafc;
          box-sizing: border-box;
        }

        .auth-submit-btn {
          width: 100%;
          background: #0ea5e9;
          color: white;
          border: none;
          padding: 15px;
          border-radius: 12px;
          font-weight: 700;
          cursor: pointer;
          display: flex;
          align-items: center;
          justify-content: center;
          gap: 10px;
          margin-top: 10px;
          opacity: 1;
        }

        .auth-submit-btn:disabled {
          opacity: 0.7;
          cursor: not-allowed;
        }

        .auth-error-box {
          background: #fff1f2;
          color: #e11d48;
          padding: 12px;
          border-radius: 10px;
          font-size: 13px;
          margin-bottom: 20px;
          border: 1px solid #ffe4e6;
          text-align: center;
        }

        .auth-footer-grid {
          background: #0f172a;
          padding: 1.5rem 0;
          border-top: 1px solid rgba(255,255,255,0.1);
          margin-top: 100px;
        }

        .footer-simplified {
          display: flex;
          flex-wrap: wrap;
          justify-content: space-between;
          align-items: center;
          padding: 1rem 0;
        }

        .footer-copyright {
          color: #94a3b8 !important;
          margin: 0;
          font-size: 0.9rem;
        }

        .footer-logo {
          display: flex;
          align-items: center;
          justify-content: center;
          text-decoration: none;
          color: white;
          margin: 0 1rem;
        }

        .footer-nav {
          display: flex;
          list-style: none;
          margin: 0;
          padding: 0;
          align-items: center;
        }

        .footer-nav-item {
          margin-left: 1.5rem;
        }

        .footer-nav-link {
          color: #94a3b8 !important;
          text-decoration: none;
          font-size: 0.9rem;
          transition: color 0.3s;
        }

        .footer-nav-link:hover {
          color: #0ea5e9 !important;
        }

        @media (max-width: 768px) {
          .footer-simplified {
            flex-direction: column;
            text-align: center;
            gap: 1rem;
          }
          
          .footer-logo {
            margin: 0.5rem 0;
          }
          
          .footer-nav {
            flex-wrap: wrap;
            justify-content: center;
            gap: 0.75rem;
          }
          
          .footer-nav-item {
            margin: 0 0.75rem;
          }
        }

        @media (max-width: 768px) {
          .footer-columns { grid-template-columns: 1fr 1fr; }
        }
      `}</style>

      <div className="auth-container">
        <nav className="auth-nav">
          <Shield size={32} color="#0ea5e9" />
          <h2 style={{ margin: 0, fontWeight: 800 }}>VSAWA</h2>
        </nav>

        <div className="auth-main-flex">
          <div className="auth-hero-section">
            <h1 style={{ fontSize: "3.5rem", fontWeight: 800, lineHeight: 1.2 }}>
              Trusted vulnerability scans <br />
              <span style={{ color: "#0ea5e9" }}>without the hassle.</span>
            </h1>
            <p
              style={{
                color: "#94a3b8",
                fontSize: "1.2rem",
                marginTop: "20px",
                maxWidth: "500px",
              }}
            >
              Enterprise-grade security scanning for modern web applications.
            </p>

            <div
              style={{
                display: "grid",
                gridTemplateColumns: "1fr 1fr",
                gap: "30px",
                marginTop: "50px",
              }}
            >
              <div style={{ display: "flex", gap: "15px" }}>
                <Globe color="#0ea5e9" />
                <span style={{ fontWeight: 500 }}>Web Scanning</span>
              </div>
              <div style={{ display: "flex", gap: "15px" }}>
                <Server color="#0ea5e9" />
                <span style={{ fontWeight: 500 }}>Server Analysis</span>
              </div>
              <div style={{ display: "flex", gap: "15px" }}>
                <Zap color="#0ea5e9" />
                <span style={{ fontWeight: 500 }}>APK Files</span>
              </div>
              <div style={{ display: "flex", gap: "15px" }}>
                <AlertCircle color="#0ea5e9" />
                <span style={{ fontWeight: 500 }}>Compliance</span>
              </div>
            </div>
          </div>

          <div className="auth-card-box">
            <div className="auth-tab-switcher">
              <button
                type="button"
                className={`auth-tab-btn ${!isSignUp ? "active" : ""}`}
                onClick={() => {
                  setIsSignUp(false);
                  setError("");
                }}
              >
                Sign In
              </button>
              <button
                type="button"
                className={`auth-tab-btn ${isSignUp ? "active" : ""}`}
                onClick={() => {
                  setIsSignUp(true);
                  setError("");
                }}
              >
                Sign Up
              </button>
            </div>

            <h3 style={{ margin: "0 0 10px 0", fontWeight: 700 }}>
              {isSignUp ? "Create Account" : "Welcome Back"}
            </h3>
            <p style={{ color: "#64748b", fontSize: "14px", marginBottom: "25px" }}>
              Access the vulnerability dashboard.
            </p>

            {error && <div className="auth-error-box">{error}</div>}

            <form onSubmit={handleAuth}>
              {isSignUp && (
                <div className="auth-input-group">
                  <label>Full Name</label>
                  <input
                    type="text"
                    placeholder="Harry Potter"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
              )}

              <div className="auth-input-group">
                <label>Email Address</label>
                <input
                  type="email"
                  placeholder="email@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>

              <div className="auth-input-group">
                <label>Password</label>
                <input
                  type="password"
                  placeholder="Min. 12 characters"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
              </div>

              {isSignUp && (
                <div className="auth-input-group">
                  <label>Confirm Password</label>
                  <input
                    type="password"
                    placeholder="Repeat password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </div>
              )}

              <button type="submit" className="auth-submit-btn" disabled={loading}>
                {loading ? "Please wait..." : isSignUp ? "Get Started" : "Sign In"}{" "}
                <ChevronRight size={20} />
              </button>
            </form>

            {/* Optional small debug display */}
            {/* {user && <pre style={{ marginTop: 16, fontSize: 12 }}>{JSON.stringify(user, null, 2)}</pre>} */}
          </div>
        </div>
      </div>

      <footer className="auth-footer-grid">
        <div className="auth-container">
          <div className="footer-simplified">
            <p className="footer-copyright">© 2026 VulnScan Security, Inc</p>

            <a href="/" className="footer-logo">
              <Shield size={32} color="#0ea5e9" />
              <span style={{ fontWeight: 700, fontSize: "1.2rem", marginLeft: "10px" }}>
                VSAWA
              </span>
            </a>

            <ul className="footer-nav">
              <li className="footer-nav-item">
                <a href="#" className="footer-nav-link">
                  About Us
                </a>
              </li>
              <li className="footer-nav-item">
                <a href="#" className="footer-nav-link">
                  Terms
                </a>
              </li>
              <li className="footer-nav-item">
                <a href="#" className="footer-nav-link">
                  Help
                </a>
              </li>
              <li className="footer-nav-item">
                <a href="#" className="footer-nav-link">
                  Contact Us
                </a>
              </li>
            </ul>
          </div>
        </div>
      </footer>
    </div>
  );
};

export default AuthPage;
