import React, { useState } from "react";

const API_BASE = "http://127.0.0.1:5000";

function FloatingChatbot() {
  const [open, setOpen] = useState(false);
  const [message, setMessage] = useState("");
  const [sending, setSending] = useState(false);
  const [chat, setChat] = useState([
    {
      sender: "bot",
      text: "VSAWA Shield ready. Ask about scans & vulnerabilities.",
    },
  ]);

  const sendMessage = async () => {
    if (!message.trim() || sending) return;

    if (message.length > 200) {
      setChat((prev) => [
        ...prev,
        { sender: "bot", text: "Message too long (max 200 chars)" },
      ]);
      return;
    }

    const userMsg = { sender: "user", text: message };
    setChat((prev) => [...prev, userMsg]);
    const currentMsg = message;
    setMessage("");
    setSending(true);

    try {
      const token = localStorage.getItem("token");
      if (!token) throw new Error("Please sign in first.");

      const res = await fetch(`${API_BASE}/api/chat`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ message: currentMsg }),
      });

      const data = await res.json().catch(() => ({}));

      if (res.status === 429) {
        setChat((prev) => [
          ...prev,
          {
            sender: "bot",
            text: "Slow down! Wait 2 seconds before next message.",
          },
        ]);
      } else if (!res.ok) {
        setChat((prev) => [
          ...prev,
          { sender: "bot", text: data.error || "Request failed." },
        ]);
      } else {
        const botMsg = { sender: "bot", text: data.reply || "No response." };
        setChat((prev) => [...prev, botMsg]);
      }
    } catch (err) {
      console.error(err);
      setChat((prev) => [
        ...prev,
        { sender: "bot", text: "Connection failed." },
      ]);
    } finally {
      setSending(false);
    }
  };

  return (
    <>
      <style>{`
        .chatbot-wrapper {
          position: fixed;
          bottom: 30px;
          right: 30px;
          z-index: 9999;
          font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
        }

        /* The Square Toggle - Mixed Cyber Colors */
        .chat-toggle {
          width: 60px;
          height: 60px;
          background: linear-gradient(135deg, #00f2fe 0%, #4facfe 100%);
          border-radius: 14px; 
          display: flex;
          align-items: center;
          justify-content: center;
          cursor: pointer;
          transition: all 0.3s cubic-bezier(0.175, 0.885, 0.32, 1.275);
          box-shadow: 0 10px 20px rgba(0, 242, 254, 0.2);
        }

        /* Professional Glow on Hover */
        .chat-toggle:hover {
          transform: scale(1.05) translateY(-5px);
          box-shadow: 0 0 20px rgba(0, 242, 254, 0.6), 0 0 40px rgba(79, 172, 254, 0.3);
        }

        /* Custom Square Message Icon */
        .icon-msg {
          width: 22px;
          height: 18px;
          border: 2.5px solid #020617;
          border-radius: 4px;
          position: relative;
        }
        .icon-msg::after {
          content: '';
          position: absolute;
          bottom: -7px;
          left: 3px;
          border-left: 7px solid #020617;
          border-bottom: 7px solid transparent;
        }

        /* Chat Window - Premium Dark Theme */
        .chat-window {
          width: 370px;
          height: 520px;
          background: #0f172a;
          border-radius: 20px;
          margin-bottom: 15px;
          display: flex;
          flex-direction: column;
          overflow: hidden;
          border: 1px solid rgba(255, 255, 255, 0.1);
          box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6);
          animation: slideUp 0.3s ease-out;
        }

        @keyframes slideUp {
          from { opacity: 0; transform: translateY(30px); }
          to { opacity: 1; transform: translateY(0); }
        }

        .chat-header {
          background: linear-gradient(90deg, #1e293b, #0f172a);
          color: #00f2fe;
          padding: 16px 20px;
          font-weight: 700;
          display: flex;
          justify-content: space-between;
          align-items: center;
          border-bottom: 1px solid rgba(255, 255, 255, 0.05);
          font-size: 13px;
          letter-spacing: 1.2px;
          text-transform: uppercase;
        }

        .chat-body {
          flex: 1;
          padding: 20px;
          overflow-y: auto;
          background: #0f172a;
          display: flex;
          flex-direction: column;
          gap: 12px;
        }

        /* Message Bubbles */
        .msg-container {
          padding: 10px 14px;
          font-size: 14px;
          line-height: 1.5;
          max-width: 85%;
        }

        .user {
          align-self: flex-end;
          background: #00f2fe;
          color: #020617;
          border-radius: 15px 15px 2px 15px;
          font-weight: 500;
        }

        .bot {
          align-self: flex-start;
          background: rgba(255, 255, 255, 0.05);
          color: #e2e8f0;
          border-radius: 15px 15px 15px 2px;
          border: 1px solid rgba(255, 255, 255, 0.1);
        }

        .chat-footer {
          padding: 15px;
          background: #1e293b;
          display: flex;
          gap: 10px;
        }

        .chat-footer input {
          flex: 1;
          background: rgba(15, 23, 42, 0.8);
          border: 1px solid rgba(255, 255, 255, 0.1);
          padding: 10px 15px;
          border-radius: 8px;
          color: white;
          outline: none;
        }

        .send-btn {
          background: #00f2fe;
          border: none;
          width: 40px;
          border-radius: 8px;
          cursor: pointer;
          color: #020617;
          display: flex;
          align-items: center;
          justify-content: center;
          transition: background 0.2s;
        }

        .send-btn:hover {
          background: #4facfe;
        }

        .send-btn:disabled {
          opacity: 0.55;
          cursor: not-allowed;
        }
      `}</style>

      <div className="chatbot-wrapper">
        {open && (
          <div className="chat-window">
            <div className="chat-header">
              <span>VSAWA SHIELD AI</span>
              <span
                style={{ cursor: "pointer", fontSize: "18px" }}
                onClick={() => setOpen(false)}
              >
                ✕
              </span>
            </div>

            <div className="chat-body">
              {chat.map((msg, i) => (
                <div key={i} className={`msg-container ${msg.sender}`}>
                  {msg.text}
                </div>
              ))}
            </div>

            <div className="chat-footer">
              <input
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder={
                  sending ? "Thinking..." : "Type your security query..."
                }
                onKeyDown={(e) => e.key === "Enter" && sendMessage()}
                disabled={sending}
              />
              <button
                className="send-btn"
                onClick={sendMessage}
                disabled={sending}
              >
                <span
                  style={{
                    transform: "rotate(-45deg)",
                    display: "block",
                    marginBottom: "2px",
                  }}
                >
                  ➤
                </span>
              </button>
            </div>
          </div>
        )}

        <div className="chat-toggle" onClick={() => setOpen(!open)}>
          {open ? (
            <span
              style={{ color: "#020617", fontWeight: "bold", fontSize: "20px" }}
            >
              ✕
            </span>
          ) : (
            <div className="icon-msg"></div>
          )}
        </div>
      </div>
    </>
  );
}

export default FloatingChatbot;
