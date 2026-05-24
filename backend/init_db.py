# from db import get_conn

# def init_db():
#     with open("schema.sql", "r", encoding="utf-8") as f:
#         schema = f.read()
#     conn = get_conn()
#     conn.executescript(schema)
#     conn.commit()
#     conn.close()

# if __name__ == "__main__":
#     init_db()
#     print("DB initialized.")

import datetime
from pathlib import Path
from db import get_conn

def now_iso():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

def init_db():
    schema_path = Path(__file__).with_name("schema.sql")
    with open(schema_path, "r", encoding="utf-8") as f:
        schema = f.read()

    conn = get_conn()
    conn.executescript(schema)

    # demo user
    conn.execute("""
      INSERT OR IGNORE INTO users(user_id, name, email, password_hash, status, created_at)
      VALUES(1, 'Demo User', 'demo@vsawa.local', 'dev', 'ACTIVE', ?)
    """, (now_iso(),))

    conn.commit()
    conn.close()

if __name__ == "__main__":
    init_db()
    print("DB initialized + demo user inserted.")
