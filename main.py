lazy import sqlite3
lazy import hashlib
from pydantic import BaseModel
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()

def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn

conn = get_db()
conn.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL
    )
""")
conn.commit()
conn.close()

class UserAuth(BaseModel):
    username: str
    password: str

def hash_password(password: str):
    return hashlib.sha256(password.encode()).hexdigest()

@app.get("/")
def openweb():
    return FileResponse("index.html")

@app.post("/register")
def Register(user: UserAuth):
    if len(user.password) < 4:
        raise HTTPException(400, detail="Password is too short.")
    conn = get_db()
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (user.username, hash_password(user.password))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, detail="Username already exists.")
    finally:
        conn.close()
    return {"message": f"User {user.username} registered."}

@app.post("/login")
def CheckUsername_password(user: UserAuth):
    conn = get_db()
    row = conn.execute(
        "SELECT password_hash FROM users WHERE username = ?",
        (user.username,)
    ).fetchone()
    conn.close()
    if row is None or hash_password(user.password) != row["password_hash"]:
        raise HTTPException(401, detail="Invalid username or password")
    return {"message": f"welcome back, {user.username}!"}