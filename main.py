lazy import json
lazy import hashlib
from pydantic import BaseModel
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

app = FastAPI()

class UserAuth(BaseModel):
    username: str
    password: str

def hash_password(password: str):
    return hashlib.sha256(password.encode()).hexdigest()

def load_users():
    try:
        with open("users.json", "r", encoding="utf-8") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        return {}

def save_users(data):
    with open("users.json", "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)

users = load_users()

@app.get("/")
def openweb():
    return FileResponse("index.html")

@app.post("/register")
def Register(user: UserAuth):
    if user.username in users:
        raise HTTPException(400, detail="Username already exists.")
    if len(user.password) < 4:
        raise HTTPException(400, detail="Password is too short.")
    users[user.username] = hash_password(user.password)
    save_users(users)
    return {"message": f"User {user.username} registered."}

@app.post("/login")
def CheckUsername_password(user: UserAuth):
    if user.username not in users or hash_password(user.password) != users[user.username]:
        raise HTTPException(401, detail="Invalid username or password")
    return {"message": f"welcome back, {user.username}!"}