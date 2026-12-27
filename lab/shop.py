"""A small shop that is weak on purpose. For the lab only, never for a real network.

FIXED=1 turns on the repair of every weakness, to check that the advice works.
"""

import ipaddress
import os
import sqlite3
import subprocess
from collections import Counter
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel

FIXED = os.getenv("FIXED") == "1"
FILES = Path("/shop/files")
app = FastAPI()
db = sqlite3.connect(":memory:", check_same_thread=False)
db.executescript("""
CREATE TABLE products (name TEXT, price INTEGER);
CREATE TABLE customers (name TEXT, email TEXT);
INSERT INTO products VALUES ('Lamp', 30), ('Chair', 80), ('Desk', 210);
INSERT INTO customers VALUES ('Maria', 'maria@shop.example'), ('Tom', 'tom@shop.example');
""")
PASSWORDS = {"maria": "sunshine7", "tom": "a-long-password-nobody-guesses"}
SESSIONS = {"session-maria": "maria"}
failures: Counter[str] = Counter()


class Login(BaseModel):
    user: str
    password: str


@app.get("/")
@app.get("/about")
def page() -> str:
    return "Welcome to the shop."


@app.post("/login")
def login(form: Login, request: Request, x_real_ip: str = Header("")) -> dict[str, str]:
    visitor = x_real_ip or (request.client.host if request.client else "")
    if FIXED and failures[visitor] >= 5:
        raise HTTPException(429, "Too many attempts. Try again later.")
    if PASSWORDS.get(form.user) != form.password:
        failures[visitor] += 1
        raise HTTPException(401, "Wrong name or password.")
    return {"session": f"session-{form.user}"}


@app.get("/api/products")
def products(search: str = "") -> list[tuple[str, int]]:
    if FIXED:
        return db.execute(
            "SELECT name, price FROM products WHERE name LIKE ?", (f"%{search}%",)
        ).fetchall()
    return db.execute(f"SELECT name, price FROM products WHERE name LIKE '%{search}%'").fetchall()


@app.get("/files")
def files(name: str) -> str:
    path = FILES / name
    if FIXED and not path.resolve().is_relative_to(FILES):
        raise HTTPException(404, "No such file.")
    if not path.is_file():
        raise HTTPException(404, "No such file.")
    return path.read_text()


@app.get("/tools/ping")
def ping(host: str) -> str:
    if FIXED:
        try:
            command = ["echo", "ping", str(ipaddress.ip_address(host))]
        except ValueError:
            raise HTTPException(400, "Not an address.") from None
        return subprocess.run(command, capture_output=True, text=True).stdout
    return subprocess.run(f"echo ping {host}", shell=True, capture_output=True, text=True).stdout


@app.get("/api/orders/{number}")
def order(number: int, authorization: str = Header("")) -> dict[str, object]:
    owner = "maria" if number % 7 == 0 else "tom"
    if FIXED and SESSIONS.get(authorization.removeprefix("Bearer ")) != owner:
        raise HTTPException(404, "No such order.")
    if not 1000 <= number < 1200:
        raise HTTPException(404, "No such order.")
    return {"number": number, "customer": owner, "address": "1 Example Street"}
