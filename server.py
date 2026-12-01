#!/usr/bin/env python3
"""
OFFICE INVENTORY TRACKER - one file, Python only, NO installs needed.
Run:   python server.py        (on Windows you can also use:  py server.py)
Open:  http://localhost:3000
Data is saved in the file inventory.db (same folder). Copy it to make a backup.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------- Settings ----------
PORT = int(os.environ.get("PORT", "3000"))
HOST = os.environ.get("HOST", "127.0.0.1")          # 127.0.0.1 = only this computer
HERE = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.environ.get("DB_FILE", os.path.join(HERE, "inventory.db"))
IDLE_SEC = 30 * 60            # sign out after 30 minutes of no activity
ABS_SEC = 8 * 60 * 60         # sign out after 8 hours in any case
MAX_FAILS = 5                 # wrong passwords before lock
LOCK_SEC = 15 * 60            # lock time
PBKDF_ROUNDS = 200000

CATS = ["Stationery", "Toner", "Pantry", "Cleaning", "Other"]
UNITS = ["pcs", "box", "ream", "bottle"]
ROLES = ["Admin", "StoreManager", "Employee", "Supplier"]
AM = ("Admin", "StoreManager")
PAGES = {
    "Admin": "Dashboard, Items, Stock In, Issue Item, Requests, Supplier Orders, Reorder List, Reports, Messages, Users",
    "StoreManager": "Dashboard, Items, Stock In, Issue Item, Requests, Supplier Orders, Reorder List, Reports, Messages",
    "Employee": "Requests, Messages",
    "Supplier": "Supplier Orders, Messages",
}

# ---------- Database ----------
conn = sqlite3.connect(DB_FILE, check_same_thread=False)
conn.row_factory = sqlite3.Row
conn.execute("PRAGMA foreign_keys = ON")
conn.executescript("""
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL, supplier TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL, salt TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1, created TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE COLLATE NOCASE,
  category TEXT NOT NULL, unit TEXT NOT NULL, qty INTEGER NOT NULL CHECK(qty >= 0), min_level INTEGER NOT NULL,
  active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS stock_in(id INTEGER PRIMARY KEY AUTOINCREMENT, dt TEXT NOT NULL,
  item_id INTEGER NOT NULL REFERENCES items(id), qty INTEGER NOT NULL, cost REAL NOT NULL, supplier TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS stock_out(id INTEGER PRIMARY KEY AUTOINCREMENT, dt TEXT NOT NULL,
  item_id INTEGER NOT NULL REFERENCES items(id), qty INTEGER NOT NULL, issued_to TEXT NOT NULL, department TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY AUTOINCREMENT, dt TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id), item_id INTEGER NOT NULL REFERENCES items(id),
  qty INTEGER NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY AUTOINCREMENT, dt TEXT NOT NULL,
  item_id INTEGER NOT NULL REFERENCES items(id), qty INTEGER NOT NULL, supplier TEXT NOT NULL,
  price REAL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS log(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, usr TEXT NOT NULL, action TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, dt TEXT NOT NULL,
  from_email TEXT NOT NULL, from_name TEXT NOT NULL, from_role TEXT NOT NULL,
  to_email TEXT NOT NULL, to_name TEXT NOT NULL, to_role TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '', body TEXT NOT NULL, read_at TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created REAL NOT NULL, last_seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS lockout(k TEXT PRIMARY KEY, fails INTEGER NOT NULL, until REAL NOT NULL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
""")
conn.commit()
LOCK = threading.RLock()   # one request at a time touches the database


def q(sql, *args):
    return conn.execute(sql, args).fetchall()


def q1(sql, *args):
    return conn.execute(sql, args).fetchone()


def ex(sql, *args):
    return conn.execute(sql, args)


# ---------- Small helpers ----------
class ApiError(Exception):
    def __init__(self, message, status=400, extra=None):
        super().__init__(message)
        self.message, self.status, self.extra = message, status, extra or {}


def fail(message, status=400):
    raise ApiError(message, status)


def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(user, action):
    ex("INSERT INTO log(at, usr, action) VALUES(?,?,?)", now_str(), user, str(action)[:200])


def fmt_id(prefix, n):
    return "%s-%03d" % (prefix, n)


def parse_id(value, prefix):
    m = re.fullmatch(prefix + r"-(\d{1,9})", str(value if value is not None else ""))
    if not m:
        fail("Invalid ID")
    return int(m.group(1))


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


# ---------- Passwords ----------
def hash_pw(password, salt_hex):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), PBKDF_ROUNDS).hex()


def set_pw(user_id, password):
    salt = secrets.token_hex(16)
    ex("UPDATE users SET hash=?, salt=? WHERE id=?", hash_pw(password, salt), salt, user_id)


def check_hash(password, user):
    return hmac.compare_digest(hash_pw(password, user["salt"]), user["hash"])


def check_pw(p):
    if len(p) < 10 or len(p) > 128 or not re.search(r"[a-z]", p) or not re.search(r"[A-Z]", p) or not re.search(r"[0-9]", p):
        fail("Password needs 10+ characters with upper case, lower case and a number")


# ---------- Validation ----------
NAME_RE = re.compile(r"^[^\W_][\w .,&()/'\-]{0,59}$")
EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$")


def v_name(v, label):
    v = str(v if v is not None else "").strip()
    if not NAME_RE.match(v):
        fail(label + " is invalid (letters, numbers and . , & ( ) / - only)")
    return v


def v_email(v):
    v = str(v if v is not None else "").strip().lower()
    if len(v) > 254 or not EMAIL_RE.match(v):
        fail("Email is invalid")
    return v


def v_int(v, label, lo, hi):
    if v is None or v == "":
        fail(label + " is required")
    try:
        f = float(v)
        n = int(f)
    except (TypeError, ValueError, OverflowError):
        fail(label + " must be a whole number")
    if n != f or n < lo or n > hi:
        fail("%s must be a whole number from %d to %d" % (label, lo, hi))
    return n


def v_num(v, label, lo, hi):
    if v is None or v == "":
        fail(label + " is required")
    try:
        n = float(v)
    except (TypeError, ValueError):
        fail(label + " must be a number")
    if n != n or n < lo or n > hi:
        fail("%s must be between %s and %s" % (label, lo, hi))
    return round(n, 2)


def v_pick(v, options, label):
    if v not in options:
        fail(label + " is invalid")
    return v


# ---------- Rate limit ----------
HITS = {}


def limit(key, maximum, seconds):
    n = time.time()
    if len(HITS) > 5000:
        for k in [k for k, v in HITS.items() if v[1] < n]:
            del HITS[k]
    h = HITS.get(key)
    if not h or h[1] < n:
        h = [0, n + seconds]
        HITS[key] = h
    h[0] += 1
    if h[0] > maximum:
        fail("Too many requests. Try again later.", 429)


# ---------- Business helpers ----------
def get_item(item_id):
    it = q1("SELECT * FROM items WHERE id=? AND active=1", item_id)
    if not it:
        fail("Item not found")
    return it


def find_user(email):
    u = q1("SELECT * FROM users WHERE email=?", email)
    if not u:
        fail("User not found")
    return u


def my_order(u, order_id):
    o = q1("SELECT * FROM orders WHERE id=? AND supplier=?", parse_id(order_id, "ORD"), u["supplier"])
    if not o:
        fail("Order not found")   # same message when it belongs to another vendor
    return o


def pub(u):
    return {"name": u["name"], "email": u["email"], "role": u["role"], "supplier": u["supplier"]}


# ---------- Actions for signed-in users ----------
H = {}


def action(*roles):
    def deco(fn):
        H[fn.__name__] = (roles, fn)
        return fn
    return deco


@action(*ROLES)
def change_password(u, p, c):
    old, new = str(p.get("oldPw", "")), str(p.get("newPw", ""))
    if not check_hash(old, u):
        fail("Current password is wrong")
    check_pw(new)
    if new == old:
        fail("New password must be different")
    set_pw(u["id"], new)
    ex("DELETE FROM sessions WHERE user_id=? AND token_hash<>?", u["id"], c["th"] or "")
    log(u["email"], "Password changed")
    return True


@action(*AM)
def dashboard(u, p, c):
    one = lambda sql: q1(sql)[0]
    return {
        "totalItems": one("SELECT COUNT(*) FROM items WHERE active=1"),
        "low": one("SELECT COUNT(*) FROM items WHERE active=1 AND qty<=min_level"),
        "pending": one("SELECT COUNT(*) FROM requests WHERE status='Pending'"),
        "issued": one("SELECT COALESCE(SUM(qty),0) FROM stock_out"),
        "openOrders": one("SELECT COUNT(*) FROM orders WHERE status<>'Received'"),
        "recent": [{"Time": r["at"], "User": r["usr"], "Action": r["action"]}
                   for r in q("SELECT * FROM log ORDER BY id DESC LIMIT 8")],
    }


@action(*AM)
def list_items(u, p, c):
    return [{"ItemID": fmt_id("ITM", r["id"]), "Name": r["name"], "Category": r["category"], "Unit": r["unit"],
             "Quantity": r["qty"], "MinLevel": r["min_level"],
             "Status": "Low stock" if r["qty"] <= r["min_level"] else "OK"}
            for r in q("SELECT * FROM items WHERE active=1 ORDER BY id")]


@action(*AM)
def add_item(u, p, c):
    name = v_name(p.get("name"), "Name")
    cat = v_pick(p.get("category"), CATS, "Category")
    unit = v_pick(p.get("unit"), UNITS, "Unit")
    qty = v_int(p.get("qty"), "Opening quantity", 0, 1000000)
    mn = v_int(p.get("min"), "Minimum level", 0, 1000000)
    if q1("SELECT 1 FROM items WHERE name=?", name):
        fail("This item already exists")
    item_id = ex("INSERT INTO items(name,category,unit,qty,min_level) VALUES(?,?,?,?,?)", name, cat, unit, qty, mn).lastrowid
    if qty > 0:
        ex("INSERT INTO stock_in(dt,item_id,qty,cost,supplier) VALUES(?,?,?,?,?)", now_str(), item_id, qty, 0, "Opening stock")
    log(u["email"], "Item added " + fmt_id("ITM", item_id))
    return fmt_id("ITM", item_id)


@action(*AM)
def stock_in(u, p, c):
    item_id = parse_id(p.get("itemId"), "ITM")
    qty = v_int(p.get("qty"), "Quantity", 1, 1000000)
    cost = v_num(p.get("cost"), "Unit cost", 0, 10000000)
    supplier = v_name(p.get("supplier"), "Supplier")
    get_item(item_id)
    ex("UPDATE items SET qty=qty+? WHERE id=?", qty, item_id)
    ex("INSERT INTO stock_in(dt,item_id,qty,cost,supplier) VALUES(?,?,?,?,?)", now_str(), item_id, qty, cost, supplier)
    log(u["email"], "Stock in %s x%d" % (fmt_id("ITM", item_id), qty))
    return True


@action(*AM)
def issue(u, p, c):
    item_id = parse_id(p.get("itemId"), "ITM")
    qty = v_int(p.get("qty"), "Quantity", 1, 1000000)
    to = v_name(p.get("issuedTo"), "Person name")
    dep = v_name(p.get("department"), "Department")
    it = get_item(item_id)
    if qty > it["qty"]:
        fail("Not enough stock. Available: %d" % it["qty"])
    ex("UPDATE items SET qty=qty-? WHERE id=?", qty, item_id)
    ex("INSERT INTO stock_out(dt,item_id,qty,issued_to,department) VALUES(?,?,?,?,?)", now_str(), item_id, qty, to, dep)
    log(u["email"], "Issued %s x%d to %s" % (fmt_id("ITM", item_id), qty, to))
    return True


@action("Employee")
def item_choices(u, p, c):
    return [{"ItemID": fmt_id("ITM", r["id"]), "Name": r["name"], "Unit": r["unit"]}
            for r in q("SELECT id,name,unit FROM items WHERE active=1 ORDER BY id")]


@action("Employee")
def submit_request(u, p, c):
    item_id = parse_id(p.get("itemId"), "ITM")
    qty = v_int(p.get("qty"), "Quantity", 1, 1000)
    get_item(item_id)
    rid = ex("INSERT INTO requests(dt,user_id,item_id,qty,status) VALUES(?,?,?,?,'Pending')", now_str(), u["id"], item_id, qty).lastrowid
    log(u["email"], "Request " + fmt_id("REQ", rid))
    return fmt_id("REQ", rid)


@action("Employee")
def my_requests(u, p, c):
    return [{"RequestID": fmt_id("REQ", r["id"]), "Date": r["dt"], "Item": r["iname"], "Quantity": r["qty"], "Status": r["status"]}
            for r in q("SELECT r.*, i.name AS iname FROM requests r JOIN items i ON i.id=r.item_id WHERE r.user_id=? ORDER BY r.id DESC", u["id"])]


@action(*AM)
def list_requests(u, p, c):
    return [{"RequestID": fmt_id("REQ", r["id"]), "Date": r["dt"], "Employee": r["uname"], "Item": r["iname"],
             "Quantity": r["qty"], "Status": r["status"]}
            for r in q("SELECT r.*, i.name AS iname, x.name AS uname FROM requests r JOIN items i ON i.id=r.item_id "
                       "JOIN users x ON x.id=r.user_id ORDER BY r.id DESC LIMIT 200")]


@action(*AM)
def decide_request(u, p, c):
    rid = parse_id(p.get("requestId"), "REQ")
    decision = v_pick(p.get("decision"), ["approve", "reject"], "Decision")
    r = q1("SELECT r.*, x.name AS uname FROM requests r JOIN users x ON x.id=r.user_id WHERE r.id=?", rid)
    if not r:
        fail("Request not found")
    if r["status"] != "Pending":
        fail("This request is already " + r["status"])
    if decision == "reject":
        ex("UPDATE requests SET status='Rejected' WHERE id=?", rid)
        log(u["email"], "Request rejected " + fmt_id("REQ", rid))
        return True
    it = get_item(r["item_id"])
    if r["qty"] > it["qty"]:
        fail("Not enough stock. Available: %d" % it["qty"])
    ex("UPDATE items SET qty=qty-? WHERE id=?", r["qty"], it["id"])
    ex("INSERT INTO stock_out(dt,item_id,qty,issued_to,department) VALUES(?,?,?,?,?)",
       now_str(), it["id"], r["qty"], r["uname"], "Employee request")
    ex("UPDATE requests SET status='Issued' WHERE id=?", rid)
    log(u["email"], "Request approved " + fmt_id("REQ", rid))
    return True


@action(*AM)
def list_suppliers(u, p, c):
    return [r[0] for r in q("SELECT DISTINCT supplier FROM users WHERE role='Supplier' AND active=1 AND supplier<>'' ORDER BY supplier")]


@action(*AM)
def place_order(u, p, c):
    item_id = parse_id(p.get("itemId"), "ITM")
    qty = v_int(p.get("qty"), "Quantity", 1, 1000000)
    supplier = v_name(p.get("supplier"), "Supplier")
    get_item(item_id)
    if not q1("SELECT 1 FROM users WHERE role='Supplier' AND active=1 AND supplier=?", supplier):
        fail("Unknown supplier")
    if q1("SELECT 1 FROM orders WHERE item_id=? AND status<>'Received'", item_id):
        fail("This item already has an open order")
    oid = ex("INSERT INTO orders(dt,item_id,qty,supplier,price,status) VALUES(?,?,?,?,NULL,'Placed')", now_str(), item_id, qty, supplier).lastrowid
    log(u["email"], "Order placed " + fmt_id("ORD", oid))
    return fmt_id("ORD", oid)


@action("Admin", "StoreManager", "Supplier")
def list_orders(u, p, c):
    sql = "SELECT o.*, i.name AS iname FROM orders o JOIN items i ON i.id=o.item_id"
    args = []
    if u["role"] == "Supplier":
        sql += " WHERE o.supplier=?"
        args.append(u["supplier"])
    rows = q(sql + " ORDER BY o.id DESC", *args)
    return [{"OrderID": fmt_id("ORD", o["id"]), "Date": o["dt"], "Item": o["iname"], "Quantity": o["qty"],
             "Supplier": o["supplier"], "UnitPrice": "" if o["price"] is None else o["price"], "Status": o["status"]} for o in rows]


@action("Supplier")
def set_price(u, p, c):
    o = my_order(u, p.get("orderId"))
    if o["status"] not in ("Placed", "Shipped"):
        fail("Price can no longer be changed")
    price = v_num(p.get("price"), "Price", 0.01, 10000000)
    ex("UPDATE orders SET price=? WHERE id=?", price, o["id"])
    log(u["email"], "Price updated %s = %s" % (fmt_id("ORD", o["id"]), price))
    return True


@action("Supplier")
def set_order_status(u, p, c):
    status = v_pick(p.get("status"), ["Shipped", "Delivered"], "Status")
    o = my_order(u, p.get("orderId"))
    if status == "Shipped":
        if o["status"] != "Placed":
            fail("Order must be Placed first")
        if not (o["price"] and o["price"] > 0):
            fail("Enter and save a price before marking Sent")
    elif o["status"] != "Shipped":
        fail("Order must be Sent first")
    ex("UPDATE orders SET status=? WHERE id=?", status, o["id"])
    log(u["email"], "Order %s %s" % (fmt_id("ORD", o["id"]), status))
    return True


@action(*AM)
def receive_order(u, p, c):
    oid = parse_id(p.get("orderId"), "ORD")
    o = q1("SELECT * FROM orders WHERE id=?", oid)
    if not o:
        fail("Order not found")
    if o["status"] != "Delivered":
        fail("Only Delivered orders can be received")
    get_item(o["item_id"])
    ex("UPDATE items SET qty=qty+? WHERE id=?", o["qty"], o["item_id"])
    ex("INSERT INTO stock_in(dt,item_id,qty,cost,supplier) VALUES(?,?,?,?,?)",
       now_str(), o["item_id"], o["qty"], o["price"] or 0, o["supplier"])
    ex("UPDATE orders SET status='Received' WHERE id=?", oid)
    log(u["email"], "Stock received " + fmt_id("ORD", oid))
    return True


@action(*AM)
def reorder_list(u, p, c):
    out = []
    for it in q("SELECT * FROM items WHERE active=1 ORDER BY id"):
        low = it["qty"] <= it["min_level"]
        o = q1("SELECT * FROM orders WHERE item_id=? ORDER BY id DESC LIMIT 1", it["id"])
        if not low and not o:
            continue
        act = ""
        if not o:
            st, act = "Not ordered", "Order"
        elif o["status"] == "Placed":
            st = "Ordered"
        elif o["status"] == "Shipped":
            st = "Sent by supplier"
        elif o["status"] == "Delivered":
            st, act = "Delivered, not yet in stock", "Receive"
        elif low:
            st, act = "Received, still low", "Order"
        else:
            st = "In stock"
        out.append({
            "ItemID": fmt_id("ITM", it["id"]), "Name": it["name"], "Quantity": it["qty"], "MinLevel": it["min_level"],
            "OrderID": fmt_id("ORD", o["id"]) if o else "", "OrderQty": o["qty"] if o else "",
            "Supplier": o["supplier"] if o else "", "UnitPrice": o["price"] if o and o["price"] is not None else "",
            "Status": st, "Action": act, "Suggested": max(1, it["min_level"] * 2 - it["qty"])})
    return out


@action(*AM)
def reports(u, p, c):
    spend = q1("SELECT COALESCE(SUM(qty*cost),0) FROM stock_in")[0]
    usage = [{"Item": r["name"], "Quantity": r["total"]} for r in q(
        "SELECT i.name, SUM(o.qty) AS total FROM stock_out o JOIN items i ON i.id=o.item_id GROUP BY o.item_id ORDER BY total DESC")]
    return {"spend": round(spend, 2), "issueCount": q1("SELECT COUNT(*) FROM stock_out")[0], "usage": usage}


@action(*AM)
def nl_search(u, p, c):
    query = str(p.get("query") or "").strip()
    if not query:
        fail("Please enter a question to search")
    ql = query.lower()
    now = datetime.now()
    ym = now.strftime("%Y-%m")
    today = now.strftime("%Y-%m-%d")
    first_of_month = now.replace(day=1)
    prev_month_end = first_of_month.toordinal() - 1
    last_ym = datetime.fromordinal(prev_month_end).strftime("%Y-%m")
    week_ago = datetime.fromordinal(now.toordinal() - 6).strftime("%Y-%m-%d")

    period_label, where_dt, args = "all time", "1=1", ()
    if re.search(r"today|aaj", ql):
        period_label, where_dt, args = "today (%s)" % today, "substr(dt,1,10)=?", (today,)
    elif re.search(r"last month|pichle mahine|pichlay mahine|guzishta", ql):
        period_label, where_dt, args = "last month (%s)" % last_ym, "substr(dt,1,7)=?", (last_ym,)
    elif re.search(r"this week|is hafte|is hafta|haftay", ql):
        period_label, where_dt, args = "this week", "substr(dt,1,10)>=?", (week_ago,)
    elif re.search(r"this month|is mahine|is maah|iss mahine|month|mahine", ql):
        period_label, where_dt, args = "this month (%s)" % ym, "substr(dt,1,7)=?", (ym,)

    if re.search(r"zyada|ziyada|most|top|popular|highest|max|sab se|sabse|used|usage|use hua|istamal|istemal", ql):
        rows = [
            {"Item": r["name"], "Category": r["category"], "UnitsIssued": r["total"], "Issues": r["cnt"]}
            for r in q(
                "SELECT i.name, i.category, SUM(o.qty) AS total, COUNT(*) AS cnt "
                "FROM stock_out o JOIN items i ON i.id=o.item_id WHERE " + where_dt +
                " GROUP BY o.item_id ORDER BY total DESC", *args
            )
        ]
        if not rows and period_label != "all time":
            rows = [
                {"Item": r["name"], "Category": r["category"], "UnitsIssued": r["total"], "Issues": r["cnt"]}
                for r in q(
                    "SELECT i.name, i.category, SUM(o.qty) AS total, COUNT(*) AS cnt "
                    "FROM stock_out o JOIN items i ON i.id=o.item_id GROUP BY o.item_id ORDER BY total DESC"
                )
            ]
            top_all = rows[0] if rows else None
            msg = ("No items were issued during %s. Overall top used item: %s."
                   % (period_label, "%s (%d units)" % (top_all["Item"], top_all["UnitsIssued"]) if top_all else "None yet"))
        else:
            top = rows[0] if rows else None
            msg = ("Top used item for %s: %s (%d units across %d issue(s))."
                   % (period_label, top["Item"], top["UnitsIssued"], top["Issues"]) if top
                   else "No items issued for %s." % period_label)
        return {"answer": msg, "cols": [["Item", "Item"], ["Category", "Category"], ["UnitsIssued", "Units issued"], ["Issues", "Issue count"]], "rows": rows}

    if re.search(r"low|kam|short|khatam|reorder|minimum|min level", ql):
        rows = [{"ItemID": fmt_id("ITM", r["id"]), "Name": r["name"], "Quantity": r["qty"], "MinLevel": r["min_level"], "Unit": r["unit"]}
                for r in q("SELECT * FROM items WHERE active=1 AND qty<=min_level ORDER BY id")]
        msg = "Found %d low-stock item(s) at or below minimum level." % len(rows) if rows else "All active items have healthy stock."
        return {"answer": msg, "cols": [["ItemID", "ID"], ["Name", "Item"], ["Quantity", "Stock"], ["MinLevel", "Minimum"], ["Unit", "Unit"]], "rows": rows}

    if re.search(r"spend|kharch|kharcha|cost|money|paisa|paise|amount|budget", ql):
        sin = q("SELECT s.dt, i.name AS item, s.qty, s.cost, s.supplier FROM stock_in s JOIN items i ON i.id=s.item_id WHERE " + where_dt + " ORDER BY s.id DESC", *args)
        total = sum(r["qty"] * r["cost"] for r in sin)
        rows = [{"Date": r["dt"], "Item": r["item"], "Qty": r["qty"], "Cost": r["cost"], "Supplier": r["supplier"]} for r in sin]
        return {"answer": "Total purchase spend for %s: %.2f across %d stock-in record(s)." % (period_label, total, len(rows)),
                "cols": [["Date", "Date"], ["Item", "Item"], ["Qty", "Qty"], ["Cost", "Unit cost"], ["Supplier", "Supplier"]], "rows": rows}

    if re.search(r"request|darkhwast|pending|approve", ql):
        cond = "WHERE r.status='Pending'" if "pending" in ql else ""
        rows = [{"RequestID": fmt_id("REQ", r["id"]), "Date": r["dt"], "Employee": r["uname"], "Item": r["iname"], "Quantity": r["qty"], "Status": r["status"]}
                for r in q("SELECT r.*, i.name AS iname, x.name AS uname FROM requests r JOIN items i ON i.id=r.item_id JOIN users x ON x.id=r.user_id " + cond + " ORDER BY r.id DESC")]
        return {"answer": "Found %d matching request(s)." % len(rows),
                "cols": [["RequestID", "ID"], ["Date", "Date"], ["Employee", "Employee"], ["Item", "Item"], ["Quantity", "Qty"], ["Status", "Status"]], "rows": rows}

    if re.search(r"order|supplier|delivered|shipped|vendor", ql):
        cond = "WHERE o.status<>'Received'" if "open" in ql else ""
        rows = [{"OrderID": fmt_id("ORD", o["id"]), "Date": o["dt"], "Item": o["iname"], "Quantity": o["qty"], "Supplier": o["supplier"], "Status": o["status"]}
                for o in q("SELECT o.*, i.name AS iname FROM orders o JOIN items i ON i.id=o.item_id " + cond + " ORDER BY o.id DESC")]
        return {"answer": "Found %d supplier order(s)." % len(rows),
                "cols": [["OrderID", "Order"], ["Date", "Date"], ["Item", "Item"], ["Quantity", "Qty"], ["Supplier", "Supplier"], ["Status", "Status"]], "rows": rows}

    tokens = [t for t in re.split(r"\s+", ql) if len(t) >= 2]
    items_all = q("SELECT * FROM items WHERE active=1 ORDER BY id")
    matched_items = [i for i in items_all if any(t in (i["name"] + " " + i["category"]).lower() for t in tokens)]
    if matched_items:
        rows = [{"ItemID": fmt_id("ITM", i["id"]), "Name": i["name"], "Category": i["category"], "Quantity": i["qty"], "MinLevel": i["min_level"]} for i in matched_items]
        return {"answer": "Found %d matching inventory item(s)." % len(rows),
                "cols": [["ItemID", "ID"], ["Name", "Name"], ["Category", "Category"], ["Quantity", "Stock"], ["MinLevel", "Minimum"]], "rows": rows}

    out_all = q("SELECT o.*, i.name AS iname FROM stock_out o JOIN items i ON i.id=o.item_id ORDER BY o.id DESC")
    matched_out = [r for r in out_all if any(t in (r["iname"] + " " + r["issued_to"] + " " + r["department"]).lower() for t in tokens)]
    rows = [{"Date": r["dt"], "Item": r["iname"], "Qty": r["qty"], "IssuedTo": r["issued_to"], "Department": r["department"]} for r in matched_out]
    msg = ("Found %d matching issue record(s)." % len(rows)) if rows else 'No exact match found. Try asking: "is mahine sab se zyada kya use hua?", "low stock items", "pending requests", or an item name.'
    return {"answer": msg, "cols": [["Date", "Date"], ["Item", "Item"], ["Qty", "Qty"], ["IssuedTo", "Issued to"], ["Department", "Department"]], "rows": rows}


@action(*ROLES)
def list_recipients(u, p, c):
    out = [{"email": r["email"], "name": r["name"], "role": r["role"], "supplier": r["supplier"]}
           for r in q("SELECT email, name, role, supplier FROM users WHERE active=1 AND lower(email)<>lower(?) ORDER BY name", u["email"])]
    if u["role"] in AM:
        out.insert(0, {"email": "ALL", "name": "All Users (Broadcast)", "role": "Broadcast", "supplier": ""})
    return out


@action(*ROLES)
def list_messages(u, p, c):
    me = u["email"].lower()
    rows = [
        {"MessageID": fmt_id("MSG", r["id"]), "Date": r["dt"],
         "FromName": r["from_name"], "FromEmail": r["from_email"], "FromRole": r["from_role"],
         "ToName": r["to_name"], "ToEmail": r["to_email"], "ToRole": r["to_role"],
         "Subject": r["subject"], "Body": r["body"], "ReadAt": r["read_at"],
         "Status": "Read" if r["read_at"] else "Unread"}
        for r in q("SELECT * FROM messages ORDER BY id DESC LIMIT 200")
    ]
    inbox = [m for m in rows if m["ToEmail"].lower() in (me, "all") and m["FromEmail"].lower() != me]
    sent = [m for m in rows if m["FromEmail"].lower() == me]
    unread = sum(1 for m in inbox if not m["ReadAt"])
    return {"inbox": inbox, "sent": sent, "unread": unread}


@action(*ROLES)
def send_message(u, p, c):
    to_raw = str(p.get("toEmail") or "").strip()
    if not to_raw:
        fail("Please select a recipient")
    subject = str(p.get("subject") or "").strip()[:100]
    body = str(p.get("body") or "").strip()
    if not body or len(body) > 500:
        fail("Message must be 1 to 500 characters")
    if to_raw.lower() == "all":
        if u["role"] not in AM:
            fail("Only Admin or StoreManager can broadcast to all users")
        to_email, to_name, to_role = "ALL", "All Users", "Broadcast"
    else:
        target = q1("SELECT * FROM users WHERE lower(email)=lower(?) AND active=1", to_raw)
        if not target:
            fail("Recipient not found")
        if target["email"].lower() == u["email"].lower():
            fail("Cannot send a message to yourself")
        to_email, to_name, to_role = target["email"], target["name"], target["role"]
    mid = ex("INSERT INTO messages(dt,from_email,from_name,from_role,to_email,to_name,to_role,subject,body,read_at) VALUES(?,?,?,?,?,?,?,?,?,'')",
             now_str(), u["email"], u["name"], u["role"], to_email, to_name, to_role, subject, body).lastrowid
    log(u["email"], "Message sent to " + to_email)
    return fmt_id("MSG", mid)


@action(*ROLES)
def mark_read(u, p, c):
    mid = parse_id(p.get("messageId"), "MSG")
    m = q1("SELECT * FROM messages WHERE id=?", mid)
    if not m:
        fail("Message not found")
    if m["to_email"].lower() not in (u["email"].lower(), "all"):
        fail("Access denied")
    if not m["read_at"]:
        ex("UPDATE messages SET read_at=? WHERE id=?", now_str(), mid)
    return True


@action("Admin")
def list_users(u, p, c):
    return [{"Name": r["name"], "Email": r["email"], "Role": r["role"], "SupplierName": r["supplier"],
             "Active": "Yes" if r["active"] else "No", "Pages": PAGES.get(r["role"], "")}
            for r in q("SELECT * FROM users ORDER BY id")]


@action("Admin")
def add_user(u, p, c):
    name = v_name(p.get("name"), "Name")
    email = v_email(p.get("email"))
    role = v_pick(p.get("role"), ROLES, "Role")
    password = str(p.get("password") or "")
    supplier = v_name(p.get("supplierName"), "Vendor name") if role == "Supplier" else ""
    check_pw(password)
    if q1("SELECT 1 FROM users WHERE email=?", email):
        fail("This email already exists")
    uid = ex("INSERT INTO users(name,email,role,supplier,hash,salt,active,created) VALUES(?,?,?,?,'','',1,?)",
             name, email, role, supplier, now_str()).lastrowid
    set_pw(uid, password)
    log(u["email"], "User added " + email)
    return True


@action("Admin")
def reset_password(u, p, c):
    target = find_user(v_email(p.get("email")))
    password = str(p.get("password") or "")
    check_pw(password)
    set_pw(target["id"], password)
    ex("DELETE FROM sessions WHERE user_id=?", target["id"])
    log(u["email"], "Password set for " + target["email"])
    return True


@action("Admin")
def set_user_active(u, p, c):
    target = find_user(v_email(p.get("email")))
    on = p.get("active") is True
    if target["id"] == u["id"]:
        fail("You cannot deactivate your own account")
    if not on and target["role"] == "Admin" and q1("SELECT COUNT(*) FROM users WHERE role='Admin' AND active=1")[0] < 2:
        fail("At least one active Admin is required")
    ex("UPDATE users SET active=? WHERE id=?", 1 if on else 0, target["id"])
    if not on:
        ex("DELETE FROM sessions WHERE user_id=?", target["id"])
    log(u["email"], "User %s active=%s" % (target["email"], on))
    return True


# ---------- Actions without sign-in ----------
def set_cookie(c, token, max_age):
    c["cookie"] = "sid=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d" % (token, max_age)


def needs_setup():
    return q1("SELECT COUNT(*) FROM users")[0] == 0


def pub_me(p, c):
    if c["user"]:
        return {"user": pub(c["user"])}
    raise ApiError("Not signed in", 200, {"needsSetup": needs_setup()})


def pub_setup(p, c):
    if not needs_setup():
        fail("Setup is already done")
    name = v_name(p.get("name"), "Name")
    email = v_email(p.get("email"))
    password = str(p.get("password") or "")
    check_pw(password)
    uid = ex("INSERT INTO users(name,email,role,supplier,hash,salt,active,created) VALUES(?,?,'Admin','','','',1,?)",
             name, email, now_str()).lastrowid
    set_pw(uid, password)
    key = secrets.token_hex(10).upper()          # Recovery Key, shown only once
    salt = secrets.token_hex(16)
    ex("INSERT OR REPLACE INTO meta(k,v) VALUES('rec_salt',?)", salt)
    ex("INSERT OR REPLACE INTO meta(k,v) VALUES('rec_hash',?)", hash_pw(key, salt))
    log(email, "Admin created")
    return {"key": "-".join(key[i:i + 4] for i in range(0, 20, 4))}


def pub_login(p, c):
    limit("login:" + c["ip"], 40, 900)
    email = str(p.get("email") or "").strip().lower()
    password = str(p.get("password") or "")
    if not email or not password or len(email) > 254 or len(password) > 128:
        fail("Invalid email or password", 401)
    lock = q1("SELECT * FROM lockout WHERE k=?", email)
    if lock and lock["until"] > time.time():
        fail("Too many failed attempts. Try again in 15 minutes.", 429)
    u = q1("SELECT * FROM users WHERE email=?", email)
    good = False
    if u:
        good = check_hash(password, u) and u["active"] == 1
    else:
        hash_pw(password, "00" * 16)             # same time whether or not the email exists
    if not good:
        fails, until = (lock["fails"] if lock else 0) + 1, 0
        if fails >= MAX_FAILS:
            fails, until = 0, time.time() + LOCK_SEC
        ex("INSERT OR REPLACE INTO lockout(k,fails,until) VALUES(?,?,?)", email, fails, until)
        if u:
            log(email, "Login failed")
        conn.commit()
        fail("Invalid email or password", 401)
    ex("DELETE FROM lockout WHERE k=?", email)
    token = secrets.token_hex(32)
    ex("INSERT INTO sessions(token_hash,user_id,created,last_seen) VALUES(?,?,?,?)", sha(token), u["id"], time.time(), time.time())
    set_cookie(c, token, ABS_SEC)
    log(email, "Login")
    return {"user": pub(u)}


def pub_logout(p, c):
    if c["th"]:
        ex("DELETE FROM sessions WHERE token_hash=?", c["th"])
    set_cookie(c, "", 0)
    return True


def pub_recover(p, c):
    limit("recover:" + c["ip"], 20, 900)
    email = v_email(p.get("email"))
    key = re.sub(r"[^0-9a-fA-F]", "", str(p.get("key") or "")).upper()
    password = str(p.get("password") or "")
    check_pw(password)
    lock = q1("SELECT * FROM lockout WHERE k='recovery'")
    if lock and lock["until"] > time.time():
        fail("Too many attempts. Try again in 15 minutes.", 429)
    u = q1("SELECT * FROM users WHERE email=? AND role='Admin'", email)
    salt, saved = q1("SELECT v FROM meta WHERE k='rec_salt'"), q1("SELECT v FROM meta WHERE k='rec_hash'")
    ok = bool(u and salt and saved and hmac.compare_digest(hash_pw(key, salt[0]), saved[0]))
    if not ok:
        fails, until = (lock["fails"] if lock else 0) + 1, 0
        if fails >= MAX_FAILS:
            fails, until = 0, time.time() + LOCK_SEC
        ex("INSERT OR REPLACE INTO lockout(k,fails,until) VALUES('recovery',?,?)", fails, until)
        conn.commit()
        fail("Email or Recovery Key is wrong")
    ex("DELETE FROM lockout WHERE k IN ('recovery', ?)", email)
    set_pw(u["id"], password)
    ex("UPDATE users SET active=1 WHERE id=?", u["id"])
    ex("DELETE FROM sessions WHERE user_id=?", u["id"])
    log(email, "Password reset with Recovery Key")
    return True


PUBLIC = {"me": pub_me, "setup": pub_setup, "login": pub_login, "logout": pub_logout, "recover": pub_recover}


# ---------- HTTP server ----------
SEC_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def session_user(token):
    if not token:
        return None
    th = sha(token)
    s = q1("SELECT s.created AS s_created, s.last_seen AS s_last, u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?", th)
    if not s:
        return None
    n = time.time()
    if s["active"] != 1 or n - s["s_last"] > IDLE_SEC or n - s["s_created"] > ABS_SEC:
        ex("DELETE FROM sessions WHERE token_hash=?", th)
        return None
    ex("UPDATE sessions SET last_seen=? WHERE token_hash=?", n, th)
    return dict(s)


def run_action(name, params, ctx):
    if name in PUBLIC:
        return PUBLIC[name](params, ctx)
    user = ctx["user"]
    if not user:
        fail("Session expired", 401)
    entry = H.get(name)
    if not entry or user["role"] not in entry[0]:
        fail("Access denied", 403)
    return entry[1](user, params, ctx)


class Handler(BaseHTTPRequestHandler):
    server_version = "Inventory"
    sys_version = ""
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def send_bytes(self, status, body, ctype, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in list(SEC_HEADERS.items()) + list((extra or {}).items()):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, obj, extra=None):
        self.send_bytes(status, json.dumps(obj).encode(), "application/json; charset=utf-8", extra)

    def host_ok(self):
        if HOST not in ("127.0.0.1", "localhost"):
            return True
        return re.sub(r":\d+$", "", self.headers.get("Host", "")) in ("localhost", "127.0.0.1")

    def do_GET(self):
        if not self.host_ok():
            return self.send_bytes(403, b"Forbidden", "text/plain")
        path = self.path.split("?")[0]
        if path == "/":
            nonce = secrets.token_urlsafe(16)
            csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; style-src-attr 'unsafe-inline'; "
                   "connect-src 'self'; img-src 'self' https://caipsd.iub.edu.pk data:; base-uri 'none'; "
                   "form-action 'none'; frame-ancestors 'none'" % (nonce, nonce))
            return self.send_bytes(200, PAGE.replace("%NONCE%", nonce).encode(), "text/html; charset=utf-8",
                                   {"Content-Security-Policy": csp})
        if path == "/logo.png" and os.path.exists(os.path.join(HERE, "logo.png")):
            with open(os.path.join(HERE, "logo.png"), "rb") as f:
                return self.send_bytes(200, f.read(), "image/png")
        if path == "/favicon.ico":
            return self.send_bytes(204, b"", "image/x-icon")
        self.send_bytes(404, b"Not found", "text/plain")

    def do_POST(self):
        ctx = {"ip": self.client_address[0], "th": None, "user": None, "cookie": None}
        try:
            if not self.host_ok():
                return self.send_bytes(403, b"Forbidden", "text/plain")
            path = self.path.split("?")[0]
            if not path.startswith("/api/"):
                return self.send_bytes(404, b"Not found", "text/plain")
            if self.headers.get("X-Requested-With") != "app" or "application/json" not in self.headers.get("Content-Type", ""):
                fail("Bad request")
            origin = self.headers.get("Origin")
            if origin and re.sub(r"^https?://", "", origin) != self.headers.get("Host"):
                fail("Bad origin", 403)
            length = int(self.headers.get("Content-Length") or 0)
            if length > 100000:
                fail("Request too large", 413)
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            try:
                params = json.loads(raw) if raw else {}
            except ValueError:
                fail("Bad JSON")
            if not isinstance(params, dict):
                params = {}
            m = re.search(r"(?:^|;\s*)sid=([0-9a-f]{64})(?:;|$)", self.headers.get("Cookie", ""))
            token = m.group(1) if m else None
            with LOCK:
                try:
                    ctx["th"] = sha(token) if token else None
                    ctx["user"] = session_user(token)
                    data = run_action(path[5:], params, ctx)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
            extra = {"Set-Cookie": ctx["cookie"]} if ctx["cookie"] else None
            self.send_json(200, {"ok": True, "data": data}, extra)
        except ApiError as e:
            body = {"ok": False, "error": e.message}
            body.update(e.extra)
            self.send_json(e.status, body)
        except Exception as e:      # real error details stay in this window only
            print("ERROR:", repr(e))
            self.send_json(500, {"ok": False, "error": "Something went wrong. Please try again."})


# ---------- Web page (served from this same file) ----------
PAGE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Office Inventory Tracker</title>
<style nonce="%NONCE%">
:root{--ink:#0a1020;--navy:#0f2a5c;--blue:#1d4ed8;--blue2:#2563eb;--sky:#eaf1fd;--bg:#f2f5fa;--card:#fff;--tx:#0a1020;--mu:#5a6678;--bd:#dce4f0;
--g:#0f7a3d;--a:#a15c00;--r:#b42318;--b:#1d4ed8;--v:#5b3fb0;--shadow:0 1px 2px rgba(10,16,32,.06),0 6px 18px rgba(10,16,32,.06)}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif;background:var(--bg);color:var(--tx)}
[hidden]{display:none!important}
h1{font-size:22px;margin:0;font-weight:700;letter-spacing:-.2px}
h2{font-size:19px;margin:16px 0 10px}
h3{font-size:16px;margin:0 0 10px;color:var(--navy)}
p{margin:0 0 10px}
button,input,select{font:inherit;color:var(--tx);max-width:100%;min-width:0}
input,select{padding:10px 12px;border:1px solid var(--bd);border-radius:10px;background:#fff}
input:focus,select:focus{outline:none;border-color:var(--blue2);box-shadow:0 0 0 3px rgba(37,99,235,.18)}
button{cursor:pointer;white-space:nowrap;padding:9px 14px;border:1px solid var(--bd);border-radius:10px;background:#fff;font-weight:600}
button:hover{background:var(--sky);border-color:#b9cdf3}
button.p{background:var(--blue);border-color:var(--blue);color:#fff}
button.p:hover{background:#1639a8;border-color:#1639a8}
button.on{background:var(--ink);border-color:var(--ink);color:#fff}
button.link{background:none;border:none;color:var(--blue);padding:0;text-decoration:underline}
button.link:hover{background:none;color:var(--navy)}
button:disabled{opacity:.55;cursor:not-allowed}
:focus-visible{outline:2px solid var(--blue2);outline-offset:2px}
.auth{min-height:100vh;display:grid;grid-template-columns:1.05fr 1fr}
.brandPane{background:linear-gradient(155deg,#050a16 0%,#0a1b40 55%,#1d4ed8 140%);color:#fff;padding:48px 44px;display:flex;flex-direction:column;justify-content:center;gap:22px}
.logoBox{background:#fff;border-radius:14px;padding:10px 16px;display:inline-flex;align-items:center;align-self:flex-start;box-shadow:0 6px 20px rgba(0,0,0,.35)}
.logoBox img{display:block;max-height:64px;max-width:240px;height:auto;width:auto}
.brandPane h2{font-size:30px;margin:0;line-height:1.2}
.brandPane p{color:#c3d3f5;max-width:420px;margin:0}
.points{list-style:none;margin:6px 0 0;padding:0;display:grid;gap:10px}
.points li{display:flex;gap:10px;align-items:center;color:#e6eeff}
.points li:before{content:"";width:9px;height:9px;border-radius:50%;background:#5b8cff;box-shadow:0 0 0 4px rgba(91,140,255,.25);flex:none}
.formPane{display:grid;place-items:center;padding:28px 18px;background:var(--bg)}
.login{width:100%;max-width:420px;background:#fff;border:1px solid var(--bd);border-radius:16px;padding:28px;box-shadow:var(--shadow)}
.login h1{margin-bottom:4px}
.login form{display:grid;gap:14px}
.login .mu{margin-bottom:16px}
.key{font:700 18px/1.4 ui-monospace,Consolas,monospace;padding:12px;border:2px dashed var(--blue);background:var(--sky);color:var(--navy);border-radius:10px;overflow-wrap:anywhere;user-select:all;text-align:center}
.warn{color:var(--a)}
header{display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center;justify-content:space-between;padding:10px 22px;background:var(--ink);color:#fff;border-bottom:3px solid var(--blue)}
.brand{display:flex;align-items:center;gap:14px;min-width:0}
.brand .logoBox{padding:5px 10px;border-radius:10px;box-shadow:none}
.brand .logoBox img{max-height:38px;max-width:150px}
.brand h1{color:#fff;font-size:18px}
.brand span{display:block;font-size:12px;color:#9fb4e6;font-weight:400}
header .act{gap:8px}
header .mu{color:#c3d3f5;background:rgba(255,255,255,.08);padding:6px 12px;border-radius:99px;font-size:13px}
header button{background:transparent;color:#fff;border-color:#34456b}
header button:hover{background:rgba(255,255,255,.1);border-color:#5b78b8}
nav{display:flex;gap:6px;padding:12px 22px;max-width:1180px;margin:auto;overflow-x:auto;scrollbar-width:none}
nav::-webkit-scrollbar{display:none}
nav button{background:#fff;border-color:var(--bd);color:var(--navy);flex:none}
nav button.on{background:var(--blue);border-color:var(--blue);color:#fff}
main{padding:0 22px 40px;max-width:1180px;margin:auto}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:18px;margin-bottom:16px;box-shadow:var(--shadow)}
.cardHead{display:flex;flex-wrap:wrap;gap:10px;align-items:center;justify-content:space-between;margin-bottom:12px}
.cardHead h3{margin:0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px;align-items:end}
label{display:flex;flex-direction:column;gap:5px;font-size:13px;font-weight:600;color:var(--navy)}
.wrap{overflow-x:auto;border-radius:10px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:11px 12px;border-bottom:1px solid var(--bd);vertical-align:middle}
th{font-size:12px;text-transform:uppercase;letter-spacing:.5px;color:var(--navy);background:var(--sky);white-space:nowrap}
tbody tr:hover{background:#f7faff}
.act{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.act input{width:110px}
.tag{padding:3px 11px;border-radius:99px;font-size:12px;font-weight:600;white-space:nowrap;border:1px solid currentColor;background:#fff}
.c-g{color:var(--g)}.c-a{color:var(--a)}.c-r{color:var(--r)}.c-b{color:var(--b)}.c-v{color:var(--v)}
#notice{margin:0 0 14px;padding:12px 14px;border-radius:10px;border:1px solid var(--bd);border-left-width:5px;background:#fff;overflow-wrap:anywhere;box-shadow:var(--shadow)}
#notice.ok{border-left-color:var(--g)}#notice.bad{border-left-color:var(--r)}
.stat{font-size:30px;font-weight:800;color:var(--blue);line-height:1.1}
.mu{color:var(--mu);font-size:13px}
.barWrap{min-width:120px}
.bar{height:12px;border-radius:6px;background:linear-gradient(90deg,var(--navy),var(--blue2));min-width:3px}
.card.grid>div{border-left:4px solid var(--blue);padding-left:12px}
@media(max-width:860px){
  .auth{grid-template-columns:1fr}.brandPane{padding:28px 22px;gap:14px}.brandPane h2{font-size:24px}.points{display:none}
  header{padding:10px 14px}main,nav{padding-left:14px;padding-right:14px}
}
@media(max-width:640px){
  .brandPane{padding:22px 16px}.brandPane h2{font-size:21px}.formPane{padding:16px 12px}.login{padding:20px 16px}
  input,select,button{font-size:16px;min-height:44px}
  header{flex-direction:column;align-items:stretch;gap:10px}
  header .act{justify-content:space-between}
  header .mu{flex:1 1 100%;text-align:center;overflow-wrap:anywhere}
  header button{flex:1 1 auto;padding:8px 12px;font-size:14px;min-height:40px}
  nav{flex-wrap:wrap;padding:10px 14px}
  nav button{flex:1 1 auto;text-align:center;font-size:14px;padding:8px 10px;min-height:40px}
  .card{padding:14px;border-radius:12px}
  .grid{grid-template-columns:1fr}
  .statsGrid{grid-template-columns:repeat(2,1fr)}
  .stat{font-size:24px}
  form .act button[type=submit]{width:100%}
  .cardHead button{width:100%}
  .wrap{overflow:visible}
  table,tbody,tr,td{display:block;width:100%}
  thead{display:none}
  tbody tr{border:1px solid var(--bd);border-radius:12px;padding:8px 12px;margin-bottom:10px;background:#fff}
  tbody tr:last-child{margin-bottom:0}
  tbody tr:hover{background:#fff}
  td{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:7px 0;border-bottom:1px dashed var(--bd);text-align:right;overflow-wrap:anywhere}
  td:last-child{border-bottom:none}
  td:before{content:attr(data-label);font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.4px;color:var(--navy);text-align:left;flex:0 0 auto}
  td.emptyRow{display:block;text-align:center;padding:12px 0}
  td.emptyRow:before{content:none}
  td .act{justify-content:flex-end;width:100%}
  td .act input{width:100%;max-width:150px}
  .barWrap{flex:1;max-width:180px}
}
</style>
</head>
<body>

<div id="loginBox" class="auth" hidden>
  <div class="brandPane">
    <div class="logoBox"><img class="logo" src="https://caipsd.iub.edu.pk/images/brand/logo.png" alt="University logo" referrerpolicy="no-referrer"></div>
    <h2>Office Inventory &amp; Stationery Tracker</h2>
    <p>Keep stock accurate, handle staff requests and follow every supplier order from one place.</p>
    <ul class="points">
      <li>Live stock, low-stock alerts and reorder tracking</li>
      <li>Requests, approvals and supplier orders</li>
      <li>Role-based access with protected passwords</li>
    </ul>
  </div>
  <div class="formPane">
    <div class="login">
      <h1>Account access</h1>
      <div id="signPart">
        <p id="lsub" class="mu">Sign in with your email.</p>
        <form id="lf" autocomplete="on">
          <label id="nameRow" hidden>Your full name<input id="nm" maxlength="60" autocomplete="name"></label>
          <label>Email<input id="em" type="email" autocomplete="username" maxlength="254" required></label>
          <label>Password<input id="pw" type="password" autocomplete="current-password" maxlength="128" required></label>
          <button class="p" id="lb" type="submit">Sign in</button>
          <div id="lerr" class="c-r" role="alert"></div>
        </form>
        <p style="margin-top:12px"><button id="fgBtn" class="link" type="button">Forgot password?</button></p>
      </div>
      <div id="keyBox" hidden>
        <p class="warn"><b>Save this Recovery Key now.</b> It is shown only once. You need it if you forget the Admin password. Write it down or take a photo.</p>
        <div id="keyText" class="key"></div>
        <p style="margin-top:14px"><button id="keyDone" class="p" type="button">I have saved it</button></p>
      </div>
      <div id="recPart" hidden>
        <p class="mu">Admin: enter your email, Recovery Key and a new password. Other users: ask the Admin to set a new password for you (Users page, "Set password").</p>
        <form id="rf">
          <label>Admin email<input id="re" type="email" maxlength="254" required></label>
          <label>Recovery Key<input id="rk" maxlength="40" autocomplete="off" required></label>
          <label>New password<input id="rp" type="password" maxlength="128" autocomplete="new-password" required></label>
          <label>Repeat new password<input id="rp2" type="password" maxlength="128" autocomplete="new-password" required></label>
          <button class="p" type="submit">Reset password</button>
          <div id="rerr" class="c-r" role="alert"></div>
        </form>
        <p style="margin-top:12px"><button id="bkBtn" class="link" type="button">Back to sign in</button></p>
      </div>
    </div>
  </div>
</div>

<div id="app" hidden>
  <header>
    <div class="brand">
      <div class="logoBox"><img class="logo" src="https://caipsd.iub.edu.pk/images/brand/logo.png" alt="University logo" referrerpolicy="no-referrer"></div>
      <div><h1>Office Inventory Tracker<span>Stationery &amp; supplies management</span></h1></div>
    </div>
    <div class="act"><span id="who" class="mu"></span><button id="pwBtn">Change password</button><button id="outBtn">Sign out</button></div>
  </header>
  <nav id="nav"></nav>
  <main><div id="notice" hidden role="status"></div><div id="view"></div></main>
</div>

<script nonce="%NONCE%">
'use strict';
var ME = null, PREFILL = null, NEEDS_SETUP = false, idleT = null, IDLE_MS = 30 * 60 * 1000;
var CATS = ['Stationery','Toner','Pantry','Cleaning','Other'], UNITS = ['pcs','box','ream','bottle'];
var ROLES = ['Admin','StoreManager','Employee','Supplier'];
var MENUS = {
  Admin: ['dashboard','items','stockin','issue','requests','orders','reorder','reports','messages','users'],
  StoreManager: ['dashboard','items','stockin','issue','requests','orders','reorder','reports','messages'],
  Employee: ['requests','messages'], Supplier: ['orders','messages']
};
var TITLES = {dashboard:'Dashboard',items:'Items',stockin:'Stock In',issue:'Issue Item',requests:'Requests',orders:'Supplier Orders',reorder:'Reorder List',reports:'Reports',messages:'Messages',users:'Users'};
var TAGC = {'OK':'g','In stock':'g','Issued':'g','Received':'g','Read':'g','Pending':'a','Placed':'a','Ordered':'a','Low stock':'a','Not ordered':'a','Received, still low':'a',
  'Shipped':'b','Sent by supplier':'b','Unread':'b','Rejected':'r','Delivered':'v','Delivered, not yet in stock':'v'};
var $ = function (s) { return document.querySelector(s); };

// If the logo cannot load, a file named logo.png next to server.py is used; otherwise it is hidden.
document.querySelectorAll('img.logo').forEach(function (img) {
  img.addEventListener('error', function () {
    if (img.dataset.tried) { img.parentNode.style.display = 'none'; return; }
    img.dataset.tried = '1'; img.src = '/logo.png';
  });
});

// Safe element builder: only textContent is used, so data can never run as HTML.
function h(tag, props) {
  var e = document.createElement(tag);
  for (var k in (props || {})) {
    if (props[k] == null) continue;
    if (k === 'class') e.className = props[k];
    else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), props[k]);
    else e.setAttribute(k, props[k]);
  }
  Array.prototype.slice.call(arguments, 2).forEach(function add(c) {
    if (c == null) return; if (Array.isArray(c)) return c.forEach(add);
    e.append(c.nodeType ? c : document.createTextNode(String(c)));
  });
  return e;
}
function note(msg, type) { var n = $('#notice'); n.hidden = false; n.className = type || ''; n.textContent = msg; }
function clearNote() { $('#notice').hidden = true; }
function opts(list, first) { return [{v:'', t:first || 'Select...'}].concat(list.map(function (x) { return {v:x, t:x}; })); }
function tag(s) { return h('span', {class:'tag c-' + (TAGC[s] || 'a')}, s); }

async function call(action, p) {
  try {
    var res = await fetch('/api/' + action, {
      method:'POST', credentials:'same-origin',
      headers:{'Content-Type':'application/json', 'X-Requested-With':'app'},
      body:JSON.stringify(p || {})
    });
    var r = await res.json();
    if (res.status === 401 && r.error === 'Session expired' && ME) signedOut('Your session expired. Please sign in again.');
    return r;
  } catch (e) { return {ok:false, error:'Cannot reach the server. Is it running?'}; }
}
async function run(a, p, msg, after) {
  var r = await call(a, p);
  if (r.ok) { note(msg, 'ok'); if (after) await after(r.data); } else note(r.error, 'bad');
  return r;
}
function form(fields, btn, submit) {
  var inputs = {};
  var grid = h('div', {class:'grid'}, fields.map(function (f) {
    var inp = f.options ? h('select', {}, f.options.map(function (o) { return h('option', {value:o.v}, o.t); }))
      : h('input', {type:f.type || 'text', min:f.min, step:f.step, maxlength:f.max || 60, autocomplete:f.auto || 'off'});
    if (f.value != null) inp.value = f.value;
    if (f.required !== false) inp.required = true;
    inputs[f.name] = inp; return h('label', {}, f.label, inp);
  }));
  var bt = h('button', {class:'p', type:'submit'}, btn);
  var fm = h('form', {class:'card'}, grid, h('div', {class:'act', style:'margin-top:12px'}, bt));
  fm.addEventListener('submit', async function (e) {
    e.preventDefault(); bt.disabled = true;
    var v = {}; for (var k in inputs) v[k] = inputs[k].value;
    await submit(v); bt.disabled = false;
  });
  return fm;
}
function table(cols, rows, actions) {
  var head = cols.map(function (c) { return h('th', {}, c[1]); }); if (actions) head.push(h('th', {}, 'Actions'));
  var body = rows.length ? rows.map(function (r) {
    var tds = cols.map(function (c) { return h('td', {'data-label':c[1]}, c[2] ? c[2](r[c[0]], r) : r[c[0]]); });
    if (actions) tds.push(h('td', {'data-label':'Actions'}, h('div', {class:'act'}, actions(r)))); return h('tr', {}, tds);
  }) : [h('tr', {}, h('td', {class:'emptyRow', colspan:cols.length + (actions ? 1 : 0)}, 'No records yet'))];
  return h('div', {class:'wrap'}, h('table', {}, h('thead', {}, h('tr', {}, head)), h('tbody', {}, body)));
}
function csvCell(v) {
  var s = String(v == null ? '' : v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}
function downloadCsv(filename, cols, rows) {
  var lines = [cols.map(function (c) { return csvCell(c[1]); }).join(',')];
  rows.forEach(function (r) { lines.push(cols.map(function (c) { return csvCell(r[c[0]]); }).join(',')); });
  var blob = new Blob(['\uFEFF' + lines.join('\r\n')], {type:'text/csv;charset=utf-8'});
  var a = h('a', {href:URL.createObjectURL(blob), download:filename});
  document.body.appendChild(a); a.click(); a.remove();
}
function tableCard(title, filename, cols, rows, actions) {
  var exportCols = cols.filter(function (c) { return !c[2] || c[2] === tag; });
  return h('div', {class:'card'},
    h('div', {class:'cardHead'}, h('h3', {}, title), h('button', {type:'button', onclick:function () { downloadCsv(filename, exportCols, rows); }}, 'Export for Google Sheets (.csv)')),
    table(cols, rows, actions));
}
var T = function (k, l) { return [k, l, tag]; };
async function itemOptions() {
  var r = await call('list_items'); if (!r.ok) { note(r.error, 'bad'); return opts([]); }
  return [{v:'', t:'Select item...'}].concat(r.data.map(function (i) { return {v:i.ItemID, t:i.Name + ' (' + i.Quantity + ' ' + i.Unit + ')'}; }));
}

// ---------- Pages ----------
var P = {};
P.dashboard = async function (v) {
  var r = await call('dashboard'); if (!r.ok) return note(r.error, 'bad'); var d = r.data;
  var stats = [['Total items', d.totalItems], ['Low stock', d.low], ['Pending requests', d.pending], ['Units issued', d.issued], ['Open supplier orders', d.openOrders]];
  var sq = h('input', {type:'search', placeholder:'Ask in English or Roman Urdu, e.g. is mahine sab se zyada kya use hua?', maxlength:160, style:'flex:1;min-width:220px'});
  var sb = h('button', {class:'p', type:'submit'}, 'Ask');
  var sAns = h('div', {hidden:true, style:'margin-top:12px'});
  async function askQuery(qText) {
    sq.value = qText;
    sb.disabled = true;
    var sr = await call('nl_search', {query:qText});
    sb.disabled = false;
    sAns.hidden = false; sAns.textContent = '';
    if (!sr.ok) { sAns.append(h('p', {class:'c-r'}, sr.error)); return; }
    sAns.append(h('p', {style:'font-weight:600;color:var(--navy)'}, sr.data.answer));
    if (sr.data.rows && sr.data.rows.length) sAns.append(table(sr.data.cols, sr.data.rows));
  }
  var sf = h('form', {class:'card'},
    h('h3', {}, 'Smart Search (Natural Language)'),
    h('div', {class:'act'}, sq, sb),
    h('div', {class:'act', style:'margin-top:8px'},
      ['is mahine sab se zyada kya use hua?', 'low stock items', 'pending requests', 'is mahine kitna kharch hua?', 'open orders'].map(function (exQ) {
        return h('button', {type:'button', style:'font-size:12px;padding:5px 10px;min-height:32px', onclick:function () { askQuery(exQ); }}, exQ);
      })
    ),
    sAns
  );
  sf.addEventListener('submit', function (e) { e.preventDefault(); askQuery(sq.value); });
  v.append(h('div', {class:'card grid statsGrid'}, stats.map(function (s) { return h('div', {}, h('div', {class:'mu'}, s[0]), h('div', {class:'stat'}, s[1])); })),
    sf,
    h('div', {class:'card'}, h('h3', {}, 'Recent activity'), table([['Time','Time'],['User','User'],['Action','Action']], d.recent)));
};
P.items = async function (v) {
  v.append(form([
    {name:'name', label:'Item name'}, {name:'category', label:'Category', options:opts(CATS)}, {name:'unit', label:'Unit', options:opts(UNITS)},
    {name:'qty', label:'Opening quantity', type:'number', min:0, step:1}, {name:'min', label:'Minimum level', type:'number', min:0, step:1}
  ], 'Add item', function (x) { return run('add_item', x, 'Item added', function () { go('items', true); }); }));
  var r = await call('list_items'); if (!r.ok) return note(r.error, 'bad');
  v.append(tableCard('Inventory items', 'inventory-items.csv', [['ItemID','ID'],['Name','Name'],['Category','Category'],['Unit','Unit'],['Quantity','Quantity'],['MinLevel','Minimum'],T('Status','Status')], r.data));
};
P.stockin = async function (v) {
  v.append(form([
    {name:'itemId', label:'Item', options:await itemOptions()}, {name:'qty', label:'Quantity', type:'number', min:1, step:1},
    {name:'cost', label:'Unit cost', type:'number', min:0, step:0.01}, {name:'supplier', label:'Supplier'}
  ], 'Save stock in', function (x) { return run('stock_in', x, 'Stock added', function () { go('stockin', true); }); }));
};
P.issue = async function (v) {
  v.append(form([
    {name:'itemId', label:'Item', options:await itemOptions()}, {name:'qty', label:'Quantity', type:'number', min:1, step:1},
    {name:'issuedTo', label:'Issued to (person)'}, {name:'department', label:'Department'}
  ], 'Issue item', function (x) { return run('issue', x, 'Item issued', function () { go('issue', true); }); }));
};
P.requests = async function (v) {
  if (ME.role === 'Employee') {
    var c = await call('item_choices'); if (!c.ok) return note(c.error, 'bad');
    v.append(form([
      {name:'itemId', label:'Item', options:[{v:'', t:'Select item...'}].concat(c.data.map(function (i) { return {v:i.ItemID, t:i.Name + ' (' + i.Unit + ')'}; }))},
      {name:'qty', label:'Quantity', type:'number', min:1, step:1}
    ], 'Send request', function (x) { return run('submit_request', x, 'Request sent', function () { go('requests', true); }); }));
    var m = await call('my_requests'); if (!m.ok) return note(m.error, 'bad');
    v.append(tableCard('My requests', 'my-requests.csv', [['RequestID','ID'],['Date','Date'],['Item','Item'],['Quantity','Quantity'],T('Status','Status')], m.data));
  } else {
    var r = await call('list_requests'); if (!r.ok) return note(r.error, 'bad');
    var decide = function (id, d) { return run('decide_request', {requestId:id, decision:d}, d === 'approve' ? 'Request approved and item issued' : 'Request rejected', function () { go('requests', true); }); };
    v.append(tableCard('Staff requests', 'staff-requests.csv', [['RequestID','ID'],['Date','Date'],['Employee','Employee'],['Item','Item'],['Quantity','Quantity'],T('Status','Status')], r.data, function (x) {
      return x.Status === 'Pending' ? [h('button', {class:'p', onclick:function () { decide(x.RequestID, 'approve'); }}, 'Approve'), h('button', {onclick:function () { decide(x.RequestID, 'reject'); }}, 'Reject')] : [];
    }));
  }
};
P.orders = async function (v) {
  var isSup = ME.role === 'Supplier';
  if (!isSup) {
    var s = await call('list_suppliers'); if (!s.ok) return note(s.error, 'bad');
    var f = form([
      {name:'itemId', label:'Item', options:await itemOptions(), value:PREFILL ? PREFILL.itemId : ''},
      {name:'qty', label:'Quantity', type:'number', min:1, step:1, value:PREFILL ? PREFILL.qty : ''},
      {name:'supplier', label:'Supplier', options:opts(s.data, 'Select supplier...')}
    ], 'Place order', function (x) { return run('place_order', x, 'Order placed', function () { go('orders', true); }); });
    PREFILL = null; v.append(f);
  }
  var r = await call('list_orders'); if (!r.ok) return note(r.error, 'bad');
  var cols = [['OrderID','Order'],['Date','Date'],['Item','Item'],['Quantity','Quantity'],['Supplier','Supplier'],['UnitPrice','Unit price'],T('Status','Status')];
  v.append(tableCard('Supplier orders', 'supplier-orders.csv', cols, r.data, function (o) {
    var out = [], again = function () { go('orders', true); };
    if (isSup) {
      if (o.Status === 'Placed' || o.Status === 'Shipped') {
        var pi = h('input', {type:'number', min:0.01, step:0.01, value:o.UnitPrice === '' ? '' : o.UnitPrice, 'aria-label':'Unit price'});
        out.push(pi, h('button', {onclick:function () { run('set_price', {orderId:o.OrderID, price:pi.value}, 'Price saved', again); }}, 'Save price'));
      }
      if (o.Status === 'Placed') out.push(h('button', {class:'p', onclick:function () { run('set_order_status', {orderId:o.OrderID, status:'Shipped'}, 'Marked as sent', again); }}, 'Mark Sent'));
      if (o.Status === 'Shipped') out.push(h('button', {class:'p', onclick:function () { run('set_order_status', {orderId:o.OrderID, status:'Delivered'}, 'Marked as delivered', again); }}, 'Mark Delivered'));
    } else if (o.Status === 'Delivered') {
      out.push(h('button', {class:'p', onclick:function () { run('receive_order', {orderId:o.OrderID}, 'Stock received', again); }}, 'Receive into stock'));
    }
    return out;
  }));
};
P.reorder = async function (v) {
  var r = await call('reorder_list'); if (!r.ok) return note(r.error, 'bad');
  v.append(tableCard('Reorder status', 'reorder-list.csv', [['Name','Item'],['Quantity','Stock'],['MinLevel','Minimum'],['OrderID','Order'],['OrderQty','Order qty'],['Supplier','Supplier'],['UnitPrice','Price'],T('Status','Status')], r.data, function (x) {
    if (x.Action === 'Order') return [h('button', {class:'p', onclick:function () { PREFILL = {itemId:x.ItemID, qty:x.Suggested}; go('orders'); }}, 'Order')];
    if (x.Action === 'Receive') return [h('button', {class:'p', onclick:function () { run('receive_order', {orderId:x.OrderID}, 'Stock received', function () { go('reorder', true); }); }}, 'Receive into stock')];
    return [];
  }));
};
P.reports = async function (v) {
  var r = await call('reports'); if (!r.ok) return note(r.error, 'bad'); var d = r.data;
  var max = d.usage.reduce(function (m, x) { return Math.max(m, x.Quantity); }, 1);
  v.append(h('div', {class:'card grid statsGrid'}, h('div', {}, h('div', {class:'mu'}, 'Total purchase spend'), h('div', {class:'stat'}, d.spend.toFixed(2))),
    h('div', {}, h('div', {class:'mu'}, 'Issue count'), h('div', {class:'stat'}, d.issueCount))),
    tableCard('Usage by item', 'usage-report.csv', [['Item','Item'],['Quantity','Units issued'],['Item','Chart', function (_, x) { return h('div', {class:'barWrap'}, h('div', {class:'bar', style:'width:' + Math.round(x.Quantity / max * 100) + '%'})); }]], d.usage));
};
P.messages = async function (v) {
  var recR = await call('list_recipients'); if (!recR.ok) return note(recR.error, 'bad');
  var recOpts = [{v:'', t:'Select user...'}].concat(recR.data.map(function (u) {
    return {v:u.email, t:u.name + ' (' + u.role + (u.supplier ? ' - ' + u.supplier : '') + ')'};
  }));
  var fm = form([
    {name:'toEmail', label:'Send to', options:recOpts},
    {name:'subject', label:'Subject (optional)', required:false, max:100},
    {name:'body', label:'Message', max:500}
  ], 'Send message', function (x) {
    return run('send_message', x, 'Message sent', function () { go('messages', true); });
  });
  v.append(fm);
  var r = await call('list_messages'); if (!r.ok) return note(r.error, 'bad');
  refreshMsgBadge(r.data.unread);
  v.append(
    tableCard('Inbox (' + r.data.unread + ' unread)', 'inbox-messages.csv',
      [['MessageID','ID'],['Date','Date'],['FromName','From'],['FromRole','Role'],['Subject','Subject'],['Body','Message'],T('Status','Status')],
      r.data.inbox,
      function (m) {
        var out = [h('button', {class:'p', onclick:function () {
          var sel = fm.querySelector('select'), inps = fm.querySelectorAll('input');
          sel.value = m.FromEmail;
          if (inps[0]) inps[0].value = m.Subject ? ('Re: ' + m.Subject).slice(0, 100) : '';
          if (inps[1]) inps[1].focus();
        }}, 'Reply')];
        if (!m.ReadAt) {
          out.push(h('button', {onclick:function () { run('mark_read', {messageId:m.MessageID}, 'Marked as read', function () { go('messages', true); }); }}, 'Mark read'));
        }
        return out;
      }),
    tableCard('Sent messages', 'sent-messages.csv',
      [['MessageID','ID'],['Date','Date'],['ToName','To'],['ToRole','Role'],['Subject','Subject'],['Body','Message']],
      r.data.sent)
  );
};
P.users = async function (v) {
  v.append(form([
    {name:'name', label:'Full name'}, {name:'email', label:'Email', type:'email', max:254}, {name:'role', label:'Role', options:opts(ROLES)},
    {name:'supplierName', label:'Vendor name (suppliers only)', required:false},
    {name:'password', label:'Password (10+ chars, upper, lower, number)', type:'password', max:128, auto:'new-password'}
  ], 'Add user', function (x) { return run('add_user', x, 'User added. The user can change the password after signing in.', function () { go('users', true); }); }));
  var r = await call('list_users'); if (!r.ok) return note(r.error, 'bad');
  v.append(h('div', {class:'card'}, table([['Name','Name'],['Email','Email'],['Role','Role'],['SupplierName','Vendor'],['Pages','Pages'],['Active','Active']], r.data, function (u) {
    return [
      h('button', {onclick:function () {
        var np = window.prompt('New password for ' + u.Email + ' (10+ chars, upper, lower, number):');
        if (np) run('reset_password', {email:u.Email, password:np}, 'Password updated for ' + u.Email);
      }}, 'Set password'),
      h('button', {onclick:function () { run('set_user_active', {email:u.Email, active:u.Active !== 'Yes'}, 'User updated', function () { go('users', true); }); }}, u.Active === 'Yes' ? 'Deactivate' : 'Activate')
    ];
  })));
  v.append(h('div', {class:'card'}, h('h3', {}, 'Backup'), h('p', {class:'mu'}, 'All data is in the file inventory.db next to server.py. Copy that file to Google Drive or a USB drive regularly.')));
};
function pwForm() {
  var v = $('#view'); v.textContent = '';
  v.append(h('h2', {}, 'Change password'),
    form([
      {name:'oldPw', label:'Current password', type:'password', max:128, auto:'current-password'},
      {name:'newPw', label:'New password (10+ chars, upper, lower, number)', type:'password', max:128, auto:'new-password'},
      {name:'again', label:'Repeat new password', type:'password', max:128, auto:'new-password'}
    ], 'Save password', async function (x) {
      if (x.newPw !== x.again) return note('The new passwords do not match', 'bad');
      await run('change_password', {oldPw:x.oldPw, newPw:x.newPw}, 'Password changed');
    }));
}

// ---------- Navigation and session UI ----------
async function go(page, keepNote) {
  if (!keepNote) clearNote();
  document.querySelectorAll('#nav button').forEach(function (b) { b.classList.toggle('on', b.dataset.p === page); });
  var v = $('#view'); v.textContent = '';
  if (!ME || MENUS[ME.role].indexOf(page) < 0) return;
  await P[page](v);
}
function refreshMsgBadge(unread) {
  var b = document.querySelector('#nav button[data-p="messages"]');
  if (b) b.textContent = unread > 0 ? ('Messages (' + unread + ')') : 'Messages';
}
function enterApp(user) {
  ME = user; $('#loginBox').hidden = true; $('#app').hidden = false;
  $('#who').textContent = ME.name + ' (' + ME.role + (ME.supplier ? ', ' + ME.supplier : '') + ')';
  var n = $('#nav'); n.textContent = '';
  MENUS[ME.role].forEach(function (p) { n.append(h('button', {'data-p':p, onclick:function () { go(p); }}, TITLES[p])); });
  resetIdle(); go(MENUS[ME.role][0]);
  call('list_messages').then(function (r) { if (r.ok) refreshMsgBadge(r.data.unread); });
}
function resetIdle() { clearTimeout(idleT); idleT = setTimeout(function () { doLogout('Signed out after 30 minutes of inactivity.'); }, IDLE_MS); }
['click','keydown','touchstart'].forEach(function (e) { document.addEventListener(e, function () { if (ME) resetIdle(); }); });
function showPart(which) { $('#signPart').hidden = which !== 'sign'; $('#recPart').hidden = which !== 'rec'; $('#keyBox').hidden = which !== 'key'; }
function showLoginMode() {
  $('#loginBox').hidden = false; $('#app').hidden = true;
  $('#nameRow').hidden = !NEEDS_SETUP; $('#nm').required = NEEDS_SETUP; $('#fgBtn').hidden = NEEDS_SETUP;
  $('#lb').textContent = NEEDS_SETUP ? 'Create Admin account' : 'Sign in';
  $('#lsub').textContent = NEEDS_SETUP ? 'First time setup: create the Admin account. Password needs 10+ characters with upper case, lower case and a number.' : 'Sign in with your email.';
  $('#pw').autocomplete = NEEDS_SETUP ? 'new-password' : 'current-password';
}
function signedOut(msg) {
  ME = null; PREFILL = null; clearTimeout(idleT); $('#view').textContent = ''; $('#nav').textContent = '';
  $('#pw').value = ''; showPart('sign'); showLoginMode(); $('#lerr').textContent = msg || '';
}
async function doLogout(msg) { await call('logout'); signedOut(msg); }
$('#outBtn').addEventListener('click', function () { doLogout('You are signed out.'); });
$('#pwBtn').addEventListener('click', pwForm);
$('#fgBtn').addEventListener('click', function () { $('#rerr').textContent = ''; showPart('rec'); });
$('#bkBtn').addEventListener('click', function () { showPart('sign'); });
$('#keyDone').addEventListener('click', function () { $('#keyText').textContent = ''; NEEDS_SETUP = false; showPart('sign'); showLoginMode(); $('#lerr').textContent = 'Admin created. Please sign in.'; });
$('#lf').addEventListener('submit', async function (e) {
  e.preventDefault();
  var b = $('#lb'); b.disabled = true; $('#lerr').textContent = '';
  if (NEEDS_SETUP) {
    var s = await call('setup', {name:$('#nm').value, email:$('#em').value, password:$('#pw').value});
    b.disabled = false;
    if (!s.ok) { $('#lerr').textContent = s.error; return; }
    $('#pw').value = ''; $('#keyText').textContent = s.data.key; showPart('key'); return;
  }
  var r = await call('login', {email:$('#em').value, password:$('#pw').value});
  b.disabled = false; $('#pw').value = '';
  if (!r.ok) { $('#lerr').textContent = r.error; return; }
  enterApp(r.data.user);
});
$('#rf').addEventListener('submit', async function (e) {
  e.preventDefault(); $('#rerr').textContent = '';
  if ($('#rp').value !== $('#rp2').value) { $('#rerr').textContent = 'The new passwords do not match'; return; }
  var r = await call('recover', {email:$('#re').value, key:$('#rk').value, password:$('#rp').value});
  if (!r.ok) { $('#rerr').textContent = r.error; return; }
  ['#rp', '#rp2', '#rk'].forEach(function (s) { $(s).value = ''; });
  showPart('sign'); showLoginMode(); $('#lerr').textContent = 'Password changed. Please sign in.';
});

// ---------- Start ----------
(async function boot() {
  var r = await call('me');
  if (r.ok) { enterApp(r.data.user); return; }
  NEEDS_SETUP = !!r.needsSetup; showLoginMode();
})();
</script>
</body>
</html>
"""


def main():
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("Office Inventory Tracker is running.")
    print("Open this in Chrome:  http://localhost:%d" % PORT)
    print("Data is saved in: " + DB_FILE)
    print("Keep this window open. Press Ctrl + C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()