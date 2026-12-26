"""E-commerce Web App - signup, login, search, cart, orders, admin."""
import os
import secrets
import sqlite3

from flask import Flask, abort, redirect, request, session
from markupsafe import escape
from werkzeug.security import check_password_hash, generate_password_hash

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "shop.db")
KEY = os.path.join(HERE, "shop_secret.txt")

# Secret key is created once on the server, never stored in the code
if not os.path.exists(KEY):
    with open(KEY, "w") as f:
        f.write(secrets.token_hex(32))

app = Flask(__name__)
with open(KEY) as f:
    app.secret_key = f.read()
app.config["SESSION_COOKIE_NAME"] = "shop_session"


def query(sql, args=()):
    con = sqlite3.connect(DB, timeout=10)
    try:
        with con:  # commit on success, roll back on error
            return con.execute(sql, args).fetchall()
    finally:
        con.close()  # always release the lock, even after an error


query("""CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL)""")
query("""CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY,
    name TEXT UNIQUE NOT NULL,
    category TEXT NOT NULL,
    price REAL NOT NULL)""")
for item in [("Keyboard", "Computer", 750), ("Mouse", "Computer", 400),
             ("Headphone", "Audio", 1200), ("Speaker", "Audio", 1800)]:
    query("INSERT OR IGNORE INTO products (name, category, price) VALUES (?, ?, ?)", item)


query("""CREATE TABLE IF NOT EXISTS orders (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL,
    created TEXT DEFAULT CURRENT_TIMESTAMP)""")
query("""CREATE TABLE IF NOT EXISTS order_items (
    order_id INTEGER REFERENCES orders(id),
    product_id INTEGER REFERENCES products(id),
    qty INTEGER NOT NULL,
    price REAL NOT NULL)""")


if "status" not in [col[1] for col in query("PRAGMA table_info(orders)")]:
    query("ALTER TABLE orders ADD COLUMN status TEXT DEFAULT 'Placed'")

ADMIN_FILE = os.path.join(HERE, "shop_admin.txt")  # holds the admin username
STATUSES = ("Placed", "Shipped", "Delivered")


def is_admin():
    if "user" not in session or not os.path.exists(ADMIN_FILE):
        return False
    with open(ADMIN_FILE) as f:
        return session["user"] == f.read().strip()


@app.before_request
def csrf_check():
    if request.method == "POST":
        if request.form.get("token") != session.get("token") or not session.get("token"):
            abort(400)


def token():
    session.setdefault("token", secrets.token_hex(16))
    return f"<input type='hidden' name='token' value='{session['token']}'>"


def page(body):
    root = request.script_root  # '/shop' when mounted
    if "user" in session:
        nav = (f"Hi {escape(session['user'])} <form method='post' action='{root}/logout' "
               f"style='display:inline'>{token()}<button>Logout</button></form>"
               f" | <a href='{root}/cart'>Cart</a> | <a href='{root}/orders'>My Orders</a>")
        if is_admin():
            nav += f" | <a href='{root}/admin'>Admin</a>"
    else:
        nav = f"<a href='{root}/login'>Login</a> | <a href='{root}/signup'>Signup</a>"
    return ("<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<p><a href='{root}/'>Shop</a> | {nav}</p>"
            f"<p style='color:red'>{escape(request.args.get('error', ''))}</p>" + body)


@app.route("/")
def home():
    q = request.args.get("q", "")
    html = (f"<h2>Products</h2><form><input name='q' value='{escape(q)}' "
            "placeholder='Name or category'> <button>Search</button></form>")
    for pid, name, category, price in query(
            "SELECT id, name, category, price FROM products WHERE name LIKE ? OR category LIKE ?",
            (f"%{q}%", f"%{q}%")):
        html += f"<p>{escape(name)} | {escape(category)} | Rs.{price:.0f}</p>"
        if "user" in session:
            html += (f"<form method='post' action='{request.script_root}/cart/add/{pid}'>"
                     f"{token()}<button>Add to Cart</button></form>")
    return page(html)


def form(title, action):
    return page(f"""<h2>{title}</h2>
    <form method='post' action='{request.script_root}/{action}'>{token()}
    <p><input name='username' placeholder='Username' required></p>
    <p><input name='password' type='password' placeholder='Password (min 6)' minlength='6' required></p>
    <button>{title}</button></form>""")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return form("Signup", "signup")
    name = request.form["username"].strip()
    password = request.form["password"]
    if not name or len(password) < 6:
        return redirect(request.script_root + "/signup?error=Check username and password")
    try:
        query("INSERT INTO users (username, password) VALUES (?, ?)",
              (name, generate_password_hash(password)))
    except sqlite3.IntegrityError:
        return redirect(request.script_root + "/signup?error=Username already taken")
    session["user"] = name
    return redirect(request.script_root + "/")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return form("Login", "login")
    name = request.form["username"].strip()
    row = query("SELECT password FROM users WHERE username = ?", (name,))
    if not row or not check_password_hash(row[0][0], request.form["password"]):
        return redirect(request.script_root + "/login?error=Wrong username or password")
    session["user"] = name
    return redirect(request.script_root + "/")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(request.script_root + "/")


def cart_rows():
    """Cart is kept in the session as {product_id: qty}; prices come from the DB."""
    rows = []
    for pid, qty in session.get("cart", {}).items():
        found = query("SELECT name, price FROM products WHERE id = ?", (int(pid),))
        if found:
            rows.append((int(pid), found[0][0], found[0][1], qty))
    return rows


@app.route("/cart/add/<int:pid>", methods=["POST"])
def cart_add(pid):
    if "user" not in session:
        return redirect(request.script_root + "/login")
    cart = session.get("cart", {})
    cart[str(pid)] = cart.get(str(pid), 0) + 1
    session["cart"] = cart
    return redirect(request.script_root + "/cart")


@app.route("/cart/remove/<int:pid>", methods=["POST"])
def cart_remove(pid):
    cart = session.get("cart", {})
    cart.pop(str(pid), None)
    session["cart"] = cart
    return redirect(request.script_root + "/cart")


@app.route("/cart")
def cart_view():
    if "user" not in session:
        return redirect(request.script_root + "/login")
    root = request.script_root
    rows = cart_rows()
    html = "<h2>Cart</h2>"
    if not rows:
        return page(html + "<p>Your cart is empty.</p>")
    for pid, name, price, qty in rows:
        html += (f"<p>{escape(name)} x {qty} = Rs.{price * qty:.0f}</p>"
                 f"<form method='post' action='{root}/cart/remove/{pid}'>{token()}"
                 "<button>Remove</button></form>")
    total = sum(price * qty for _, _, price, qty in rows)
    html += (f"<h3>Total: Rs.{total:.0f}</h3><form method='post' action='{root}/checkout'>"
             f"{token()}<button>Place Order (demo, no payment)</button></form>")
    return page(html)


@app.route("/checkout", methods=["POST"])
def checkout():
    rows = cart_rows()
    if "user" not in session or not rows:
        return redirect(request.script_root + "/cart")
    con = sqlite3.connect(DB)
    with con:  # one transaction: the whole order is saved, or nothing
        order_id = con.execute("INSERT INTO orders (username) VALUES (?)",
                               (session["user"],)).lastrowid
        con.executemany("INSERT INTO order_items VALUES (?, ?, ?, ?)",
                        [(order_id, pid, qty, price) for pid, _, price, qty in rows])
    con.close()
    session.pop("cart", None)
    return redirect(request.script_root + "/orders")


@app.route("/orders")
def order_history():
    if "user" not in session:
        return redirect(request.script_root + "/login")
    html = "<h2>My Orders</h2>"
    for oid, created, status, total in query("""
            SELECT o.id, o.created, o.status, SUM(i.qty * i.price)
            FROM orders o JOIN order_items i ON i.order_id = o.id
            WHERE o.username = ? GROUP BY o.id ORDER BY o.id DESC""", (session["user"],)):
        html += f"<p>Order #{oid} | {created[:10]} | Rs.{total:.0f} | {status}</p>"
    return page(html)


@app.route("/admin")
def admin():
    if not is_admin():
        abort(403)
    root = request.script_root
    html = (f"<h2>Admin</h2><h3>Add Product</h3><form method='post' action='{root}/admin/add'>{token()}"
            "<p><input name='name' placeholder='Name' required></p>"
            "<p><input name='category' placeholder='Category' required></p>"
            "<p><input name='price' type='number' min='1' placeholder='Price' required></p>"
            "<button>Add</button></form><h3>Prices</h3>")
    for pid, name, price in query("SELECT id, name, price FROM products"):
        html += (f"<form method='post' action='{root}/admin/price/{pid}'>{token()}{escape(name)} "
                 f"<input name='price' type='number' min='1' value='{price:.0f}' style='width:90px'> "
                 "<button>Save</button></form>")
    html += "<h3>All Orders</h3>"
    for oid, user, status in query("SELECT id, username, status FROM orders ORDER BY id DESC"):
        html += (f"<form method='post' action='{root}/admin/status/{oid}'>{token()}"
                 f"#{oid} {escape(user)} <select name='status'>")
        for st in STATUSES:
            html += f"<option{' selected' if st == status else ''}>{st}</option>"
        html += "</select> <button>Update</button></form>"
    return page(html)


@app.route("/admin/add", methods=["POST"])
def admin_add():
    if not is_admin():
        abort(403)
    f = request.form
    try:
        query("INSERT INTO products (name, category, price) VALUES (?, ?, ?)",
              (f["name"].strip(), f["category"].strip(), float(f["price"])))
    except sqlite3.IntegrityError:
        return redirect(request.script_root + "/admin?error=Product already exists")
    return redirect(request.script_root + "/admin")


@app.route("/admin/price/<int:pid>", methods=["POST"])
def admin_price(pid):
    if not is_admin():
        abort(403)
    price = float(request.form["price"])
    if price >= 1:
        query("UPDATE products SET price = ? WHERE id = ?", (price, pid))
    return redirect(request.script_root + "/admin")


@app.route("/admin/status/<int:oid>", methods=["POST"])
def admin_status(oid):
    if not is_admin():
        abort(403)
    if request.form["status"] in STATUSES:
        query("UPDATE orders SET status = ? WHERE id = ?", (request.form["status"], oid))
    return redirect(request.script_root + "/admin")
