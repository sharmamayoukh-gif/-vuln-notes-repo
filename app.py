"""
INTENTIONALLY VULNERABLE Flask app for LOCAL security testing only.

  Bug 1: SQL injection on /login   (string-formatted SQL query)
  Bug 2: Reflected XSS on /search  (user input echoed without escaping)

UI: Tailwind CSS via CDN (needs an internet connection in your browser).

Run:   pip install flask && python app.py
Open:  http://127.0.0.1:5000

Never deploy this. It binds to localhost only.
"""
import logging
import re
import sqlite3
from flask import Flask, request, session, redirect, url_for, render_template_string
from markupsafe import escape

app = Flask(__name__)
app.secret_key = "dev-only-secret"
DB = "notes.db"

# --------------------------------------------------------------------------- #
# Logging (plain text). Passwords are never logged.
# --------------------------------------------------------------------------- #
LOG_PATH = "/var/log/notely.log"
FALLBACK_LOG_PATH = "notely.log"  # used if /var/log isn't writable (not root)
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


def clean(value, limit=200):
    """Make user input safe for a one-line log entry.

    Control characters (newlines, tabs, etc.) are escaped so a crafted username
    or query can't forge extra log lines, and long values are truncated.
    """
    text = _CONTROL_CHARS.sub(lambda m: "\\x%02x" % ord(m.group()), str(value))
    return text[:limit] + ("..." if len(text) > limit else "")


def setup_logging():
    logger = logging.getLogger("notely")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    try:
        handler = logging.FileHandler(LOG_PATH, encoding="utf-8")
    except OSError as e:
        print(f"[notely] Cannot write {LOG_PATH} ({e}); using ./{FALLBACK_LOG_PATH} instead.")
        handler = logging.FileHandler(FALLBACK_LOG_PATH, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    logger.addHandler(handler)
    return logger


log = setup_logging()


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #
def get_db():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            body TEXT NOT NULL
        );
        """
    )
    if not conn.execute("SELECT 1 FROM users").fetchone():
        # Plaintext passwords keep the demo simple (hash them in real apps).
        conn.execute("INSERT INTO users (username, password) VALUES ('alice', 'alicepw')")
        conn.execute("INSERT INTO users (username, password) VALUES ('bob', 'bobpw')")
        conn.execute("INSERT INTO notes (user_id, body) VALUES (1, 'Alice: buy milk')")
        conn.execute("INSERT INTO notes (user_id, body) VALUES (2, 'Bob: finish report')")
    conn.commit()
    conn.close()


# --------------------------------------------------------------------------- #
# Templates (Tailwind via CDN)
# --------------------------------------------------------------------------- #
LOGIN_HTML = """
<!doctype html>
<html lang="en" class="h-full">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Sign in · Notely</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="h-full bg-gradient-to-br from-indigo-50 via-white to-sky-50 text-slate-800 antialiased">
  <main class="min-h-full flex items-center justify-center px-4 py-12">
    <div class="w-full max-w-md">
      <div class="flex flex-col items-center mb-8">
        <div class="h-12 w-12 rounded-xl bg-indigo-600 text-white grid place-items-center text-xl font-bold shadow-lg shadow-indigo-200">N</div>
        <h1 class="mt-4 text-2xl font-semibold tracking-tight">Welcome back to Notely</h1>
        <p class="mt-1 text-sm text-slate-500">Sign in to see your notes</p>
      </div>

      <div class="bg-white rounded-2xl shadow-xl shadow-slate-200/60 ring-1 ring-slate-100 p-8">
        {% if error %}
        <div class="mb-5 rounded-lg bg-red-50 ring-1 ring-red-100 px-4 py-3 text-sm text-red-700">{{ error }}</div>
        {% endif %}
        <form method="post" class="space-y-5">
          <div>
            <label for="username" class="block text-sm font-medium text-slate-700">Username</label>
            <input id="username" name="username" type="text" autocomplete="username"
                   class="mt-1.5 block w-full rounded-lg border-0 px-3.5 py-2.5 text-slate-900 ring-1 ring-inset ring-slate-300 placeholder:text-slate-400 focus:ring-2 focus:ring-inset focus:ring-indigo-600 outline-none"
                   placeholder="alice">
          </div>
          <div>
            <label for="password" class="block text-sm font-medium text-slate-700">Password</label>
            <input id="password" name="password" type="password" autocomplete="current-password"
                   class="mt-1.5 block w-full rounded-lg border-0 px-3.5 py-2.5 text-slate-900 ring-1 ring-inset ring-slate-300 placeholder:text-slate-400 focus:ring-2 focus:ring-inset focus:ring-indigo-600 outline-none"
                   placeholder="••••••••">
          </div>
          <button type="submit"
                  class="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-600 focus:ring-offset-2 transition">
            Sign in
          </button>
        </form>
      </div>

      <div class="mt-6 rounded-xl bg-amber-50 ring-1 ring-amber-100 px-4 py-3 text-xs text-amber-800">
        <p class="font-semibold">Local test app &mdash; intentionally vulnerable</p>
        <p class="mt-1">Demo users: <code class="font-mono">alice / alicepw</code>, <code class="font-mono">bob / bobpw</code></p>
      </div>
    </div>
  </main>
</body>
</html>
"""

# App shell: top navbar + left sidebar. `content` is pre-rendered HTML.
SHELL_HTML = """
<!doctype html>
<html lang="en" class="h-full bg-slate-50">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ title }} · Notely</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="h-full text-slate-800 antialiased">
  <!-- Top navbar -->
  <header class="sticky top-0 z-20 bg-white/90 backdrop-blur border-b border-slate-200">
    <div class="flex h-16 items-center gap-4 px-4 sm:px-6">
      <a href="{{ url_for('notes') }}" class="flex items-center gap-2.5">
        <span class="h-9 w-9 rounded-lg bg-indigo-600 text-white grid place-items-center font-bold">N</span>
        <span class="hidden sm:block text-lg font-semibold tracking-tight">Notely</span>
      </a>

      <form action="{{ url_for('search') }}" method="get" class="flex-1 max-w-xl mx-auto">
        <div class="relative">
          <svg class="pointer-events-none absolute left-3 top-1/2 h-5 w-5 -translate-y-1/2 text-slate-400" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 3.5a5.5 5.5 0 100 11 5.5 5.5 0 000-11zM2 9a7 7 0 1112.45 4.39l3.58 3.58a.75.75 0 11-1.06 1.06l-3.58-3.58A7 7 0 012 9z" clip-rule="evenodd"/></svg>
          <input name="q" type="search" value="{{ q }}" placeholder="Search your notes…"
                 class="block w-full rounded-lg border-0 bg-slate-100 py-2 pl-10 pr-3 text-sm text-slate-900 placeholder:text-slate-500 focus:bg-white focus:ring-2 focus:ring-indigo-600 outline-none">
        </div>
      </form>

      <div class="flex items-center gap-3">
        <div class="hidden sm:flex items-center gap-2">
          <span class="h-8 w-8 rounded-full bg-indigo-100 text-indigo-700 grid place-items-center text-sm font-semibold">{{ username[:1]|upper }}</span>
          <span class="text-sm font-medium">{{ username }}</span>
        </div>
        <a href="{{ url_for('logout') }}" class="rounded-lg px-3 py-1.5 text-sm font-medium text-slate-600 hover:bg-slate-100">Log out</a>
      </div>
    </div>
  </header>

  <div class="flex">
    <!-- Sidebar -->
    <aside class="hidden md:block w-60 shrink-0 border-r border-slate-200 bg-white min-h-[calc(100vh-4rem)]">
      <nav class="p-4 space-y-1">
        <a href="{{ url_for('notes') }}"
           class="flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium {{ 'bg-indigo-50 text-indigo-700' if active == 'notes' else 'text-slate-600 hover:bg-slate-100' }}">
          <svg class="h-5 w-5" viewBox="0 0 20 20" fill="currentColor"><path d="M4 3a2 2 0 00-2 2v10a2 2 0 002 2h12a2 2 0 002-2V5a2 2 0 00-2-2H4zm2 4h8v1.5H6V7zm0 3h8v1.5H6V10zm0 3h5v1.5H6V13z"/></svg>
          All notes
        </a>
        <a href="{{ url_for('search') }}"
           class="flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium {{ 'bg-indigo-50 text-indigo-700' if active == 'search' else 'text-slate-600 hover:bg-slate-100' }}">
          <svg class="h-5 w-5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 3.5a5.5 5.5 0 100 11 5.5 5.5 0 000-11zM2 9a7 7 0 1112.45 4.39l3.58 3.58a.75.75 0 11-1.06 1.06l-3.58-3.58A7 7 0 012 9z" clip-rule="evenodd"/></svg>
          Search
        </a>
      </nav>
      <div class="mx-4 mt-6 rounded-lg bg-amber-50 ring-1 ring-amber-100 p-3 text-xs text-amber-800">
        Intentionally vulnerable app. Local testing only.
      </div>
    </aside>

    <!-- Main content -->
    <main class="flex-1 min-w-0 px-4 py-8 sm:px-8">
      <div class="mx-auto max-w-5xl">
        {{ content|safe }}
      </div>
    </main>
  </div>
</body>
</html>
"""

NOTES_CONTENT = """
<div class="flex items-end justify-between">
  <div>
    <h1 class="text-2xl font-semibold tracking-tight">Your notes</h1>
    <p class="mt-1 text-sm text-slate-500">{{ notes|length }} note{{ '' if notes|length == 1 else 's' }}</p>
  </div>
</div>

<form method="post" action="{{ url_for('add_note') }}"
      class="mt-6 flex flex-col gap-3 rounded-xl bg-white p-4 ring-1 ring-slate-200 shadow-sm sm:flex-row">
  <input name="body" required placeholder="Write a new note…"
         class="flex-1 rounded-lg border-0 px-3.5 py-2.5 text-sm text-slate-900 ring-1 ring-inset ring-slate-300 placeholder:text-slate-400 focus:ring-2 focus:ring-inset focus:ring-indigo-600 outline-none">
  <button class="rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-sm hover:bg-indigo-500 transition">Add note</button>
</form>

{% if notes %}
<ul class="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
  {% for n in notes %}
  <li class="rounded-xl bg-white p-5 ring-1 ring-slate-200 shadow-sm hover:shadow-md transition">
    <p class="text-sm leading-relaxed text-slate-800 break-words">{{ n['body'] }}</p>
    <p class="mt-4 text-xs font-medium text-slate-400">Note #{{ n['id'] }}</p>
  </li>
  {% endfor %}
</ul>
{% else %}
<div class="mt-6 rounded-xl border-2 border-dashed border-slate-200 p-12 text-center text-sm text-slate-500">
  No notes yet. Add your first one above.
</div>
{% endif %}
"""


def shell(content_html, title, active, q=""):
    """Wrap pre-rendered content in the app shell (navbar + sidebar)."""
    return render_template_string(
        SHELL_HTML,
        content=content_html,
        title=title,
        active=active,
        q=q,
        username=session.get("username", ""),
    )


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.route("/")
def index():
    return redirect(url_for("notes" if "user_id" in session else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # VULNERABLE (SQL injection): user input is formatted straight into the query.
        query = (
            "SELECT * FROM users WHERE username = '%s' AND password = '%s'"
            % (username, password)
        )
        try:
            user = get_db().execute(query).fetchone()
        except sqlite3.Error as e:
            log.warning(
                "LOGIN error username=%r ip=%s sql_error=%s",
                clean(username), request.remote_addr, clean(e),
            )
            # Echoes the SQL error + query to help you see the injection (escaped,
            # so this page doesn't add a second, unintended XSS).
            return (
                "<pre style='font-family:monospace;padding:1rem'>"
                f"SQL error: {escape(e)}\nQuery: {escape(query)}</pre>",
                500,
            )

        if user:
            log.info(
                "LOGIN success username=%r ip=%s logged_in_as=%r",
                clean(username), request.remote_addr, user["username"],
            )
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("notes"))
        log.warning("LOGIN failed username=%r ip=%s", clean(username), request.remote_addr)
        error = "Invalid username or password."
    return render_template_string(LOGIN_HTML, error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/notes")
def notes():
    if "user_id" not in session:
        return redirect(url_for("login"))
    rows = get_db().execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY id DESC", (session["user_id"],)
    ).fetchall()
    content = render_template_string(NOTES_CONTENT, notes=rows)  # Jinja autoescapes
    return shell(content, "Notes", "notes")


@app.route("/notes/add", methods=["POST"])
def add_note():
    if "user_id" not in session:
        return redirect(url_for("login"))
    conn = get_db()
    conn.execute(
        "INSERT INTO notes (user_id, body) VALUES (?, ?)",
        (session["user_id"], request.form.get("body", "")),
    )
    conn.commit()
    return redirect(url_for("notes"))


@app.route("/search")
def search():
    if "user_id" not in session:
        return redirect(url_for("login"))
    q = request.args.get("q", "")
    log.info(
        "SEARCH user=%r ip=%s query=%r",
        session.get("username"), request.remote_addr, clean(q),
    )
    rows = get_db().execute(
        "SELECT body FROM notes WHERE user_id = ? AND body LIKE ? ORDER BY id DESC",
        (session["user_id"], f"%{q}%"),
    ).fetchall()

    # VULNERABLE (reflected XSS): q is concatenated into HTML with no escaping.
    content = (
        "<h1 class='text-2xl font-semibold tracking-tight'>"
        f"Results for: {q}"
        "</h1>"
        f"<p class='mt-1 text-sm text-slate-500'>{len(rows)} match{'' if len(rows) == 1 else 'es'}</p>"
    )
    if rows:
        content += "<ul class='mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-3'>"
        for r in rows:
            # Note bodies are escaped; only q (above) is unescaped.
            content += (
                "<li class='rounded-xl bg-white p-5 ring-1 ring-slate-200 shadow-sm'>"
                f"<p class='text-sm leading-relaxed break-words'>{escape(r['body'])}</p></li>"
            )
        content += "</ul>"
    else:
        content += (
            "<div class='mt-6 rounded-xl border-2 border-dashed border-slate-200 "
            "p-12 text-center text-sm text-slate-500'>No notes matched your search.</div>"
        )

    # q is passed to the shell only for pre-filling the search box (autoescaped there).
    return shell(content, "Search", "search", q=q)


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
