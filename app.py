import os
import sqlite3
from flask import Flask, request, render_template_string, redirect, url_for, session
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.urandom(24)

DB_FILE = "vault_users.db"

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                crypto_key TEXT NOT NULL
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                cipher_text TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        ''')
        conn.commit()

init_db()

# --- الـ HTML المطور بالكامل باستخدام Tailwind CSS والأيقونات ---

HEAD_ELEMENTS = """
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.4.0/css/all.min.css">
    <style>
        body { background: radial-gradient(circle at center, #1e1b4b 0%, #0f172a 100%); }
        .cyber-glow:focus { box-shadow: 0 0 15px rgba(56, 189, 248, 0.5); }
    </style>
"""

LOGIN_HTML = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <title>Login - CyberVault</title>
    {HEAD_ELEMENTS}
</head>
<body class="text-slate-200 min-h-screen flex items-center justify-center p-4">
    <div class="bg-slate-900/80 backdrop-blur-md border border-slate-800 p-8 rounded-2xl shadow-2xl w-full max-w-md transform transition-all hover:scale-[1.01]">
        <div class="text-center mb-8">
            <div class="inline-flex items-center justify-center w-16 h-16 bg-sky-500/10 text-sky-400 rounded-full mb-4 ring-1 ring-sky-500/30">
                <i class="fa-solid fa-shield-halved text-2xl"></i>
            </div>
            <h1 class="text-3xl font-extrabold tracking-tight text-transparent bg-clip-text bg-gradient-to-r query bg-gradient-to-r from-sky-400 to-indigo-400">CyberVault</h1>
            <p class="text-slate-400 text-sm mt-2">Secure your secrets with military-grade encryption</p>
        </div>

        {{% if error %}}
        <div class="bg-red-500/10 border border-red-500/30 text-red-400 p-3 rounded-lg text-sm mb-4 flex items-center gap-2">
            <i class="fa-solid fa-circle-exclamation"></i> {{{{ error }}}}
        </div>
        {{% endif %}}

        <form method="POST" class="space-y-4">
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Username</label>
                <div class="relative">
                    <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500"><i class="fa-solid fa-user"></i></span>
                    <input type="text" name="username" required class="w-full pl-10 pr-4 py-3 bg-slate-950 border border-slate-800 rounded-xl focus:border-sky-500 focus:outline-none transition-all text-slate-200 cyber-glow" placeholder="Enter username">
                </div>
            </div>
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Password</label>
                <div class="relative">
                    <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500"><i class="fa-solid fa-lock"></i></span>
                    <input type="password" name="password" required class="w-full pl-10 pr-4 py-3 bg-slate-950 border border-slate-800 rounded-xl focus:border-sky-500 focus:outline-none transition-all text-slate-200 cyber-glow" placeholder="••••••••">
                </div>
            </div>
            <button type="submit" class="w-full py-3 px-4 bg-gradient-to-r from-sky-500 to-indigo-600 hover:from-sky-600 hover:to-indigo-700 font-bold rounded-xl shadow-lg shadow-sky-500/20 transition-all active:scale-[0.98] mt-6 flex items-center justify-center gap-2">
                Sign In <i class="fa-solid fa-arrow-right text-xs"></i>
            </button>
        </form>
        <div class="text-center mt-6 text-sm text-slate-400">
            Don't have an account? <a href="/register" class="text-sky-400 hover:underline font-semibold">Register here</a>
        </div>
    </div>
</body>
</html>
"""

REGISTER_HTML = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <title>Register - CyberVault</title>
    {HEAD_ELEMENTS}
</head>
<body class="text-slate-200 min-h-screen flex items-center justify-center p-4">
    <div class="bg-slate-900/80 backdrop-blur-md border border-slate-800 p-8 rounded-2xl shadow-2xl w-full max-w-md">
        <div class="text-center mb-8">
            <div class="inline-flex items-center justify-center w-16 h-16 bg-emerald-500/10 text-emerald-400 rounded-full mb-4 ring-1 ring-emerald-500/30">
                <i class="fa-solid fa-user-plus text-2xl"></i>
            </div>
            <h1 class="text-3xl font-extrabold tracking-tight text-transparent bg-clip-text bg-gradient-to-r from-emerald-400 to-teal-400">Create Account</h1>
            <p class="text-slate-400 text-sm mt-2">Join the next generation cipher network</p>
        </div>

        {{% if error %}}
        <div class="bg-red-500/10 border border-red-500/30 text-red-400 p-3 rounded-lg text-sm mb-4 flex items-center gap-2">
            <i class="fa-solid fa-circle-exclamation"></i> {{{{ error }}}}
        </div>
        {{% endif %}}

        <form method="POST" class="space-y-4">
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Choose Username</label>
                <div class="relative">
                    <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500"><i class="fa-solid fa-user"></i></span>
                    <input type="text" name="username" required class="w-full pl-10 pr-4 py-3 bg-slate-950 border border-slate-800 rounded-xl focus:border-emerald-500 focus:outline-none transition-all text-slate-200 cyber-glow" placeholder="Pick a unique username">
                </div>
            </div>
            <div>
                <label class="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">Create Password</label>
                <div class="relative">
                    <span class="absolute inset-y-0 left-0 flex items-center pl-3 text-slate-500"><i class="fa-solid fa-lock"></i></span>
                    <input type="password" name="password" required class="w-full pl-10 pr-4 py-3 bg-slate-950 border border-slate-800 rounded-xl focus:border-emerald-500 focus:outline-none transition-all text-slate-200 cyber-glow" placeholder="••••••••">
                </div>
            </div>
            <button type="submit" class="w-full py-3 px-4 bg-gradient-to-r from-emerald-500 to-teal-600 hover:from-emerald-600 hover:to-teal-700 font-bold rounded-xl shadow-lg shadow-emerald-500/20 transition-all active:scale-[0.98] mt-6">
                Get Started
            </button>
        </form>
        <div class="text-center mt-6 text-sm text-slate-400">
            Already have an account? <a href="/login" class="text-emerald-400 hover:underline font-semibold">Login here</a>
        </div>
    </div>
</body>
</html>
"""

DASHBOARD_HTML = f"""
<!DOCTYPE html>
<html lang="en">
<head>
    <title>Dashboard - CyberVault</title>
    {HEAD_ELEMENTS}
</head>
<body class="text-slate-200 min-h-screen p-4 md:p-8 flex items-center justify-center">
    <div class="bg-slate-900/60 backdrop-blur-md border border-slate-800 rounded-3xl shadow-2xl w-full max-w-4xl overflow-hidden grid grid-cols-1 md:grid-cols-12">
        
        <div class="md:col-span-4 bg-slate-950/50 p-6 border-b md:border-b-0 md:border-r border-slate-800 flex flex-col justify-between">
            <div>
                <div class="flex items-center gap-3 mb-8">
                    <div class="w-10 h-10 bg-sky-500/10 text-sky-400 rounded-xl flex items-center justify-center border border-sky-500/20"><i class="fa-solid fa-terminal"></i></div>
                    <span class="font-bold text-xl text-white tracking-wide">CyberVault v2.0</span>
                </div>
                <div class="p-4 bg-slate-900 rounded-xl border border-slate-800">
                    <p class="text-xs text-slate-400 uppercase tracking-wider font-semibold">Active Session</p>
                    <p class="text-lg font-bold text-white mt-1 flex items-center gap-2">
                        <span class="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span> {{{{ session['username'] }}}}
                    </p>
                </div>
            </div>
            <a href="/logout" class="mt-8 flex items-center justify-center gap-2 py-2.5 px-4 bg-red-500/10 hover:bg-red-500/20 border border-red-500/20 text-red-400 rounded-xl font-medium transition-all text-sm">
                <i class="fa-solid fa-power-off text-xs"></i> Logout Session
            </a>
        </div>

        <div class="md:col-span-8 p-6 md:p-8 space-y-8">
            
            <div class="space-y-4">
                <h2 class="text-lg font-bold text-white flex items-center gap-2"><i class="fa-solid fa-lock text-sky-400"></i> Encrypt Secret Text</h2>
                <form method="POST" action="/encrypt" class="space-y-3">
                    <textarea name="text" required class="w-full p-4 bg-slate-950 border border-slate-800 rounded-xl focus:border-sky-500 focus:outline-none h-24 text-sm resize-none cyber-glow" placeholder="Type or paste any sensitive data here..."></textarea>
                    <button type="submit" class="py-3 px-6 bg-sky-500 hover:bg-sky-600 text-white font-bold rounded-xl shadow-lg shadow-sky-500/10 transition-all flex items-center gap-2 text-sm ml-auto">
                        Encrypt & Generate Cipher
                    </button>
                </form>
                {{% if cipher_result %}}
                <div class="p-4 bg-slate-950 border-l-4 border-sky-500 rounded-r-xl space-y-2 animate-fadeIn">
                    <div class="flex justify-between items-center"><span class="text-xs font-bold text-sky-400 uppercase tracking-wider">Secure Cipher Output:</span></div>
                    <p class="text-xs font-mono bg-slate-900 p-2.5 rounded border border-slate-800/60 select-all break-all text-slate-300">{{{{ cipher_result }}}}</p>
                </div>
                {{% endif %}}
            </div>

            <div class="border-t border-slate-800/60"></div>

            <div class="space-y-4">
                <h2 class="text-lg font-bold text-white flex items-center gap-2"><i class="fa-solid fa-lock-open text-emerald-400"></i> Decrypt Cipher</h2>
                <form method="POST" action="/decrypt" class="space-y-3">
                    <input type="text" name="cipher" required class="w-full p-4 bg-slate-950 border border-slate-800 rounded-xl focus:border-emerald-500 focus:outline-none text-sm cyber-glow" placeholder="Paste the encrypted cipher string here...">
                    <button type="submit" class="py-3 px-6 bg-emerald-500 hover:bg-emerald-600 text-white font-bold rounded-xl shadow-lg shadow-emerald-500/10 transition-all flex items-center gap-2 text-sm ml-auto">
                        Decrypt Payload
                    </button>
                </form>
                {{% if clear_result %}}
                <div class="p-4 bg-slate-950 border-l-4 {{ 'border-red-500' if '[❌]' in clear_result else 'border-emerald-500' }} rounded-r-xl space-y-2">
                    <span class="text-xs font-bold {{ 'text-red-400' if '[❌]' in clear_result else 'text-emerald-400' }} uppercase tracking-wider">Decrypted Data Result:</span>
                    <p class="text-sm font-medium text-slate-100 bg-slate-900 p-3 rounded border border-slate-800/60">{{{{ clear_result }}}}</p>
                </div>
                {{% endif %}}
            </div>

        </div>
    </div>
</body>
</html>
"""

# --- المتحكمات (Routes) وباقي الكود شغال بنفس الذكاء وقاعدة البيانات ---

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")
        user_key = Fernet.generate_key().decode()
        hashed_password = generate_password_hash(password)
        
        try:
            with sqlite3.connect(DB_FILE) as conn:
                cursor = conn.cursor()
                cursor.execute("INSERT INTO users (username, password, crypto_key) VALUES (?, ?, ?)", 
                               (username, hashed_password, user_key))
                conn.commit()
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            error = "This username is already taken. Try another."
            
    return render_template_string(REGISTER_HTML, error=error)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password")
        
        with sqlite3.connect(DB_FILE) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id, password FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            
        if user and check_password_hash(user[1], password):
            session["user_id"] = user[0]
            session["username"] = username
            return redirect(url_for("dashboard"))
        else:
            error = "Incorrect username or password. Access Denied."
            
    return render_template_string(LOGIN_HTML, error=error)

@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))
    return render_template_string(DASHBOARD_HTML)

@app.route("/encrypt", methods=["POST"])
def encrypt():
    if "user_id" not in session:
        return redirect(url_for("login"))
        
    text = request.form.get("text")
    user_id = session["user_id"]
    
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT crypto_key FROM users WHERE id = ?", (user_id,))
        key = cursor.fetchone()[0].encode()
        
    f = Fernet(key)
    cipher_text = f.encrypt(text.encode()).decode()
    
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO secrets (user_id, cipher_text) VALUES (?, ?)", (user_id, cipher_text))
        conn.commit()
        
    return render_template_string(DASHBOARD_HTML, cipher_result=cipher_text)

@app.route("/decrypt", methods=["POST"])
def decrypt():
    if "user_id" not in session:
        return redirect(url_for("login"))
        
    cipher_text = request.form.get("cipher").strip()
    user_id = session["user_id"]
    
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT crypto_key FROM users WHERE id = ?", (user_id,))
        key = cursor.fetchone()[0].encode()
        
    f = Fernet(key)
    try:
        clear_text = f.decrypt(cipher_text.encode()).decode()
    except Exception:
        clear_text = "[❌] Security Alert: Invalid cipher key, text corrupted, or you don't own this secret!"
        
    return render_template_string(DASHBOARD_HTML, clear_result=clear_text)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5001)