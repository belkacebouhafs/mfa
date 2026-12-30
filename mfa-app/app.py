"""Portail 2FA local.  Usage : python app.py adduser <nom> | python app.py"""
import getpass, hashlib, secrets, sqlite3, sys, time
from flask import Flask, request, session, redirect, jsonify, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

DB, TTL, MAX_ESSAIS = "users.db", 120, 3
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True)
attente = {}  # utilisateur -> code en cours (en mémoire : un seul processus)
echecs = {}   # ip -> (nombre, heure du dernier échec)


def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS users(nom TEXT PRIMARY KEY, mdp TEXT, token TEXT)")
    return c


def empreinte(token):
    return hashlib.sha256(token.encode()).hexdigest()


def adduser(nom):
    mdp = getpass.getpass("Mot de passe : ")
    token = secrets.token_hex(8)
    with db() as c:
        c.execute("REPLACE INTO users VALUES(?,?,?)",
                  (nom, generate_password_hash(mdp), empreinte(token)))
    print("Clé d'appairage à saisir dans l'iPhone :", token)


PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Portail sécurisé</title>
<style>
:root{color-scheme:light dark}
body{font-family:system-ui,sans-serif;max-width:22rem;margin:12vh auto;padding:0 1rem}
input,button{box-sizing:border-box;width:100%;font:inherit;padding:.7rem;margin:.3rem 0}
button{background:#14555a;color:#fff;border:0;border-radius:4px}
.code{font-size:2rem;text-align:center;letter-spacing:.5rem}
</style>
<h1>{{ titre }}</h1><p role="alert">{{ msg }}</p>
{% if etape == "login" %}
<form method="post"><input name="nom" placeholder="Identifiant" required>
<input name="mdp" type="password" placeholder="Mot de passe" required>
<button>Se connecter</button></form>
{% elif etape == "code" %}
<p>Ouvrez l'application sur votre iPhone et saisissez le code affiché.</p>
<form method="post"><input class="code" name="code" inputmode="numeric" maxlength="6"
 autocomplete="one-time-code" required autofocus><button>Vérifier le code</button></form>
<a href="/">Recommencer</a>
{% else %}<form method="post" action="/logout"><button>Se déconnecter</button></form>{% endif %}
</html>"""


def page(titre, etape, msg=""):
    return render_template_string(PAGE, titre=titre, etape=etape, msg=msg)


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page("Connexion", "login")
    ip = request.remote_addr
    n, quand = echecs.get(ip, (0, 0))
    if n >= 5 and time.time() - quand < 300:
        return page("Connexion", "login", "Trop d'essais. Réessayez dans 5 minutes."), 429
    nom = request.form["nom"]
    with db() as c:
        row = c.execute("SELECT mdp FROM users WHERE nom=?", (nom,)).fetchone()
    if not row or not check_password_hash(row[0], request.form["mdp"]):
        echecs[ip] = (n + 1, time.time())
        return page("Connexion", "login", "Identifiant ou mot de passe incorrect.")
    echecs.pop(ip, None)
    ident = secrets.token_hex(16)
    attente[nom] = {"id": ident, "code": f"{secrets.randbelow(10**6):06d}",
                    "fin": time.time() + TTL, "essais": 0, "ip": ip}
    session.clear()
    session.update(nom=nom, ident=ident)
    return redirect("/code")


@app.route("/code", methods=["GET", "POST"])
def code():
    nom = session.get("nom")
    d = attente.get(nom)
    if not d or d["id"] != session.get("ident") or time.time() > d["fin"]:
        session.clear()
        return page("Connexion", "login", "Demande expirée. Reconnectez-vous.")
    if request.method == "GET":
        return page("Code de vérification", "code")
    if secrets.compare_digest(request.form["code"].encode(), d["code"].encode()):
        del attente[nom]  # code à usage unique
        session.clear()
        session["ok"] = nom
        return redirect("/accueil")
    d["essais"] += 1
    if d["essais"] >= MAX_ESSAIS:
        del attente[nom]
        session.clear()
        return page("Connexion", "login", "Trois codes incorrects. Reconnectez-vous.")
    return page("Code de vérification", "code", "Code incorrect.")


@app.route("/accueil")
def accueil():
    if "ok" not in session:
        return redirect("/")
    return page(f"Bienvenue {session['ok']}", "ok", "Identité confirmée.")


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.get("/api/code")
def api_code():
    """Appelée par l'iPhone toutes les 3 secondes."""
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    with db() as c:
        row = c.execute("SELECT nom FROM users WHERE token=?", (empreinte(token),)).fetchone()
    if not row:
        return jsonify(erreur="Clé d'appairage invalide"), 401
    d = attente.get(row[0])
    reste = int(d["fin"] - time.time()) if d else 0
    if reste <= 0:
        return jsonify(code=None)
    return jsonify(code=d["code"], expire=reste, ip=d["ip"])


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "adduser":
        adduser(sys.argv[2])
    else:
        app.run(host="0.0.0.0", port=8000)
