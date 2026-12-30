"""Portail 2FA local.  Usage : python app.py adduser <nom> | python app.py"""
import getpass, hashlib, secrets, sqlite3, sys, threading, time
from flask import Flask, request, session, redirect, jsonify, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

DB, TTL, MAX_ECHECS, BLOCAGE = "users.db", 60, 3, 300
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
app.config.update(SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_HTTPONLY=True)
attente = {}  # utilisateur -> demande en cours (en mémoire : un seul processus)
echecs = {}   # clé -> (nombre, heure du dernier échec)
verrou = threading.Lock()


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


def bloque(cle, maximum=MAX_ECHECS):
    n, quand = echecs.get(cle, (0, 0))
    return n >= maximum and time.time() - quand < BLOCAGE


def echec(cle):
    echecs[cle] = (echecs.get(cle, (0, 0))[0] + 1, time.time())


PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
{% if etape == "attente" %}<meta http-equiv="refresh" content="2">{% endif %}
<title>Portail sécurisé</title>
<style>
:root{color-scheme:light dark}
body{font-family:system-ui,sans-serif;max-width:22rem;margin:12vh auto;padding:0 1rem}
input,button{box-sizing:border-box;width:100%;font:inherit;padding:.7rem;margin:.3rem 0}
button{background:#14555a;color:#fff;border:0;border-radius:4px}
.code{font-size:6rem;font-weight:700;text-align:center;margin:1rem 0}
</style>
<h1>{{ titre }}</h1><p role="alert">{{ msg }}</p>
{% if etape == "login" %}
<form method="post"><input name="nom" placeholder="Identifiant" required>
<input name="mdp" type="password" placeholder="Mot de passe" required>
<button>Se connecter</button></form>
{% elif etape == "attente" %}
<p>Sur votre iPhone, touchez ce nombre :</p>
<p class="code">{{ nombre }}</p><a href="/">Annuler</a>
{% else %}<form method="post" action="/logout"><button>Se déconnecter</button></form>{% endif %}
</html>"""


def page(titre, etape, msg="", nombre=""):
    return render_template_string(PAGE, titre=titre, etape=etape, msg=msg, nombre=nombre)


@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return page("Connexion", "login")
    ip, nom = request.remote_addr, request.form["nom"]
    if bloque(ip, 5) or bloque(nom):
        return page("Connexion", "login", "Trop d'essais. Réessayez dans 5 minutes."), 429
    with db() as c:
        row = c.execute("SELECT mdp FROM users WHERE nom=?", (nom,)).fetchone()
    if not row or not check_password_hash(row[0], request.form["mdp"]):
        echec(ip)
        return page("Connexion", "login", "Identifiant ou mot de passe incorrect.")
    echecs.pop(ip, None)
    choix = secrets.SystemRandom().sample(range(100), 3)  # 3 nombres différents
    ident = secrets.token_hex(16)
    attente[nom] = {"id": ident, "choix": choix, "bon": secrets.choice(choix),
                    "fin": time.time() + TTL, "ip": ip, "statut": None}
    session.clear()
    session.update(nom=nom, ident=ident)
    return redirect("/attente")


@app.get("/attente")
def salle_attente():
    nom = session.get("nom")
    d = attente.get(nom)
    if not d or d["id"] != session.get("ident") or time.time() > d["fin"]:
        session.clear()
        return page("Connexion", "login", "Demande expirée. Reconnectez-vous.")
    if d["statut"] is None:
        return page("Confirmez sur l'iPhone", "attente", nombre=f"{d['bon']:02d}")
    del attente[nom]
    session.clear()
    if d["statut"] == "ok":
        session["ok"] = nom
        return redirect("/accueil")
    return page("Connexion", "login", "Connexion refusée depuis l'iPhone.")


@app.get("/accueil")
def accueil():
    if "ok" not in session:
        return redirect("/")
    return page(f"Bienvenue {session['ok']}", "ok", "Identité confirmée.")


@app.post("/logout")
def logout():
    session.clear()
    return redirect("/")


def utilisateur_iphone():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    with db() as c:
        row = c.execute("SELECT nom FROM users WHERE token=?", (empreinte(token),)).fetchone()
    return row[0] if row else None


@app.get("/api/demande")
def api_demande():
    nom = utilisateur_iphone()
    if not nom:
        return jsonify(erreur="Clé invalide"), 401
    d = attente.get(nom)
    if not d or d["statut"] or time.time() > d["fin"]:
        return jsonify(demande=None)
    # La bonne réponse n'est jamais envoyée à l'iPhone
    return jsonify(demande=d["id"], choix=d["choix"], ip=d["ip"])


@app.post("/api/reponse")
def api_reponse():
    nom = utilisateur_iphone()
    if not nom:
        return jsonify(erreur="Clé invalide"), 401
    rep = request.get_json()
    with verrou:  # une seule réponse par demande
        d = attente.get(nom)
        if not d or d["statut"] or d["id"] != rep.get("demande") or time.time() > d["fin"]:
            return jsonify(erreur="Demande expirée"), 409
        d["statut"] = "ok" if rep.get("choix") == d["bon"] else "refus"
        if d["statut"] == "ok":
            echecs.pop(nom, None)
        else:
            echec(nom)
    return jsonify(accepte=d["statut"] == "ok")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "adduser":
        adduser(sys.argv[2])
    else:
        app.run(host="0.0.0.0", port=8000)
