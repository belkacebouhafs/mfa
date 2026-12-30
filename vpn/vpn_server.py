"""Serveur VPN avec MFA iPhone (Ubuntu, à lancer en root).
Usage : python vpn_server.py adduser <nom>
        VPN_ENDPOINT=192.168.1.50:51820 python vpn_server.py"""
import getpass, hashlib, os, re, secrets, sqlite3, subprocess, sys, threading, time
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

DB, IFACE = "vpn_users.db", "wg0"
TTL, SESSION, MAX_ECHECS, BLOCAGE = 60, 8 * 3600, 3, 300
CLE_PUB = re.compile(r"^[A-Za-z0-9+/]{43}=$")
app = Flask(__name__)
demandes = {}  # secret du client -> demande en cours ou session active
actifs = {}    # utilisateur -> {"pub": clé publique WireGuard}
echecs = {}    # ip ou utilisateur -> (nombre, heure du dernier échec)
verrou = threading.Lock()


def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS users"
              "(nom TEXT PRIMARY KEY, mdp TEXT, token TEXT, idx INTEGER)")
    return c


def empreinte(token):
    return hashlib.sha256(token.encode()).hexdigest()


def wg(*args):
    return subprocess.run(["wg", *args], check=True, capture_output=True, text=True)


def adduser(nom):
    mdp = getpass.getpass("Mot de passe : ")
    token = secrets.token_hex(8)
    with db() as c:
        row = c.execute("SELECT idx FROM users WHERE nom=?", (nom,)).fetchone()
        idx = row[0] if row else c.execute(
            "SELECT COALESCE(MAX(idx),1)+1 FROM users").fetchone()[0]
        c.execute("REPLACE INTO users VALUES(?,?,?,?)",
                  (nom, generate_password_hash(mdp), empreinte(token), idx))
    print(f"Adresse VPN : 10.8.0.{idx}\nClé d'appairage à saisir dans l'iPhone : {token}")


def bloque(cle, maximum=MAX_ECHECS):
    n, quand = echecs.get(cle, (0, 0))
    return n >= maximum and time.time() - quand < BLOCAGE


def echec(cle):
    echecs[cle] = (echecs.get(cle, (0, 0))[0] + 1, time.time())


def retirer(nom, pub):
    if actifs.get(nom, {}).get("pub") == pub:
        del actifs[nom]
        try:
            wg("set", IFACE, "peer", pub, "remove")
        except subprocess.CalledProcessError:
            pass


def activer(v):
    ancien = actifs.get(v["nom"])
    if ancien:
        retirer(v["nom"], ancien["pub"])
    wg("set", IFACE, "peer", v["pub"], "allowed-ips", f"10.8.0.{v['idx']}/32",
       "persistent-keepalive", "25")
    actifs[v["nom"]] = {"pub": v["pub"]}
    v["fin"] = time.time() + SESSION  # la session dure jusqu'à cette date


def nettoyer():
    while True:
        time.sleep(30)
        with verrou:
            for k, v in list(demandes.items()):
                if time.time() > v["fin"]:
                    if v["statut"] == "ok":
                        retirer(v["nom"], v["pub"])
                    del demandes[k]


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    nom, pub, ip = str(d.get("nom", "")), str(d.get("pubkey", "")), request.remote_addr
    if bloque(ip, 5) or bloque(nom):
        return jsonify(erreur="Trop d'essais. Réessayez dans 5 minutes."), 429
    if not CLE_PUB.match(pub):
        return jsonify(erreur="Clé publique invalide"), 400
    with db() as c:
        row = c.execute("SELECT mdp, idx FROM users WHERE nom=?", (nom,)).fetchone()
    if not row or not check_password_hash(row[0], str(d.get("mdp", ""))):
        echec(ip)
        return jsonify(erreur="Identifiants incorrects"), 401
    echecs.pop(ip, None)
    choix = secrets.SystemRandom().sample(range(100), 3)
    bon, secret = secrets.choice(choix), secrets.token_hex(16)
    with verrou:
        for k, v in list(demandes.items()):  # une seule demande en attente par utilisateur
            if v["nom"] == nom and v["statut"] is None:
                del demandes[k]
        demandes[secret] = {"nom": nom, "idx": row[1], "pub": pub, "id": secrets.token_hex(8),
                            "choix": choix, "bon": bon, "ip": ip, "statut": None,
                            "fin": time.time() + TTL}
    return jsonify(secret=secret, nombre=f"{bon:02d}", expire=TTL)


@app.get("/api/statut")
def statut():
    v = demandes.get(request.args.get("secret", ""))
    if not v or time.time() > v["fin"]:
        return jsonify(statut="expire")
    if v["statut"] != "ok":
        return jsonify(statut=v["statut"] or "attente")
    return jsonify(statut="ok", adresse=f"10.8.0.{v['idx']}/32", serveur_pub=SERVEUR_PUB,
                   endpoint=ENDPOINT, allowed_ips="10.8.0.0/24")


@app.post("/api/deconnexion")
def deconnexion():
    with verrou:
        v = demandes.pop((request.get_json(silent=True) or {}).get("secret", ""), None)
        if v and v["statut"] == "ok":
            retirer(v["nom"], v["pub"])
    return jsonify(ok=True)


def utilisateur_iphone():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    with db() as c:
        row = c.execute("SELECT nom FROM users WHERE token=?", (empreinte(token),)).fetchone()
    return row[0] if row else None


def en_attente(nom):
    for v in demandes.values():
        if v["nom"] == nom and v["statut"] is None and time.time() < v["fin"]:
            return v


@app.get("/api/demande")  # appelée par l'application iPhone
def api_demande():
    nom = utilisateur_iphone()
    if not nom:
        return jsonify(erreur="Clé invalide"), 401
    v = en_attente(nom)
    if not v:
        return jsonify(demande=None)
    return jsonify(demande=v["id"], choix=v["choix"], ip=v["ip"])  # jamais la bonne réponse


@app.post("/api/reponse")  # appelée par l'application iPhone
def api_reponse():
    nom = utilisateur_iphone()
    if not nom:
        return jsonify(erreur="Clé invalide"), 401
    rep = request.get_json(silent=True) or {}
    with verrou:
        v = en_attente(nom)
        if not v or v["id"] != rep.get("demande"):
            return jsonify(erreur="Demande expirée"), 409
        if rep.get("choix") == v["bon"]:
            try:
                activer(v)
                v["statut"] = "ok"
                echecs.pop(nom, None)
            except subprocess.CalledProcessError:
                v["statut"] = "erreur"
        else:
            v["statut"] = "refus"
            echec(nom)
    return jsonify(accepte=v["statut"] == "ok")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "adduser":
        adduser(sys.argv[2])
    else:
        ENDPOINT = os.environ["VPN_ENDPOINT"]
        SERVEUR_PUB = wg("show", IFACE, "public-key").stdout.strip()
        threading.Thread(target=nettoyer, daemon=True).start()
        app.run(host="0.0.0.0", port=8000)
