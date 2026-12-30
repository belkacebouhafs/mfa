"""Client VPN macOS.  Usage : python3 vpn_client.py http://IP_SERVEUR:8000 <nom>
Prérequis : brew install wireguard-tools"""
import getpass, json, os, shutil, subprocess, sys, tempfile, time
import urllib.error, urllib.request


def appel(base, chemin, corps=None):
    donnees = json.dumps(corps).encode() if corps is not None else None
    req = urllib.request.Request(base + chemin, data=donnees,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def wg(*args, entree=None):
    return subprocess.run(["wg", *args], input=entree, check=True,
                          capture_output=True, text=True).stdout.strip()


def main():
    if len(sys.argv) != 3:
        sys.exit("Usage : python3 vpn_client.py http://IP_SERVEUR:8000 <nom>")
    base, nom = sys.argv[1].rstrip("/"), sys.argv[2]
    wgq = shutil.which("wg-quick")
    if not (shutil.which("wg") and wgq):
        sys.exit("Installez WireGuard : brew install wireguard-tools")

    mdp = getpass.getpass("Mot de passe : ")
    privee = wg("genkey")
    publique = wg("pubkey", entree=privee)
    code, rep = appel(base, "/api/login", {"nom": nom, "mdp": mdp, "pubkey": publique})
    if code != 200:
        sys.exit(rep.get("erreur", "Erreur de connexion"))

    print(f"\n   Touchez ce nombre sur votre iPhone :  {rep['nombre']}\n")
    secret, fin, st = rep["secret"], time.time() + rep["expire"], {}
    while time.time() < fin:
        time.sleep(2)
        _, st = appel(base, f"/api/statut?secret={secret}")
        if st["statut"] != "attente":
            break
    if st.get("statut") != "ok":
        sys.exit(f"Connexion non établie ({st.get('statut', 'expirée')}).")

    dossier = tempfile.mkdtemp()  # dossier privé (droits 700)
    conf = os.path.join(dossier, "vpnmfa.conf")
    with open(os.open(conf, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
        f.write(f"[Interface]\nPrivateKey = {privee}\nAddress = {st['adresse']}\n\n"
                f"[Peer]\nPublicKey = {st['serveur_pub']}\nEndpoint = {st['endpoint']}\n"
                f"AllowedIPs = {st['allowed_ips']}\nPersistentKeepalive = 25\n")
    try:
        subprocess.run(["sudo", wgq, "up", conf], check=True)
        print("Tunnel actif. Ctrl+C pour vous déconnecter.")
        while True:
            time.sleep(1)
    except (KeyboardInterrupt, subprocess.CalledProcessError):
        pass
    finally:
        subprocess.run(["sudo", wgq, "down", conf])
        appel(base, "/api/deconnexion", {"secret": secret})
        os.remove(conf)
        os.rmdir(dossier)
        print("Déconnecté.")


if __name__ == "__main__":
    main()
