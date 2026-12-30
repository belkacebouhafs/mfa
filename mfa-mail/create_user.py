"""Crée (ou met à jour) un utilisateur : python create_user.py alice alice@exemple.lan"""
import argparse
import getpass
import sqlite3

from werkzeug.security import generate_password_hash

from app import DB_PATH, init_db

parser = argparse.ArgumentParser()
parser.add_argument("username")
parser.add_argument("email")
args = parser.parse_args()

password = getpass.getpass("Mot de passe : ")
if len(password) < 12:
    raise SystemExit("Mot de passe trop court (12 caractères minimum).")
if password != getpass.getpass("Confirmation : "):
    raise SystemExit("Les mots de passe diffèrent.")

init_db()
with sqlite3.connect(DB_PATH) as con:
    con.execute(
        "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?) "
        "ON CONFLICT(username) DO UPDATE SET email = excluded.email, "
        "password_hash = excluded.password_hash, failed_logins = 0, locked_until = 0",
        (args.username, args.email, generate_password_hash(password)))
print(f"Utilisateur « {args.username} » enregistré.")
