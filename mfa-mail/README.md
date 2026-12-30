# Portail web avec 2FA par e-mail (Flask)

## Installation
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    python create_user.py alice alice@exemple.lan

## Lancement
Test local sans serveur mail (le code s'affiche dans la console) :

    MAIL_BACKEND=console python app.py

Avec un serveur SMTP (variables d'environnement) :

    SMTP_HOST=127.0.0.1 SMTP_PORT=1025 MAIL_FROM=portail@exemple.lan HOST=0.0.0.0 python app.py

Variables : SMTP_HOST, SMTP_PORT, SMTP_STARTTLS=1, SMTP_TLS_VERIFY=0|1, SMTP_USER, SMTP_PASSWORD,
MAIL_FROM, HOST, PORT, TLS_CERT/TLS_KEY (HTTPS), COOKIE_SECURE=1 (si HTTPS), OTP_TTL, OTP_MAX_ATTEMPTS.

## Tests
    pip install pytest && pytest -q
