"""Fabrique de l'application Flask : VERSION SÉCURISÉE (branche secure)."""
import datetime as dt
import os

from flask import Flask, flash, redirect, render_template, request, url_for

from security import keystore

from . import websec

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 Mo (cahier des charges)


def create_app(overrides=None):
    app = Flask(__name__, instance_relative_config=False)
    base = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
    app.config.update(
        DATABASE=os.path.join(base, "app.db"),
        STORAGE_DIR=os.path.join(base, "storage"),     # hors de la racine Web (pas sous static/)
        INSTANCE_DIR=os.path.join(base, "instance"),   # secrets locaux, ignorés par Git
        CA_DIR=os.path.join(base, "pki", "ca"),
        MAX_FILE_BYTES=MAX_FILE_BYTES,
        MAX_CONTENT_LENGTH=MAX_FILE_BYTES + 64 * 1024,  # marge pour l'encodage multipart
        # Cookies durcis (V4)
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=os.environ.get("APP_HTTP") != "1",   # HTTPS local par défaut
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="ss_session",
        PERMANENT_SESSION_LIFETIME=dt.timedelta(minutes=websec.SESSION_MINUTES),
    )
    if overrides:
        app.config.update(overrides)

    # Secrets lus depuis l'environnement ou instance/ (V5) : jamais dans le code
    app.secret_key = keystore.secret_key(app.config["INSTANCE_DIR"])
    app.config["MASTER_KEY"] = keystore.master_key(app.config["INSTANCE_DIR"])
    app.config["CA_PASSPHRASE"] = keystore.ca_passphrase(app.config["INSTANCE_DIR"])
    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)

    from . import routes
    app.register_blueprint(routes.bp)

    @app.before_request
    def _before():
        websec.load_session()
        websec.check_csrf()

    @app.context_processor
    def _inject():
        return {"csrf_token": websec.csrf_token}

    @app.after_request
    def _headers(resp):
        # En-têtes de sécurité (V12) : pas de script autorisé, pas d'intégration en iframe
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'none'; style-src 'self'; img-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"   # "no-referrer" fait envoyer Origin: null
        if request.is_secure:
            # HSTS court : environnement local de démonstration (ignoré par le navigateur sur 127.0.0.1)
            resp.headers["Strict-Transport-Security"] = "max-age=3600"
        if request.path != "/static/style.css":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.errorhandler(400)
    def _bad_request(e):
        return render_template("error.html", code=400,
                               message=getattr(e, "description", "Requête invalide.")), 400

    @app.errorhandler(403)
    def _forbidden(e):
        return render_template("error.html", code=403,
                               message="Accès refusé : ce fichier ne vous appartient pas "
                                       "et ne vous a pas été partagé."), 403

    @app.errorhandler(404)
    def _not_found(e):
        return render_template("error.html", code=404, message="Page introuvable."), 404

    @app.errorhandler(413)
    def _too_large(e):
        websec.log("upload", "REJECTED trop volumineux")
        flash("Fichier refusé : 10 Mo maximum.")
        return redirect(url_for("main.upload"))

    @app.errorhandler(500)
    def _server_error(e):
        # message générique : aucune trace ni requête SQL affichée (V7, V14)
        return render_template("error.html", code=500,
                               message="Erreur interne. L'incident a été journalisé."), 500

    return app
