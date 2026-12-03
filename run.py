"""Lance la version sécurisée en HTTPS local : https://127.0.0.1:5443

Le certificat du serveur est émis par l'AC locale (python init_db.py).
Pour lancer en HTTP simple (déconseillé, cookies non Secure) : définir APP_HTTP=1.
"""
import os

from werkzeug.serving import WSGIRequestHandler

from app import create_app

# Ne pas révéler « Werkzeug/x.y Python/x.y » dans l'en-tête Server (alerte ZAP)
WSGIRequestHandler.server_version = "SecureShare"
WSGIRequestHandler.sys_version = ""

app = create_app()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5443"))
    if os.environ.get("APP_HTTP") == "1":
        app.run(host="127.0.0.1", port=port, debug=False)
    else:
        inst = app.config["INSTANCE_DIR"]
        cert = os.path.join(inst, "server.cert.pem")
        key = os.path.join(inst, "server.key.pem")
        if not os.path.exists(cert):
            raise SystemExit("Certificat serveur absent : lancez d'abord python init_db.py")
        # debug=False : pas de console Werkzeug ni de trace affichée (V14)
        app.run(host="127.0.0.1", port=port, debug=False, ssl_context=(cert, key))
