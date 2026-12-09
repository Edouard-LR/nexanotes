"""NexaNotes : API de prise de notes (application pédagogique VOLONTAIREMENT vulnérable)."""
from flask import Flask

from . import config, db
from .routes import bp


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(config)
    if test_config:
        app.config.update(test_config)
    db.init_app(app)
    app.register_blueprint(bp)

    @app.after_request
    def ajouter_entetes_securite(response):
        """En-têtes de sécurité HTTP posés sur toutes les réponses, erreurs comprises."""
        # API JSON : aucune ressource à charger, aucun affichage dans un cadre, aucun formulaire.
        # base-uri et form-action n'héritent pas de default-src : il faut les fixer (ZAP 10055)
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        # Anti-clickjacking pour les navigateurs qui ignorent frame-ancestors
        response.headers["X-Frame-Options"] = "DENY"
        # Le navigateur ne devine pas le type de contenu (pas de MIME sniffing)
        response.headers["X-Content-Type-Options"] = "nosniff"
        # Aucune fonctionnalité sensible du navigateur n'est utilisable
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Referrer-Policy"] = "no-referrer"
        # Des notes personnelles ne doivent pas être conservées par un cache partagé
        response.headers["Cache-Control"] = "no-store"
        return response

    return app
