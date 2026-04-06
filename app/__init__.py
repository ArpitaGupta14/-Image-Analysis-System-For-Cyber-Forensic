"""
Flask Application Factory
"""
import os
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_cors import CORS
from config import Config

db = SQLAlchemy()

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize extensions
    db.init_app(app)
    CORS(app)

    # Ensure required directories exist
    for folder in [app.config['UPLOAD_FOLDER'],
                   app.config['REPORT_FOLDER'],
                   os.path.join(os.path.dirname(__file__), 'ml', 'models'),
                   os.path.join(os.path.dirname(__file__), 'database')]:
        os.makedirs(folder, exist_ok=True)

    # Register blueprints
    from app.routes import main
    app.register_blueprint(main)

    from app.api import api
    app.register_blueprint(api, url_prefix='/api')

    # Add from_json filter for templates
    import json as _json
    @app.template_filter('from_json')
    def from_json_filter(value):
        try:
            return _json.loads(value or '{}')
        except Exception:
            return {}

    # Create database tables
    with app.app_context():
        db.create_all()

    return app
