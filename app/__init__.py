import os
from flask import Flask
from .db import init_app, init_database
from .routes import register_routes

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def create_app():
    app = Flask(__name__, template_folder='../templates', static_folder='../static')
    app.config['SECRET_KEY'] = os.environ.get('AUTOGUARD_SECRET', 'change-this-demo-secret')
    app.config['BASE_DIR'] = BASE_DIR
    app.config['UPLOAD_DIR'] = os.path.join(BASE_DIR, 'storage', 'uploads')
    app.config['PACKAGE_DIR'] = os.path.join(BASE_DIR, 'storage', 'packages')
    app.config['KEY_DIR'] = os.path.join(BASE_DIR, 'keys')
    os.makedirs(app.config['UPLOAD_DIR'], exist_ok=True)
    os.makedirs(app.config['PACKAGE_DIR'], exist_ok=True)
    os.makedirs(app.config['KEY_DIR'], exist_ok=True)
    init_app(app)
    register_routes(app)
    with app.app_context():
        init_database(app)
    return app
