import pytest

from app import create_app, security
from app.config import TestConfig
from app.extensions import db


@pytest.fixture
def app(tmp_path):
    security._hits.clear()  # reset the in-memory rate limiter between tests
    app = create_app(TestConfig)
    app.config["MODEL_DIR"] = str(tmp_path)  # tests never see real trained models
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()
