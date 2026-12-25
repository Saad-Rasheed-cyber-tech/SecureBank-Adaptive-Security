import os

from app import create_app
from app.demo import seed_demo

app = create_app()

if __name__ == "__main__":
    # Demo customers: local development only. Set DEMO_ACCOUNTS=false to turn off.
    if (os.environ.get("DEMO_ACCOUNTS", "true").lower() == "true" and app.config["ENV"] != "production"
            and app.config["OTP_DELIVERY"] == "dev_inbox"):
        with app.app_context():
            app.config["DEMO_ACCOUNT_LIST"] = seed_demo()
    # Development server only. With SQLite one request is handled at a time; use PostgreSQL + gunicorn
    # (see Dockerfile) for concurrent use.
    uses_sqlite = app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite")
    print("Open http://localhost:5000 in your browser")
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=not uses_sqlite)
