import os

if __name__ == "__main__":
    os.environ.setdefault("FLASK_ENV", "development")

from app import create_app

app = create_app()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG", "").strip().lower() in ("1", "true", "yes"), port=5000)
