release: flask --app "app:create_app('production')" db upgrade
web: gunicorn "app:create_app()" --bind 0.0.0.0:$PORT --workers ${WEB_WORKERS:-1} --timeout 120
worker: python -m scripts.worker
scheduler: python -m scripts.scheduler
