release: flask --app "scripts.web:create_app('production')" db upgrade
web: gunicorn "scripts.web:create_app()" --bind 0.0.0.0:$PORT --workers ${WEB_WORKERS:-1} --timeout 120
node: gunicorn "scripts.node:create_app()" --bind 0.0.0.0:${NODE_PORT:-8080} --workers 1 --timeout 120
worker: python -m scripts.worker
scheduler: python -m scripts.scheduler
