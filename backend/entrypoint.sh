#!/bin/sh
set -e

# Wait for ZAP to be healthy before starting Django (avoid race conditions)
ZAP_HOST="${ZAP_HOST:-zap}"
ZAP_PORT="${ZAP_PORT:-8095}"
ZAP_API_KEY="${ZAP_API_KEY:-changeme}"

wait_for_zap() {
  echo "Waiting for ZAP at http://${ZAP_HOST}:${ZAP_PORT} ..."
  ATTEMPTS=0
  MAX=60   # ~2 minutes total if interval=2s
  while [ $ATTEMPTS -lt $MAX ]; do
    if curl -s -f "http://${ZAP_HOST}:${ZAP_PORT}/JSON/core/view/version/?apikey=${ZAP_API_KEY}" >/dev/null 2>&1; then
      echo "ZAP is ready."
      return 0
    fi
    ATTEMPTS=$((ATTEMPTS+1))
    sleep 2
  done
  echo "ERROR: ZAP did not become ready after $((MAX*2)) seconds." >&2
  return 1
}

# Only wait if ZAP_HOST is configured as a service name (zap) or exists
# This ensures behavior is robust across dev/prod
if [ -n "$ZAP_HOST" ]; then
  if ! wait_for_zap; then
    echo "ZAP health check failed — aborting startup." >&2
    exit 1
  fi
fi

echo "Running migrations..."
python manage.py migrate --noinput

echo "Collecting static..."
python manage.py collectstatic --noinput --clear

# start gunicorn
exec gunicorn vaptmanagement.wsgi:application --bind 0.0.0.0:8000 --workers 3
