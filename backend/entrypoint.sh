#!/bin/sh
set -e

# wait for migrations etc. (simple approach)
echo "Running migrations..."
python manage.py migrate --noinput

echo "Collecting static..."
python manage.py collectstatic --noinput --clear

# start gunicorn
exec gunicorn vaptmanagement.wsgi:application --bind 0.0.0.0:8000 --workers 3
