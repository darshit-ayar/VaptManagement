FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies FIRST
# We need build-base, pkgconfig, and cairo/pango for compiling pycairo/xhtml2pdf
RUN apk add --no-cache \
    build-base \
    python3-dev \
    pkgconfig \
    cairo-dev \
    pango-dev \
    gdk-pixbuf-dev \
    nmap \
    nmap-scripts \
    libffi-dev \
    musl-dev \
    jpeg-dev \
    zlib-dev \
    linux-headers \
    curl

COPY backend/requirements.txt /app/requirements.txt
RUN pip install --upgrade pip && pip install -r /app/requirements.txt

COPY backend /app

COPY backend/entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

EXPOSE 8000

CMD ["/app/entrypoint.sh"]
