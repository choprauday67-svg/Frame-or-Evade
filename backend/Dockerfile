FROM python:3.11.18-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv

# GID 10001 is what init_pki.sh grants read access to the backend's keys.
RUN groupadd --gid 10001 foe && useradd --uid 10001 --gid foe --no-create-home foe

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY alembic.ini .
COPY migrations ./migrations
COPY app ./app

USER foe
EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=5s --start-period=60s --start-interval=2s --retries=3 \
  CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=4)"]

# One worker only: the broker allows a single session for the foe-backend identity.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host \"$API_HOST\" --port \"$API_PORT\" --workers 1"]
