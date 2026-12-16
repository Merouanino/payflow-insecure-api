# Dockerfile durci — multi-stage, non-root, dépendances runtime épinglées par hash.
# Remplace l'image monolithique root. Mesures avant/après : DECISIONS.md section 4.

# --- Builder : venv avec les seules dépendances runtime, vérifiées par empreinte ---
FROM python:3.12-slim AS builder
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements-runtime.txt /tmp/requirements-runtime.txt
# --require-hashes : refuse tout paquet dont l'empreinte ne correspond pas au lockfile
# --no-deps       : le lockfile est complet, pip n'ajoute rien hors empreintes
RUN pip install --no-cache-dir --require-hashes --no-deps -r /tmp/requirements-runtime.txt \
 && pip uninstall -y pip

# --- Runtime : slim durci, non-root, sans pytest/httpx ni outils d'attaque ---
FROM python:3.12-slim AS runtime
# Applique les correctifs de sécurité Debian en attente sur l'image de base
RUN apt-get update && apt-get upgrade -y \
 && apt-get clean && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 appuser
COPY --from=builder /opt/venv /opt/venv
COPY app /app/app
WORKDIR /app
ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PAYFLOW_DB_PATH=/tmp/payflow.db
USER appuser
EXPOSE 8000
ENTRYPOINT ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
