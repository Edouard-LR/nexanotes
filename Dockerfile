# Étape 1 : build. Les dépendances sont installées dans un environnement isolé
FROM python:3.12-slim AS build
WORKDIR /app
RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Étape 2 : runtime. Seul ce qui est nécessaire à l'exécution est livré
FROM python:3.12-slim
WORKDIR /app

# Correctifs de sécurité Debian publiés après la construction de l'image de base
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur dédié, non root (UID non nul), et dossier inscriptible pour la base SQLite
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && mkdir /data && chown 10001 /data

COPY --from=build /opt/venv /opt/venv
COPY app/ app/
COPY wsgi.py .

ENV PATH="/opt/venv/bin:$PATH" \
    NEXANOTES_DB=/data/nexanotes.db \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

USER 10001
EXPOSE 5000
CMD ["gunicorn", "-b", "0.0.0.0:5000", "wsgi:app"]