# Build en deux etapes : le front est compile dans l'image (dist n'est pas dans git).

# --- 1. UI : Node compile le React ---
FROM node:22-alpine AS ui

WORKDIR /ui
COPY ui/package.json ui/package-lock.json* ./
RUN npm ci --no-audit --no-fund || npm install --no-audit --no-fund
COPY ui/ ./
RUN npm run build

# --- 2. Application Python ---
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8080

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
# le build React vient de l'etage precedent, jamais du disque local
COPY --from=ui /ui/dist ./ui/dist

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["python", "-m", "app.cli", "serve"]
