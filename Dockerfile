# Imagen base oficial liviana y segura
FROM python:3.12-slim

# Evitar archivos .pyc y habilitar salida sin buffer en logs PaaS
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    AGUAVIVA_DB_PATH=/app/data/aguaviva_mvp.db

WORKDIR /app

# Instalar curl para healthcheck nativo y limpiar caché apt
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Instalar dependencias Python primero (aprovecha caché de capas Docker)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar únicamente los artefactos de ejecución del monolito y la PWA
COPY prototipo_aguaviva_mvp.py .
COPY api_aguaviva.py .
COPY static/ ./static/

# Crear directorio de datos persistentes y usuario sin privilegios (OWASP)
RUN mkdir -p /app/data /app/static/modelos \
    && useradd --create-home --shell /bin/bash aguaviva \
    && chown -R aguaviva:aguaviva /app

USER aguaviva

EXPOSE 8000

# Verificación automática de salud y modo WAL de SQLite
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -f http://localhost:${PORT}/api/v1/health || exit 1

# 1 worker obligatorio para SQLite WAL + proxy-headers para terminación HTTPS del PaaS
CMD ["sh", "-c", "uvicorn api_aguaviva:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]