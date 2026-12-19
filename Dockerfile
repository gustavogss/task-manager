FROM python:3.15-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    FLASK_APP=todo_project/run.py \
    FLASK_RUN_PORT=5000

WORKDIR /app

# A imagem base slim pode ficar atras das atualizacoes de seguranca do
# Debian (ex.: OpenSSL/glibc HIGH corrigiveis detectados pelo Trivy);
# aplicar os patches disponiveis a cada build.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY todo_project ./todo_project

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/', timeout=4)" || exit 1

CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]
