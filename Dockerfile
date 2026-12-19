# syntax=docker/dockerfile:1
# Multi-stage: o Trivy reportava o setuptools antigo da imagem base
# (70.3.0, CVE-2025-47273 HIGH) mesmo apos remove-lo do filesystem,
# provavelmente a partir do historico/SBOM das camadas do build
# single-stage. Com multi-stage, a imagem final contem apenas o
# venv e a aplicacao copiados do builder -- nenhuma camada do
# builder (nem seu historico de pacotes) vai para o runtime.

# ---------- builder ----------
FROM python:3.15-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt .

# venv isolado em /opt/venv; ferramentas de build atualizadas so
# no builder. A aplicacao Flask nao usa setuptools/wheel em
# runtime (sem pkg_resources no codigo), entao removemos ambos
# do venv antes de copia-lo para a imagem final.
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --upgrade \
         "pip==26.3.1" \
         "setuptools==84.2.1" \
         "wheel==0.48.0" \
    && /opt/venv/bin/pip install --no-cache-dir -r requirements.txt \
    && /opt/venv/bin/pip uninstall -y setuptools wheel \
    && rm -rf /opt/venv/lib/python*/site-packages/setuptools* \
              /opt/venv/lib/python*/site-packages/wheel*

# ---------- runtime ----------
FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PATH="/opt/venv/bin:$PATH" \
    FLASK_APP=todo_project/run.py \
    FLASK_RUN_PORT=5000

WORKDIR /app

# A imagem base slim pode ficar atras das atualizacoes de seguranca do
# Debian (ex.: OpenSSL/glibc HIGH corrigiveis detectados pelo Trivy);
# aplicar os patches disponiveis a cada build.
# Tambem apaga TODOS os wheels embutidos do ensurepip (setuptools e
# pip antigos da imagem base, em qualquer versao do Python); o
# bootstrap ensurepip nao e necessario em runtime.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /usr/local/lib/python*/ensurepip/_bundled/*.whl

# Apenas o venv e a aplicacao entram na imagem final.
COPY --from=builder /opt/venv /opt/venv
COPY todo_project ./todo_project

# Prova: o build FALHA se restar qualquer arquivo setuptools na
# imagem final (runtime ou venv).
RUN test -z "$(find /usr/local /opt/venv -iname '*setuptools*' -print -quit)" \
    && useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app /opt/venv
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/', timeout=4)" || exit 1

CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]
