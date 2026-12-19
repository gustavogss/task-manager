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
# A imagem base traz setuptools antigo embutido (70.3.0), com
# CVE-2025-47273 (HIGH, corrigida em 78.1.1), CVE-2026-59890
# (MEDIUM, corrigida em 83.0.0) e GHSA-xmj3-9gf7-h52w (LOW,
# corrigida em 84.1.0), detectadas pelo Trivy. Atualizar as
# ferramentas de build para as versoes mais recentes antes de
# instalar as dependencias da aplicacao.
#
# Atualizar nao basta: o wheel antigo continua em
# /usr/local/lib/python*/ensurepip/_bundled/setuptools-*.whl e o
# Trivy o escaneia como pacote Python instalado, reportando a
# 70.3.0 mesmo com a 84.2.1 no site-packages. A aplicacao Flask
# nao usa setuptools/wheel em runtime (sem pkg_resources no
# codigo), entao apos instalar as dependencias removemos ambos
# do runtime e apagamos TODOS os wheels embutidos do ensurepip
# (setuptools e pip antigos, em qualquer versao do Python: 70.3.0
# no 3.15, 80.9.0 no 3.14). O pip instalado permanece funcional;
# apenas o bootstrap ensurepip nao e necessario em runtime. O
# build FALHA se restar qualquer arquivo setuptools na imagem.
RUN pip install --no-cache-dir --upgrade \
      "pip==26.3.1" \
      "setuptools==84.2.1" \
      "wheel==0.48.0" \
    && pip install --no-cache-dir -r requirements.txt \
    && pip uninstall -y setuptools wheel \
    && rm -f /usr/local/lib/python*/ensurepip/_bundled/*.whl \
    && rm -rf /usr/local/lib/python*/site-packages/setuptools* \
              /usr/local/lib/python*/site-packages/wheel* \
    && test -z "$(find /usr/local -iname '*setuptools*' -print -quit)"

COPY todo_project ./todo_project

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/', timeout=4)" || exit 1

CMD ["flask", "run", "--host=0.0.0.0", "--port=5000"]

