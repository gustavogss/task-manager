# Pipeline DevSecOps no GitHub Actions

Este documento descreve a implementação, no GitHub Actions, da mesma pipeline
que o estudo de caso original executava no GitLab (`.gitlab-ci.yml`), com as
ferramentas e versões atualizadas. As capturas de tela de cada etapa estão na
pasta `images/` e são referenciadas no `README.md`.

> Branch padrão no GitHub: `main` (equivalente à `master` do estudo de caso).
> Os workflows também aceitam `development`, `staging` e `master`.

## Targets da pipeline (BUILD / DEVELOPMENT / HOMOLOGATION)

A execução no GitHub Actions é organizada em três targets, com prefixo
no nome de cada job e um job **Gate** por target consolidando o
resultado. Produção é um quarto estágio protegido, fora dos três
targets, e nunca recebe deploy automático sem aprovação.

| Target | Jobs | Gate / progressão |
|---|---|---|
| `01 - BUILD` | Build Docker + validação de dependências, Qualidade (Ruff + cobertura + format), SonarQube*, revisão de código (reviewdog)*, testes unitários, SAST Bandit, SCA pip-audit, Gitleaks, dependency review* | `01 - BUILD · Gate`: falha/cancelamento de job obrigatório bloqueia DEVELOPMENT |
| `02 - DEVELOPMENT` | Deploy efêmero via compose + healthcheck/logs, testes de integração, funcionais Selenium, testes de APIs HTTP (`tests/api`), regressão (suíte completa) | `02 - DEVELOPMENT · Gate`: só roda após BUILD aprovado; bloqueia HOMOLOGATION |
| `03 - HOMOLOGATION` | Deploy controlado em `staging`†, DAST OWASP ZAP baseline (gate HIGH), auditoria de APIs/headers (`scripts/audit_http.py`), scan da imagem Docker com Trivy (gate HIGH/CRITICAL corrigíveis, action fixada por SHA), validação Prometheus/Grafana + `/metrics` | `03 - HOMOLOGATION · Gate`: só roda após DEVELOPMENT aprovado; bloqueia produção |
| `04 - PRODUCTION` | Deploy GHCR + artefato, monitoramento | Somente push em `main`/`master`, após HOMOLOGATION e aprovação do environment `production` |

\* SonarQube só roda com `SONAR_PROJECT_KEY` configurada; reviewdog e
dependency review só em pull request. † Deploy controlado só em push
em `main`/`staging` ou execução manual, com aprovação do environment
`staging`; a auditoria de homologação (ZAP, headers, Trivy, métricas)
roda em instância efêmera também em PR, sem exigir aprovação — por
isso não há mais jobs "vazios" esperando merge para auditar.

Artefatos por target usam os prefixos `01-build-*`, `02-development-*`,
`03-homologation-*` e `04-production-*`, e o job final **Resumo
consolidado da pipeline** publica a tabela de status dos targets no
resumo da execução e como artefato `pipeline-summary`.

### Dashboard responsivo com sidebar em todos os artefatos

**Todos os artefatos** da pipeline contêm um dashboard HTML
(`*-dashboard.html` ou `dashboard.html`) no mesmo estilo: **sidebar
que abre e fecha** (botão hambúrguer com `aria-expanded`; no desktop
recolhe deslocando o conteúdo, no celular vira gaveta com overlay),
responsivo (celular e desktop, tabelas viram cartões no mobile),
autocontido sem CDN, tema claro/escuro, cartões clicáveis de contagem
por prioridade, busca, filtros por prioridade/ferramenta e **uma
seção por ferramenta** na sidebar e no conteúdo, com contadores por
prioridade e achados ordenados CRÍTICO > ALTO > MÉDIO > SEM
SEVERIDADE > BAIXO > INFO.

Isso vale também para artefatos que antes eram só log/texto/XML:
evidências de build/development/homologação, cobertura, testes
unitários/integração/funcionais/API/regressão, auditoria HTTP,
métricas, deploy e monitoramento — o arquivo original (log, JSON,
XML, SARIF) continua junto quando é necessário para gate, code
scanning ou máquina, mas cada artefato sempre inclui o dashboard HTML.
O artefato consolidado é o **`pipeline-dashboard`**
(`dashboard.html` com todas as ferramentas da execução).

### Relatórios HTML por prioridade

Os relatórios de segurança são entregues em **HTML com os riscos
ordenados por prioridade** (CRÍTICO > ALTO > MÉDIO > SEM SEVERIDADE >
BAIXO), gerados por `scripts/security_report_html.py` (stdlib, sem
dependências) a partir dos JSON/SARIF das ferramentas:

| Artefato | Conteúdo |
|---|---|
| `01-build-bandit-report` | `bandit-report-prioridades.html` + HTML/JSON originais do Bandit |
| `01-build-pip-audit-report` | `pip-audit-report-prioridades.html` + JSON do pip-audit |
| `03-homologation-trivy-html` | `trivy-report-prioridades.html` (todas as prioridades) + JSON + evidência da imagem escaneada |
| `03-homologation-trivy-sarif` | SARIF do gate HIGH/CRITICAL (inalterado) |
| `03-homologation-zap-report` | Relatório HTML nativo do OWASP ZAP |
| `01-build-coverage-report` | `ruff-report-prioridades.html` + `ruff.json` + cobertura |
| `01-build-gitleaks-report` | `gitleaks-report-prioridades.html` + JSON |
| `pipeline-dashboard` | `dashboard.html` responsivo por ferramenta/prioridade + `pipeline-summary.html/.md` |

O build da imagem escaneada pelo Trivy é feito **sem cache**
(`no-cache: true`, `pull: true`): com `cache-from: type=gha` o
BuildKit pode reaproveitar camadas antigas e o scan reporta achados
já corrigidos no Dockerfile (ex.: setuptools antigo do ensurepip).
O artefato inclui `trivy-image-evidence.txt` provando o conteúdo da
imagem efetivamente escaneada.

Esse build de scan também usa **`provenance: false` e `sbom: false`**:
o SBOM/provenance gerado pelo `docker/build-push-action` lista pacotes
da imagem base — incluindo o setuptools 70.3.0 do ensurepip, já
removido do filesystem final — e o Trivy lê esse SBOM
(`AnalyzedBy: sbom`), reprovando por um pacote que não está instalado
(a evidência `pip list` da imagem mostra só o pip). Desativar as
attestations só na imagem efêmera de scan faz o Trivy avaliar o
filesystem final. A imagem publicada no GHCR pelo job de deploy mantém
provenance/SBOM, para rastreabilidade da cadeia de suprimento.

Mesmo assim, o Trivy ainda lia o SBOM das camadas da imagem base
(`AnalyzedBy: sbom` duas vezes — builder e runtime do multi-stage,
run #26). Por isso o job `container-scan` exporta o filesystem final
(`docker create` + `docker export`) e o importa como
`task-manager:scan-final`, imagem de camada única sem histórico nem
SBOM da base; o gate e os relatórios (JSON/HTML dashboard com
sidebar/prioridades e SARIF) rodam sobre `scan-final`, ou seja, sobre
exatamente o que vai rodar em produção. Achado HIGH/CRITICAL
corrigível nesse filesystem continua reprovando a HOMOLOGATION.

Quality gates objetivos: Bandit HIGH, vulnerabilidade conhecida no
pip-audit, segredo detectado pelo Gitleaks, alerta HIGH do ZAP,
HIGH/CRITICAL corrigível no Trivy, falha em teste obrigatório e
quality gate do SonarQube (quando configurado) reprovam o target e
impedem a progressão. A revisão automática (reviewdog) apenas comenta
e bloqueia achado crítico dos scanners; ela não substitui scanner nem
ignora quality gate reprovado.

Environments necessários: `development` (sem aprovação), `staging` e
`production` com **Required reviewers**. O environment antigo
`review` não é mais usado.


## Mapeamento GitLab → GitHub Actions

| Stage GitLab | Job GitLab | Equivalente no GitHub | Gatilho | Artefato |
|---|---|---|---|---|
| build | `build_job` (docker:20.10 + dind) | job `build` em `.github/workflows/ci.yml` (Buildx + cache + smoke test do container) | push/PR | — |
| tests | `tests_unit_job` (python:3.9-slim-buster) | job `test-unit` (Python 3.13) | push/PR | — |
| tests | `tests_integration_job` | job `test-integration` | staging/main/PR/manual | — |
| tests | `tests_functional_job` (Selenium) | job `test-functional` (Selenium + Chromium headless) | staging/main/PR/manual | — |
| sast | `bandit_job` (HTML+JSON, `|| true`) | job `sast-bandit` (HTML+JSON, **gate: falha se houver achado HIGH**) | push/PR | `bandit-report` (7 dias) |
| sast | `dependency_check_job` (imagem antiga) | gate rápido no PR: job `sca-dependency-check` com **pip-audit** (PyPA, ~1 min, falha se houver vulnerabilidade conhecida); varredura profunda: **OWASP Dependency-Check** `owasp/dependency-check:13.0.0` (HTML+JSON+SARIF, `--failOnCVSS 7`, cache da base NVD) no workflow semanal `security.yml` | push/PR (pip-audit); semanal/manual (OWASP) | `pip-audit-report` (7 dias); `dependency-check-semanal` (30 dias) |
| review | `review_deploy_job` (manual, compose review) | job `review` em PRs (compose review + healthcheck, environment `review`) | pull_request | — |
| review | `stop_review_job` (manual) | automático: o runner do GitHub é efêmero e o stack é derrubado ao fim do job | pull_request | — |
| approval | `approval_job` (manual) | **GitHub Environments** com *Required reviewers* (`staging` antes do DAST, `production` antes do deploy) | staging/main | — |
| dast | `dast_job` (ZAP 2.14 baixado via Maven, IP de LAN fixo) | job `dast` (`zaproxy/action-baseline@v0.15.0` contra `http://localhost:5000`, regras em `.zap/rules.tsv`) | staging/main/manual | `zap-report` |
| deploy | `deploy_job` (compose up, master) | job `deploy` (build + push GHCR `latest` + SHA, artefato de deploy, environment `production`) | push em main/master | `deploy-artifact` (30 dias) |
| monitoring | `monitoring_job` (compose Prometheus/Grafana) | job `monitoring` (valida compose + `promtool check config/rules`, artefato de configuração) | push em main/master | `monitoring-config` (30 dias) |

Extras que o GitHub oferece e foram incluídos sem remover nada do original:

- **Qualidade**: job `quality` com Ruff (erros críticos bloqueiam) e cobertura,
  e job `quality-sonar` com **SonarQube** (bugs, code smells, duplicação,
  cobertura e quality gate). O job do Sonar só roda depois da configuração
  descrita em "SonarQube (qualidade de código)" abaixo; sem ela, ele aparece
  como *skipped* e não quebra a pipeline.
- **CodeQL** (SAST adicional para Python): `.github/workflows/codeql.yml`.
- **Secret scan**: Gitleaks no CI e no workflow semanal.
- **Revisão de código**: job `code-review` com **reviewdog** comentando
  inline no PR os achados do Ruff e do Bandit nas linhas adicionadas
  (detalhes em "Revisão de código (reviewdog)" abaixo).
- **Dependency review** em pull requests.
- **Segurança semanal**: `.github/workflows/security.yml` (Bandit, Dependency-Check, Gitleaks e ZAP toda segunda-feira).
- **Dependabot**: `.github/dependabot.yml` para pip, GitHub Actions e Docker, agrupado e com cooldown de 7 dias.

## O que foi modernizado (não copiado cegamente)

- Python 3.9 (buster, sem suporte) → **Python 3.13 slim**; dependências do
  `requirements.txt` atualizadas para as versões mais recentes
  (Flask 3.1.3, Werkzeug 3.1.9, Flask-SQLAlchemy 3.1.1, Flask-WTF 1.3.0,
  WTForms 3.3.2, Jinja2 3.1.6, coverage 7.18.0, python-dotenv 1.2.4,
  prometheus-flask-exporter 0.23.2; Flask-Bcrypt 1.0.1 e Flask-Login 0.6.3
  já eram as mais recentes).
- `docker:20.10` / `docker/compose:1.29.2` → Buildx + Docker Compose v2 do runner.
- ZAP 2.14 baixado manualmente → `zaproxy/action-baseline@v0.15.0` (ZAP stable atual).
- IP de rede local fixo nos alvos de DAST/review → `localhost` no runner.
- Senha do Grafana que estava escrita no `docker-compose.yml` →
  `${GF_SECURITY_ADMIN_PASSWORD:?}` (obrigatória via `.env`/secret; nunca commitar).
- Caminhos de volume do Prometheus apontando para o runner antigo do GitLab →
  `/etc/prometheus/prometheus.yml` e `/etc/prometheus/alert.rules.yml`.
- Imagens fixadas: `prom/prometheus:v3.17.0`, `grafana/grafana:13.4.0`,
  `owasp/dependency-check:13.0.0`.
- Dockerfile com usuário não-root, healthcheck e `.dockerignore`
  (a pasta `brute_force/` não entra na imagem nem na pipeline).

## Configuração única no GitHub

1. **Actions**: Settings → Actions → General → permitir workflows.
2. **Environments** (equivalente ao `approval_job` manual):
   Settings → Environments → criar `development`, `staging` e `production`;
   em `staging` e `production`, marcar **Required reviewers** e adicionar você.
   Sem isso, DAST e deploy rodam sem a pausa de aprovação.
3. **Secrets** (Settings → Secrets and variables → Actions), todos opcionais
   exceto onde indicado:
   - `NVD_API_KEY` (opcional, recomendado): acelera e estabiliza o Dependency-Check.
   - `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_SSH_KEY` (opcionais): só se for
     habilitar o passo de deploy via SSH comentado no job `deploy`.
   - GHCR usa o `GITHUB_TOKEN` automático (permissão `packages: write` só no job de deploy).
4. **No servidor** (deploy/monitoramento): copiar `.env.example` para `.env`,
   preencher `SECRET_KEY` e `GF_SECURITY_ADMIN_PASSWORD`, e rodar
   `docker compose pull && docker compose up -d`.
   Aplicação em `:5000`, Prometheus em `:9090`, Grafana em `:3000`.

## SonarQube (qualidade de código)

O job `quality-sonar` ("Qualidade (SonarQube)") roda a action oficial
`SonarSource/sonarqube-scan-action`, importa a cobertura dos testes
unitários + integração (`coverage.xml`) e em seguida confere o
**quality gate** com `SonarSource/sonarqube-quality-gate-action`:
se o gate falhar (por exemplo, cobertura do código novo abaixo do
limite ou novos bugs/vulnerabilidades), o job fica vermelho.

**Enquanto não configurar, nada quebra:** o job tem a condição
`if: vars.SONAR_PROJECT_KEY != ''`. Sem essa variável, ele é pulado
(*skipped*, neutro) e o restante da pipeline segue normal. A
configuração do projeto fica em `sonar-project.properties` na raiz
(fontes, testes, Python 3.13, relatório de cobertura e exclusões);
a chave do projeto e a organização **não** ficam no arquivo — vêm
das variáveis do repositório.

### Opção A — SonarQube Cloud (recomendada, grátis p/ repo público)

1. Acesse <https://sonarcloud.io>, entre com a conta do GitHub e
   crie/importe a organização e o projeto `task-manager`
   (plano gratuito para repositórios públicos).
2. No projeto criado, anote a **Organization key** e a **Project key**
   mostradas na tela de setup da análise via GitHub Actions.
3. Gere o token: My Account → Security → Generate Token
   (ou use o token mostrado no setup do projeto).
4. No GitHub: repositório → **Settings → Secrets and variables →
   Actions**:
   - aba **Secrets** → New repository secret:
     `SONAR_TOKEN` = token gerado;
   - aba **Variables** → New repository variable:
     `SONAR_PROJECT_KEY` = project key;
     `SONAR_ORGANIZATION` = organization key.
   - `SONAR_HOST_URL` **não** é necessária no Cloud (fica vazia).

### Opção B — SonarQube Server (self-hosted)

1. Suba o SonarQube Server acessível pela internet (o runner do
   GitHub precisa alcançar a URL) e crie o projeto manualmente.
2. Gere um token em My Account → Security.
3. No GitHub (mesmo caminho acima):
   - Secret: `SONAR_TOKEN` = token;
   - Variables: `SONAR_PROJECT_KEY` = chave do projeto criado e
     `SONAR_HOST_URL` = URL do servidor (ex.: `https://sonar.exemplo.com`);
   - `SONAR_ORGANIZATION` não é usada no Server.

Depois de salvar, o próximo push/PR já executa o job. Se o quality
gate ficar vermelho na primeira análise por dívida antiga, ajuste o
gate no Sonar (foco em código novo, padrão "Sonar way") em vez de
remover o job.

## Revisão de código (reviewdog)

O job `code-review` ("Revisão de código (reviewdog)") faz a revisão
automática de cada pull request: ele roda o **Ruff** (qualidade) e o
**Bandit** (segurança) e usa o **reviewdog** (`reviewdog/action-setup`)
para postar os achados como **comentários inline no diff do PR**, só
nas linhas adicionadas (`-filter-mode=added`). Assim, dívida antiga
não polui a revisão — só o código novo é comentado.

Regras do gate:

- Achados críticos do Ruff (`E9`, `F63`, `F7`, `F82` — erro de sintaxe,
  nome indefinido etc.) e achados **HIGH** do Bandit viram severidade
  `ERROR` e **bloqueiam** o job (`-fail-level=error`).
- Os demais achados viram comentário de revisão (`WARNING`/`INFO`)
  sem bloquear.
- Sem achados nas linhas adicionadas, o job passa.
- O job só roda em `pull_request` do próprio repositório (em PR de
  fork o `GITHUB_TOKEN` é somente leitura e não consegue comentar);
  em push para `main` ele é pulado e não afeta o deploy.
- Permissões do job (mínimas): `contents: read`,
  `pull-requests: write` (comentários inline) e `checks: write`.
- Um resumo com a contagem de achados vai para o *job summary* da
  execução, sem comentário extra no PR.

Não precisa configurar nada: usa o `GITHUB_TOKEN` automático.
Complementa o SonarQube (análise profunda + quality gate) com
feedback imediato, linha a linha, dentro da revisão do PR.

## Review, DAST, deploy e monitoramento: GitLab x GitHub

No GitLab self-hosted, review/deploy/monitoramento subiam em máquinas suas e
continuavam no ar. Nos runners hospedados do GitHub, cada job é uma máquina
temporária: o review e o DAST sobem a aplicação, testam e derrubam tudo no
mesmo job — não existe URL pública persistente de review. O deploy publica a
imagem no GHCR e gera o artefato com os arquivos de compose; subir no servidor
é um passo seu (manual ou via SSH com os secrets acima). O monitoramento é
validado na pipeline (`promtool`) e roda de verdade onde o compose de produção
estiver no ar, com as regras de alerta de `alert.rules.yml` (incluindo os
alertas de tentativas de login, como no estudo de caso).

## Observações honestas

- As pastas de testes (`unit`, `integration`, `functional`) hoje contêm apenas
  `__init__.py`: o `unittest discover` roda **0 testes**. A pipeline está
  pronta para os casos reais; adicione testes nessas pastas para os gates
  terem efeito.
- O gate do Dependency-Check (`--failOnCVSS 7`) e o do Bandit (HIGH) podem
  deixar a pipeline vermelha até os achados serem tratados — é o comportamento
  desejado de um gate, diferente do `|| true` original.
- **Por que o OWASP Dependency-Check saiu de cada PR:** a imagem
  `owasp/dependency-check:13.0.0` **não está obsoleta** — é a versão atual.
  A demora (14+ min nas primeiras execuções) vem da sincronização da base
  inteira do NVD a cada rodada sem cache quente e sem `NVD_API_KEY`
  (o NVD limita a taxa de download sem chave). Para não travar cada PR,
  o gate de SCA em push/PR passou a ser o **pip-audit** (ferramenta oficial
  da PyPA, consulta a PyPI Advisory Database/OSV e termina em cerca de
  1 minuto), e o OWASP Dependency-Check continua como varredura profunda
  semanal/manual em `security.yml`, com cache persistente da base NVD e
  suporte ao secret `NVD_API_KEY`. Nenhuma ferramenta do README foi removida;
  só mudou a frequência da mais pesada.
- O script em `brute_force/` **não** faz parte da pipeline e não deve ser
  executado contra nenhum sistema sem autorização; o monitoramento detecta
  esse padrão de ataque pelas regras do Prometheus.
- **Jobs pulados em cascata (corrigido):** jobs sem `if:` recebem
  `success()` implícito, e o GitHub propaga o *skipped* de um job opcional
  (ex.: SonarQube sem `SONAR_PROJECT_KEY`) para todos os jobs seguintes,
  mesmo com o gate do target verde — foi o que pulou DEVELOPMENT e
  HOMOLOGATION inteiros na primeira rodada em PR. Os jobs de
  DEVELOPMENT, HOMOLOGATION e PRODUCTION agora usam condição explícita
  `!cancelled() && needs.<gate>.result == 'success'`: em PR rodam
  DEVELOPMENT e a auditoria de HOMOLOGATION (ZAP, headers, Trivy,
  métricas) em instância efêmera; só o deploy controlado de homologação
  e a produção ficam pulados em PR. Em push na `main`, todos rodam.
