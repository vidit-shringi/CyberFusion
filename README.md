# CyberFusion

**AI-assisted multi-source cybersecurity correlation, explainable risk prioritization, incident investigation, and digital forensics.**

CyberFusion is an academic research and defensive-security platform that combines event normalization, transparent detection rules, behavioral anomaly scoring, entity/time-based correlation, vulnerability intelligence, explainable risk scoring, incident evidence, and interactive forensic graph analysis.

> **Project status:** Research and educational prototype. Use only with systems and data that you own or are explicitly authorized to monitor. The included simulator generates synthetic events; CyberFusion does not autonomously block accounts, IP addresses, or systems.

## What it does

Security events from authentication, network, endpoint, application, asset, and vulnerability sources are normalized into a common schema. The processing pipeline then:

1. Evaluates human-readable detection rules (R1–R8).
2. Scores behavioral outliers with Isolation Forest when a trained model is available; otherwise it labels and uses a heuristic bootstrap score.
3. Correlates events by shared entities and temporal proximity.
4. Adds vulnerability context from the NIST NVD CVE API and the CISA Known Exploited Vulnerabilities catalog when available.
5. Fuses the signals into an explainable 0–100 risk score.
6. Creates or updates an incident with contributing events, evidence, timeline, affected entities, reasons, and recommended analyst actions.
7. Builds a relationship graph for visual investigation.

The default risk formula is:

```text
risk = 0.35 × rules + 0.25 × anomaly + 0.20 × correlation + 0.20 × threat_intelligence
```

An incident is opened or updated when the configured threshold is reached (default: 60). The weights and threshold are configurable in the application.

## Architecture

```mermaid
flowchart TD
    A[Security events / simulator] --> B[Validation and normalization]
    B --> C[Detection rules]
    B --> D[Behavioral anomaly scoring]
    B --> E[Entity and time correlation]
    F[NVD CVE / CISA KEV] --> G[Threat-intelligence enrichment]
    C --> H[Explainable risk fusion]
    D --> H
    E --> H
    G --> H
    H --> I[Incident and evidence manager]
    I --> J[(SQLite / PostgreSQL)]
    I --> K[Forensic graph]
    J --> L[FastAPI REST API]
    K --> L
    L --> M[Web SOC console]
```

The application is implemented as a modular monolith. FastAPI serves the REST API and the static web console from the same origin. NetworkX constructs graph data on the backend, and Cytoscape.js renders the interactive graph in the browser.

## Main modules

| Module | Responsibility |
|---|---|
| Event ingestion | Validates and stores normalized security events |
| Rule engine | Applies switchable, weighted rules R1–R8 |
| Anomaly engine | Isolation Forest scoring with an explicitly labelled fallback |
| Correlation engine | Groups related events by user, device, IP, asset, and session within a time window |
| Risk engine | Fuses rule, anomaly, correlation, and intelligence signals into a 0–100 score |
| Incident manager | Tracks evidence, timelines, status, and recommended analyst actions |
| Threat intelligence | Enriches CVEs using NVD and CISA KEV; retains cached data if feeds are unavailable |
| Digital forensics | Connects users, devices, IPs, events, resources, assets, vulnerabilities, and incidents |
| Simulator | Creates reproducible normal and suspicious scenarios using a seed |
| Research evaluation | Compares the rule-only baseline with the full fusion pipeline |
| QuantForensics | Optional experimental post-quantum cryptography benchmark using Open Quantum Safe |

## Technology stack

- **Backend:** Python 3.12, FastAPI, Uvicorn, Pydantic, SQLAlchemy
- **Database:** SQLite for local development; PostgreSQL for deployment
- **Analytics:** NumPy, scikit-learn (Isolation Forest), NetworkX
- **Frontend:** HTML5, CSS3, JavaScript (ES6), Cytoscape.js
- **Security:** bcrypt password hashing, JWT authentication, role-based authorization, input validation, audit logging
- **Intelligence:** NIST NVD CVE API 2.0 and CISA KEV catalog
- **Testing and CI:** pytest, FastAPI TestClient, GitHub Actions, CodeQL
- **Packaging and hosting:** Docker, Docker Compose, Render Blueprint

## Quick start (local)

### Requirements

- Python 3.12 or newer
- Git
- A modern browser
- Docker Desktop (optional, for the containerized setup)

### 1. Get the code

```bash
git clone https://github.com/OWNER/REPOSITORY.git
cd REPOSITORY
```

Replace `OWNER/REPOSITORY` with the repository URL after it has been published.

### 2. Create a virtual environment

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

**Linux / macOS**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
```

### 3. Set local secrets

Generate a unique development secret:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put the generated value in `.env` as `SECRET_KEY`. Change `DEMO_PASSWORD` to a private value for your local demo users. Never commit `.env` or share these values in screenshots, issues, or chat messages.

### 4. Start the application

```bash
python -m uvicorn app.main:app --reload
```

Open:

- Web console: <http://localhost:8000>
- API documentation: <http://localhost:8000/docs>
- Health check: <http://localhost:8000/health>

### Local demo users

When `SEED_DEMO=true` (the default), the first database initialization creates these local demonstration accounts:

| Username | Role |
|---|---|
| `admin` | Administrator |
| `kriti` | Analyst |
| `vidit` | Researcher |

All three use the value configured by `DEMO_PASSWORD`. Set a unique value in `.env`; do not use a public or shared password. The default in the Python settings is intended only for local evaluation and is rejected in production mode.

## Demo walkthrough

1. Sign in as `vidit` and open **Ingest & simulate**.
2. Run a simulation with seed `42` to generate repeatable synthetic normal and attack events.
3. Open **Overview** or **Incidents** and inspect a prioritized incident.
4. Review the risk components, rule hits, evidence, and incident timeline.
5. Open the forensic graph to trace relationships among the involved entities.
6. Use **Evaluation** to compare the rule-only baseline with the fusion pipeline.
7. Use **Vulnerabilities** to inspect cached intelligence or synchronize NVD/CISA data when internet access is available.

## Run with Docker Compose

Docker Compose starts the FastAPI application and PostgreSQL database:

```bash
cp .env.example .env
# Edit .env and set a strong SECRET_KEY, a private DEMO_PASSWORD, and a private POSTGRES_PASSWORD
docker compose up --build
```

Open <http://localhost:8000>. Persistent PostgreSQL data is stored in the `pgdata` Docker volume. To stop the containers:

```bash
docker compose down
```

To remove the database volume as well (destructive):

```bash
docker compose down -v
```

## Deploy from GitHub

GitHub is the source-code and CI/CD home for this project; **GitHub Pages cannot run the FastAPI backend or PostgreSQL database**. The included `render.yaml` is configured for a Docker-based Render web service and a managed PostgreSQL database.

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for the complete repository, Render, Docker, environment-variable, and verification instructions.

## Configuration

All settings can be supplied as environment variables or in a local `.env` file.

| Variable | Purpose |
|---|---|
| `ENVIRONMENT` | `development` or `production`; production validates required secrets |
| `DATABASE_URL` | SQLAlchemy database URL; SQLite locally, PostgreSQL for hosted deployment |
| `SECRET_KEY` | Secret used to sign JWTs; must be unique and at least 32 characters in production |
| `DEMO_PASSWORD` | Password assigned to the seeded local demo users; must be private and at least 16 characters in production when demo seeding is enabled |
| `SEED_DEMO` | Creates demonstration users, assets, cached vulnerability data, and rules on first initialization |
| `TOKEN_MINUTES` | JWT lifetime in minutes (default: 60) |
| `RISK_THRESHOLD` | Risk threshold for incident creation (default: 60) |
| `CORRELATION_WINDOW_MIN` | Event correlation time window in minutes (default: 30) |
| `INTEL_ENABLED` | Enables external threat-intelligence enrichment |
| `NVD_API_KEY` | Optional NVD API key for higher request limits |
| `CORS_ORIGINS` | Comma-separated allowed browser origins |
| `SIM_DEFAULT_SEED` | Default synthetic simulator seed (default: 42) |

See `.env.example` for a complete local template. **Production secrets belong in the hosting provider's secret/environment-variable settings, not in GitHub.**

## Tests and code checks

Install the requirements, then run:

```bash
python -m compileall -q app
python -m pytest -q
node --check frontend/app.js
```

GitHub Actions runs the Python test suite on pushes and pull requests. CodeQL analyzes the Python and JavaScript code on pushes to `main`, pull requests, and its scheduled scan.

## API areas

| Area | Routes |
|---|---|
| Authentication and users | `/api/auth/login`, `/api/auth/me`, `/api/users` |
| Events | `/api/events` |
| Incidents and forensic graph | `/api/incidents`, `/api/incidents/{id}`, `/api/graph/{id}` |
| Assets, vulnerabilities, rules, identities, dashboard | `/api/assets`, `/api/vulns`, `/api/rules`, `/api/identities`, `/api/dashboard` |
| Simulator and research | `/api/research/scenarios`, `/api/research/simulate`, `/api/research/evaluate`, `/api/research/pqc` |

The exact request and response schemas are available from the running OpenAPI page at `/docs`.

## Known limitations

- This is a research and educational prototype, not a replacement for an enterprise SIEM/SOAR platform.
- The project is designed for controlled workloads, not high-volume enterprise telemetry.
- Native collectors for Windows Event Logs, syslog, cloud audit trails, and EDR agents are not included.
- Isolation Forest results depend on the available training data; synthetic-data scores are indicative, not authoritative.
- NVD/CISA enrichment requires external connectivity; cached vulnerability values are used when feeds are unavailable.
- The platform recommends analyst actions and does not perform automated containment.
- QuantForensics is experimental and requires the optional Open Quantum Safe runtime; it is not a production cryptographic implementation or migration tool.

## Repository layout

```text
app/
  api/              FastAPI routes (auth, events, incidents, intelligence, research)
  core/             Configuration and security primitives
  engines/          Rule, anomaly, correlation, and risk engines
  research/         Evaluation and optional QuantForensics benchmark
  services/         End-to-end processing pipeline and threat intelligence
  simulator/        Seeded synthetic event generator
  main.py           Application entry point and static frontend mount
  models.py         SQLAlchemy data models
  schemas.py        Pydantic request/response models
  seed.py           Initial rules, demo users, assets, and cached CVEs
frontend/
  index.html        Web console entry page
  app.css           Application styles
  app.js            Application behavior and API client
  vendor/           Cytoscape.js and Inter font with license notices
tests/              API, engine, and research tests
docs/               Deployment and operations documentation
.github/workflows/  CI and CodeQL workflows
Dockerfile          Container image definition
docker-compose.yml  Local app + PostgreSQL stack
render.yaml         Render Blueprint configuration
requirements.txt    Runtime and test dependencies
```

## Contributors

- **Kriti Purohit** — frontend experience, database design, forensic visualization, vulnerability views, documentation, and testing.
- **Vidit Shringi** — system architecture, FastAPI backend, AI/ML components, event correlation, risk scoring, QuantForensics, and backend testing.

## Third-party asset notices

- Cytoscape.js is distributed under the MIT License; see `frontend/vendor/cytoscape.LICENSE`.
- Inter is distributed under the SIL Open Font License 1.1; see `frontend/vendor/inter/OFL.txt`.

The project itself does not currently declare a separate open-source license. Obtain the project maintainers' agreement before redistributing or incorporating it into another product.
