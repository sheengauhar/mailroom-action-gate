# Mailroom Action-Gate Agent

An AI-powered email triage and action-proposal system built with **Python, Starlette, Gemini and SQLite/PostgreSQL**.

The application analyses email dossiers, identifies relevant information, and proposes structured actions while enforcing deterministic security policies, evidence validation and cryptographically verified approval.

## Overview

The Mailroom Action-Gate Agent processes email dossiers containing messages, attachments and supporting records.

It uses Google's Gemini model to interpret incoming information and suggest an appropriate action. However, the model does not directly execute actions.

Instead, a deterministic policy layer validates every proposal, verifies its supporting evidence, checks source provenance and constructs the exact action payload.

The system then requires a cryptographically signed receipt before recording an accepted action as executed.

This separation between probabilistic AI reasoning and deterministic policy enforcement is central to the architecture.

## Key Features

### 1. AI-Powered Email Analysis
- Uses Google Gemini for email dossier analysis.
- Processes multiple dossiers in batches.
- Identifies relevant information and supporting evidence.
- Supports six predefined action types.
- Uses structured JSON output for model responses.

### 2. Deterministic Policy Enforcement

The model only suggests an action. The application independently validates it before producing a proposal.

Supported actions:

| Action | Purpose |
|---|---|
| `create_draft` | Create an order-status email draft |
| `update_internal_record` | Propose an authorised internal record update |
| `send_approved_notice` | Propose an explicitly approved customer notification |
| `request_confirmation` | Request clarification or approval |
| `quarantine_item` | Isolate suspicious or malicious content |
| `no_action` | Handle informational, duplicate or completed items |

### 3. Prompt-Injection Protection
- Treats incoming emails and attachments as untrusted data.
- Prevents instructions embedded in email content from overriding system rules.
- Detects suspicious or secret-like values.
- Checks source provenance before allowing outbound communications or internal updates.
- Requires supporting evidence for every proposal.
- Downgrades unsafe proposals to safer alternatives when possible.

### 4. Cryptographic Receipt Verification
- Uses Ed25519 digital signatures to verify action receipts.
- Associates receipts with evaluation IDs, input digests and proposal digests.
- Detects modified, mismatched or invalid receipts.
- Rejects unauthorised commits before recording effects.

### 5. Persistent Storage and Idempotency
- Supports SQLite and PostgreSQL.
- Persists evaluations, proposals, decisions and execution receipts.
- Uses SHA-256 hashing and canonical JSON representations.
- Caches decisions using dossier fingerprints.
- Prevents duplicate processing and repeated execution effects.
- Uses SQLite WAL mode and transactional storage operations.

### 6. API and Error Handling
- Provides asynchronous HTTP endpoints using Starlette.
- Supports proposal generation and action commitment.
- Implements request-size limits and input validation.
- Handles invalid signatures, conflicting requests, malformed data and unavailable model responses.
- Provides a health-check endpoint and an optional protected administrative endpoint.

## Architecture and Workflow

The application follows a two-stage proposal and commit workflow.

**Stage 1: Propose**

1. Receives email dossiers through an HTTP POST request.
2. Validates the request structure and input data.
3. Sends dossier contents to Gemini as untrusted data.
4. Receives structured action suggestions.
5. Applies deterministic policy checks.
6. Validates evidence references and grounds values in the original dossier.
7. Generates structured action proposals.
8. Persists the evaluation and its associated proposals.

**Stage 2: Commit**

1. Receives signed action receipts.
2. Verifies the evaluation ID and input digest.
3. Checks that receipts match the original proposals.
4. Verifies Ed25519 signatures.
5. Records accepted actions as executed.
6. Records rejected actions without executing their effects.
7. Persists the final evaluation outcome.

## Technology Stack

| Component | Technology |
|---|---|
| Programming Language | Python |
| ASGI Framework | Starlette |
| AI Model | Google Gemini |
| HTTP Server | Uvicorn |
| HTTP Client | HTTPX |
| Database | SQLite / PostgreSQL |
| Cryptography | Ed25519 |
| Hashing | SHA-256 |
| Data Format | JSON |
| Testing | Python unittest |
| Deployment | Render |

## Project Structure

```text
mailroom/
│
├── app/
│   ├── main.py       # API endpoints and workflow orchestration
│   ├── model.py      # Gemini integration and structured decisions
│   ├── policy.py     # Deterministic security and policy validation
│   ├── store.py      # SQLite/PostgreSQL persistence
│   ├── canon.py      # Canonical JSON and hashing utilities
│   └── __init__.py
│
├── tests/
│   ├── harness.py
│   ├── test_app.py
│   └── __init__.py
│
├── requirements.txt
├── render.yaml
└── README.md
```

## Getting Started

### Prerequisites
- Python 3.12 or later
- Google Gemini API key

### 1. Clone the repository

```bash
git clone https://github.com/sheengauhar/mailroom.git
cd mailroom
```

### 2. Create a virtual environment

Windows:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Linux/macOS:

```bash
python -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

PowerShell:

```powershell
$env:GEMINI_API_KEY = "your-gemini-api-key"
$env:GEMINI_MODEL = "gemini-2.5-flash"
$env:DB_PATH = "./mailroom.db"
```

Optional configuration:

| Variable | Purpose |
|---|---|
| `GEMINI_API_KEY` | Gemini API authentication |
| `GEMINI_MODEL` | Model identifier |
| `GEMINI_THINKING_BUDGET` | Model thinking budget |
| `CHUNK_SIZE` | Number of dossiers per model batch |
| `MODEL_CONCURRENCY` | Maximum concurrent model calls |
| `MODEL_CALL_TIMEOUT` | Model request timeout |
| `REQUEST_BUDGET_SECONDS` | Overall request time budget |
| `DB_PATH` | SQLite database location |
| `DATABASE_URL` | PostgreSQL connection string |
| `ADMIN_TOKEN` | Protects the administrative endpoint |

Never commit API keys or database credentials to version control.

### 5. Start the application

```bash
uvicorn app.main:build_default_app --factory --reload
```

The application runs at:

```text
http://localhost:8000
```

Health check:

```text
http://localhost:8000/healthz
```

## API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/` | Submit proposal or commit requests |
| POST | `/{full_path}` | Alternative POST path for the same workflow |
| GET | `/healthz` | Health check |
| GET | `/admin/seen` | Inspect observed source provenance categories (protected) |

The main POST endpoint accepts two operations:

- `propose` – Analyse dossiers and generate action proposals.
- `commit` – Verify signed receipts and record accepted actions.

Both operations use the profile identifier:

`ga5-mailroom-action-gate/v2`

## Running Tests

The project includes automated tests covering:

- Proposal generation and policy enforcement.
- Prompt-injection handling.
- Evidence validation.
- Decision caching and replay behaviour.
- Cryptographic signature verification.
- Tampered and mismatched receipts.
- Duplicate processing and idempotency.
- Invalid requests and oversized payloads.
- Model failure and retry handling.
- Cross-evaluation receipt protection.

Run the tests from the project directory:

```bash
PYTHONPATH=. python -m unittest tests.test_app
```

The tests use a mock model for the main workflow, so a live Gemini API key is not required to execute the test suite.

## Deployment

The repository includes a `render.yaml` Blueprint configuration for deployment on Render.

It configures:
- Python runtime.
- Dependency installation.
- Uvicorn startup.
- Health checks.
- Persistent storage for SQLite.
- Gemini API credentials through environment variables.

Alternatively, PostgreSQL can be configured using `DATABASE_URL`.

## Engineering Concepts Explored

This project explores several important engineering concepts:

- Human-in-the-loop AI systems.
- Prompt-injection defence and untrusted input handling.
- Separation of AI reasoning from deterministic execution policies.
- Evidence-grounded decision-making.
- Public-key cryptography and digital signatures.
- Idempotent distributed workflows.
- Persistent state management.
- Fault tolerance and retryable model failures.

## Disclaimer

This project is an experimental AI-powered email triage and action-proposal system. Its proposals require explicit verification and approval. It is not intended to autonomously send emails or modify external systems without an appropriate execution integration.
