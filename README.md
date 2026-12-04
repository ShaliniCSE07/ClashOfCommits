# GATEWISE

> **Status:** In Development

A security gateway that checks every tool action an AI assistant tries to take and allows it, asks the user, or blocks it.

## Problem
AI assistants are vulnerable to hidden prompt injection and secret leaks when executing tool calls. GATEWISE inspects each action before execution to prevent unauthorized access and data exposure.

## Tech Stack
- **Backend:** Python, FastAPI, SQLite
- **Frontend:** React
- **AI / Detection:** Ollama with Llama 3.1 8B

## Team & Branches
| Member | Branch |
| --- | --- |
| Member 1 | `feature/gateway-engine` |
| Member 2 | `feature/agent-detection` |
| Member 3 | `feature/dashboard` |
| Member 4 | `feature/audit-testing` |

## Quickstart
```bash
pip install -r requirements.txt
python sandbox/make_pdf.py
python -m pytest
uvicorn gateway.main:app --reload
python -m agent.agent
```
