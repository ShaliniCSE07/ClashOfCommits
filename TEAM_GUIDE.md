# Team Guide

## Ownership & Branches
| Member | Owns | Branch |
| --- | --- | --- |
| Member 1 | `gateway/` | `feature/gateway-engine` |
| Member 2 | `agent/` | `feature/agent-detection` |
| Member 3 | `dashboard/` | `feature/dashboard` |
| Member 4 | `audit/`, `tests/`, `sandbox/`, `README.md` | `feature/audit-testing` |

## Rules
- `shared/` and root config files (`requirements.txt`, `pytest.ini`, `.gitignore`, `.gitattributes`, `TEAM_GUIDE.md`) are frozen; only Member 1 changes them.
- Keep all changes compatible with `shared/contracts.py` and the tests in `tests/test_contract.py`.
