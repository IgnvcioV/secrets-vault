# Contributing

Thank you for your interest in contributing to secrets-vault!

## Development Setup

```bash
git clone https://github.com/IgnvcioV/secrets-vault.git
cd secrets-vault
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env  # fill in test values
```

## Commit Conventions

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <description>

Types: feat, fix, docs, style, refactor, test, chore, perf, ci
Scope: api, cli, crypto, db, models, auth, rbac, audit, deps, docker
```

**Examples:**
```
feat(api): add secret version history endpoint
fix(crypto): handle empty plaintext in encrypt()
docs(readme): add Fly.io deployment section
test(audit): add login failure audit event test
```

## Branching Strategy

- `main` — production-ready code; merge only via PR
- `develop` — integration branch; feature branches merge here first
- `feat/<description>` — new features
- `fix/<description>` — bug fixes
- `chore/<description>` — maintenance, dependency updates

## Pull Request Guidelines

1. Branch from `develop`, not `main`
2. All tests must pass: `pytest -v`
3. No ruff warnings: `ruff check src tests`
4. Black-formatted: `black src tests`
5. Coverage must remain ≥ 70%
6. Update `CHANGELOG.md` under `[Unreleased]`
7. Request review from at least one maintainer

## Code Style

- Line length: 100 characters
- Type hints required on all public functions
- Docstrings on all public modules, classes, functions (Google style)
- No `print()` — use `logging`
- No broad `except Exception: pass`

## Running Tests

```bash
pytest -v                              # all tests
pytest tests/unit/ -v                  # unit only
pytest tests/integration/ -v           # integration only
pytest --cov=secrets_vault --cov-report=html  # with HTML coverage report
```

## Security Issues

**Do not open a GitHub issue for security vulnerabilities.** See [SECURITY.md](SECURITY.md).
