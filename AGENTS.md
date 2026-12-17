# AGENTS.md

Guidance for AI coding agents (and humans) working on the OSIDB repository.

## Project Overview

OSIDB (Open Security Issue Database) is an open-source
[PSIRT](https://www.first.org/standards/frameworks/psirts/) tooling framework for
collecting, storing, processing, and providing security vulnerability data.

- **Framework**: Django 5.2 + Django REST Framework (REST API, `openapi.yml` schema)
- **Database**: PostgreSQL with row-level security (RLS) for embargo/sensitivity control
- **Async workloads**: Celery with Redis
- **HTTP server**: Gunicorn (WSGI)
- **Auth**: Kerberos (authentication) + LDAP (authorization)
- **Data sources**: Bugzilla and Jira (collected by autonomous collectors)
- **Runtime**: a set of cooperating containers managed by Podman and podman-compose
- **Python**: 3.12 only (`>=3.12,<3.13`)

## Repository Layout

| Path | Purpose |
|---|---|
| `osidb/` | Core of the service: models, validations, serializers, API views, tests |
| `apps/` | Specialized apps: `ace` (Affect Creation Engine), `bbsync` (Bugzilla backwards sync), `exploits`, `regulatory_reporting`, `sla`, `stats`, `taskman` (Jira task management), `trackers`, `workflows` (Open Security Issue Manager) |
| `collectors/` | Data collectors built on the framework in `collectors/framework/` (`bzimport`, `jiraffe`, `cveorg`, `nvd`, `osv`, `epss`, ...) |
| `config/` | Django settings (`settings_local`, `settings_ci`, `settings_deployed`, `settings_shell`), URLs, WSGI/ASGI, Celery |
| `mk/` | Makefile includes — run `make help` for the full target list |
| `scripts/` | Helper scripts (git hooks, `migrations-check.sh`, `schema-check.sh`, ...) |
| `docs/` | `docs/developer/` (setup, contributing, operations), `docs/user/`, `docs/CHANGELOG.md` |
| `openapi.yml` | Generated OpenAPI schema (drf-spectacular) — do not edit by hand |
| `pyproject.toml` / `uv.lock` | Project dependencies (uv) |
| `tox.ini`, `pytest.ini` | Test environments and pytest configuration |
| `.env` | Local secrets/environment (gitignored — never commit) |

## Development Environment

The Makefile is the local service entrypoint; run `make help` to see all options.

- **Initial setup**: `make dev-env` (installs RPMs, creates the venv, pulls/builds images), then `source .venv/bin/activate` and `make githooks` (strongly recommended). A `.env` file in the repo root is required — see `docs/developer/DEVELOP.md` for the full list of variables.
- **Do not stand up containers manually** (e.g. ad-hoc `podman run` for the database or other services). Use `make start-local-bg` to bring up the whole stack and `make compose-down` to tear it down. These targets handle TLS certificate generation, database init scripts, worktree isolation, and stopping containers from other worktrees.
- **Start/stop**: `make start-local-bg` (whole compose stack, Django at http://localhost:8000), `make stop-local` (stop without deleting), `make compose-down` (delete containers **and** the database).
- **Containers bind-mount the working tree**: local code changes do not require image rebuilds; `make kill_django` or `make restart_django_foreground` is enough to pick them up.
- **Dependencies** are managed with `uv`: project deps live in `pyproject.toml` (`uv.lock` is the lockfile); personal tooling goes in `local-requirements.in`/`local-requirements.txt`. Use `make sync-deps`, `make compile-deps`, and `make upgrade-dep package=<name>==<version>`.
- **Django settings** are selected via `DJANGO_SETTINGS_MODULE`: `config.settings_local` (containers), `config.settings_shell` (local venv shell), `config.settings_ci` (CI).
- **Git worktrees** are supported with isolated containers/volumes per worktree; only one worktree can run at a time (shared ports). See `docs/developer/DEVELOP.md`.

## Common Commands

| Task | Command |
|---|---|
| Start the stack | `make start-local-bg` |
| Django shell in container / locally | `make shell-service` / `make shell-local` |
| Bash in container / locally | `make bash-service` / `make bash-local` |
| Create and apply migrations | `make migrate` (runs `migrations-create` + `migrations-apply` in `osidb-service`) |
| Regenerate OpenAPI schema | `podman exec -it testrunner make update-schema` (run after any API-visible change) |
| Lint (ruff check/isort/format) | `make testrunner.lint` (or `podman exec -it testrunner make lint`) |
| Type check (mypy) | `make testrunner.typecheck` |
| Pre-push check | `make testrunner` (full tox check: secrets, migrations, schema, ruff) |
| Update secrets baseline | `make update-secrets` (audit false positives with `detect-secrets`) |
| Container logs | `podman logs -f osidb-service` |

Note: `make lint`, `make typecheck`, `make checkin`, and friends require Python 3.12 + tox, so they are meant to be run **inside the testrunner container** — prefer the `make testrunner.*` wrappers.

## Testing

OSIDB uses **tox** inside a **testrunner container** (podman). Most tests require a running database and/or web server, so the general path is via `podman exec` into the testrunner container.

- Prefer pytest patterns over `unittest` or Django `TestCase` patterns.
- Store and reuse fixtures in `conftest.py` as much as possible. Avoid defining fixtures in test files unless absolutely necessary.

### Quick Reference

| Scenario | Command |
|---|---|
| Pure unit tests (no DB/server) | `tox -e unit-tests -- path/to/test.py::TestClass` |
| Everything else (general path) | `podman exec -it testrunner tox -e tests -- path/to/test.py::TestClass` |
| All tests | `make testrunner.all-tests-in-parallel` (preferred — much faster) |

**Prefer the parallel entrypoint when running tests**: it distributes tests across all CPU cores with pytest-xdist (`-n auto`) and is much faster than the sequential run. Use `make testrunner.all-tests-in-parallel` for the whole suite, or `podman exec -it testrunner tox -e tests-in-parallel -- <paths>` for a larger selection of test modules. For a single test or test class, the regular (non-parallel) path is fine — parallelism does not help there.

### Running a Specific Test

For most tests (integration, endpoint, anything needing DB or web server):

```bash
podman exec -it testrunner tox -e tests -- osidb/tests/test_foo.py::TestClass
podman exec -it testrunner tox -e tests -- osidb/tests/test_foo.py::TestClass::test_method
```

For pure unit tests that have no DB or web server dependency, tox can be run locally:

```bash
tox -e unit-tests -- osidb/tests/test_foo.py::TestClass
```

### `make testrunner` Entrypoints

Run these from the repo root (they all exec into the testrunner container):

| Target | What it runs |
|---|---|
| `make testrunner` | `make checkin` (secrets, migrations, schema and ruff checks) |
| `make testrunner.all-tests` | Full test suite (`tox -e tests`) |
| `make testrunner.all-tests-in-parallel` | Full test suite in parallel (`tox -e tests-in-parallel`) — **preferred, much faster** |
| `make testrunner.all-unit-tests` | Unit tests for `osidb/` and the `bzimport`, `jiraffe` and `product_definitions` collectors (the target's explicit scope — `apps/` unit tests are not included) |
| `make testrunner.all-integration-tests` | Integration tests only |
| `make testrunner.osidb` | Unit tests for `osidb/` |
| `make testrunner.bzimport` | Unit tests for `collectors/bzimport` |
| `make testrunner.jiraffe` | Unit tests for `collectors/jiraffe` |
| `make testrunner.workflows` | Unit tests for `apps/workflows` |
| `make testrunner.sla` | Unit tests for `apps/sla` |
| `make testrunner.lint` | Linting only |
| `make testrunner.typecheck` | Type checking only |
| `make testrunner.rls` | Row-level security tests |

### Tox Environments

- `tests` — full suite (unit + integration; requires DB and web server)
- `tests-in-parallel` — full suite with pytest-xdist (`-n auto`); preferred over `tests` for whole-suite runs as it is much faster
- `unit-tests` — unit tests only (no DB/server required)
- `integration-tests` — integration tests only
- `record-new` / `record-rewrite` — record VCR cassettes for network tests

For the full suite, run `make testrunner.all-tests-in-parallel` directly. If you need a running local stack, start the whole stack with `make start-local-bg`.

### Writing Tests

- **Do not write tests for migrations.** Migrations are verified by the `migrations-check` script (run in CI and as a pre-commit hook), not by the test suite. If a migration changes data in a way that needs verification, cover the underlying model/serializer logic in regular tests instead.
- **For bug fixes, write the test first**: reproduce the bug with a test, run it and confirm that it fails (for the expected reason), and **only then** work on the fix. The failing-first test proves the fix and guards against regressions.
- Every test must be marked with one of the pytest markers defined in `pytest.ini` (strict markers): `unit`, `integration`, `enable_signals`, `enable_rls`, `queryset`.
- **Django signals are disabled by default** in tests via an autouse fixture in the root `conftest.py`. Enable them for a specific test with `@pytest.mark.enable_signals`.
- **Network tests** must not hit real APIs: decorate them with `@pytest.mark.vcr` and commit the recorded cassette. Record with `tox -e record-new` (new cassettes) or `tox -e record-rewrite` (re-record after an API change), run inside the testrunner. Sensitive-data scrubbing defaults live in the root `conftest.py` — do not weaken them.
- Warnings are errors (`filterwarnings = error` in `pytest.ini`).

## Code Style and Quality

- **Ruff** (version pinned in `tox.ini`) handles linting, import sorting, and formatting. Configuration is in `pyproject.toml` (`[tool.ruff]`); migrations are excluded; `S` rules are relaxed in tests.
- **Use type hints as much as possible**: annotate function signatures (parameters and return types) and new attributes/variables whenever the types are known. Prefer precise types over `Any`, and let the type checker catch mistakes early.
- **mypy** with `django-stubs`/`djangorestframework-stubs` (`.mypy.ini`), run via `make testrunner.typecheck`. Migrations and tests are excluded. The typecheck is a **ratchet**: known error signatures are committed in `.mypy-baseline`, and CI (via `tox -e typecheck`) fails only on *new* signatures — fixing errors never breaks the build. Shrink the baseline with `./scripts/typecheck-check.sh --update`.
- **pre-commit hooks** (`make githooks`): ruff lint/isort/format, `detect-secrets`, `migrations-check`, `schema-check`.
- **Secrets**: never commit secrets. `detect-secrets` runs in CI with the `.secrets.baseline` allowlist; if it flags a false positive, update the baseline via `make update-secrets`.

## Environment Variables

- **Do not add new usages of `get_env`** (`osidb.helpers.get_env` and friends) — it is deprecated. Existing call sites (e.g. `config/settings.py`) are legacy and are migrated gradually. This is a ratchet: new occurrences fail `scripts/conventions-check.sh` (run in CI and via `tox -e conventions`).
- **New environment variables MUST be defined using `pydantic_settings`**: declare a `BaseSettings` subclass with `SettingsConfigDict(env_prefix="...")`, give the fields proper types, and instantiate it at module level. Follow the existing examples in `osidb/integrations.py`, `osidb/telemetry.py`, or `collectors/epss/constants.py`:

  ```python
  from pydantic_settings import BaseSettings, SettingsConfigDict

  class MyCollectorSettings(BaseSettings):
      model_config = SettingsConfigDict(env_prefix="MY_COLLECTOR_")

      enabled: bool = False

  my_collector_settings = MyCollectorSettings()
  ```

- When introducing a new environment variable, also add it (with relevant values) to the reference `.env` files in the `osidb-ops` repository (`env_files/` directory), which are used to set up stage and production instances.

## Modeling and API Conventions

- **Row-level security**: every record carries `acl_read`/`acl_write` ACLs. Use `osidb.core.set_user_acls(...)` (or `SET osidb.acl=...` in SQL) before reading/writing in shells. The default local-dev LDAP group is `data-prodsec`.
- **Django `CharField` sizing**: use `max_length=None` by default; set a finite limit only when the prompt explicitly requests one. All environments use PostgreSQL, which supports unlimited-length `varchar`, and Django supports `max_length=None` on database backends that support unlimited `varchar`.
- **Business validations**: models inherit from `AlertMixin` (from `osidb.models.mixins`) and validation methods are decorated with `@validator`. Validation methods **must accept `**kwargs`** even when unused.
- **Data migrations**: decorate both the forwards and backwards functions with `@bypass_rls` (from `osidb.helpers`) instead of calling `set_user_acls(settings.ALL_GROUPS)` manually — that approach is discouraged, and new occurrences of it in migration code fail `scripts/conventions-check.sh`. Without full ACLs, data migrations fail under RLS in stage/production.
- **System-driven code** (i.e. not directly triggered by a user) SHOULD use the `@bypass_rls` decorator when appropriate: data migrations, collectors and scheduled jobs, Celery tasks, and potentially even admin commands that are to be executed via remote shell. The decorator grants all-group ACLs for the duration of the call and restores the previous session ACLs afterwards. Be careful: code running under `bypass_rls` can read and write embargoed records, so keep its user-visible output safe (aggregates only, no per-record details).
- **Deprecating fields**: mark the model field with `osidb.helpers.deprecate_field`, mark the serializer field as deprecated (drf-spectacular), create a migration, update the schema, and only remove the field in the next major release. See the full procedure in `docs/developer/DEVELOP.md`.
- **Schema changes**: after any change that affects the REST API, regenerate `openapi.yml` with `podman exec -it testrunner make update-schema`. `schema-check` and `migrations-check` run in CI and as pre-commit hooks.
- **History audit** of Flaw/Affect is provided by `django-pghistory`.

## Git and PR Workflow

- All commits must be **GPG-signed**.
- Keep branches clean: rebase on the latest master (`git pull --rebase origin master`) and include **no merge commits** in the patchset (the PR interface only supports merge commits).
- **Prefer a single commit per Jira ticket**: squash the branch into one commit before submitting the PR. Multiple commits are only acceptable when each one is a genuinely independent-but-related change (e.g. a small drive-by fix that stands on its own) — **never** as a series that fixes or completes earlier commits of the same PR. Splitting one logical change into feature/migrations/tests commits, or stacking a fixup of an earlier commit on top, is bad: each commit (and a single-commit PR in particular) should read as one coherent, self-contained change.
- Before submitting, ensure linters and tests pass (`make testrunner` and `make testrunner.all-tests-in-parallel`) and that CI is green. **Do not raise an MR if CI does not pass.**
- **Run a CodeRabbit review before pushing**: once a new piece of work is done, review it with CodeRabbit (the skill and/or CLI) and address the findings **before pushing to the remote branch** — this catches issues early and avoids excessive review back-and-forth in the PR.
- Every functional change requires an entry in `docs/CHANGELOG.md` (a GitHub action checks this; purely technical changes can use the `technical` PR label to skip the check).
- Reference Jira issues by including the ticket ID (e.g. `OSIDB-111`) in the PR title or description — the `Closes`/`Fixes` keywords are no longer required. Mentioning a ticket ID transitions the issue in Jira automatically.

## Further Documentation

- Setup and full test docs: `docs/developer/DEVELOP.md`
- Contributing guidelines: `docs/developer/CONTRIBUTING.md`
- Operations: `docs/developer/OPERATIONS.md`
- Authentication: `docs/developer/AUTH.md`
- Makefile targets overview: `make help`
