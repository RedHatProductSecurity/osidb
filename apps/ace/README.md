# ACE — Affect Creation Engine

ACE is a self-contained Django app within [OSIDB](https://github.com/RedHatProductSecurity/osidb) that **automatically creates affects on flaws** based on product component data queried from [`lib_newtopia`](https://gitlab.cee.redhat.com/prodsec-dev/newtopia-cli).

## Goals

* **Accurate affects, automatically** — leverage `lib_newtopia`'s product-definition awareness to populate affects without manual analyst work.
* **Self-contained** — all ACE logic (Celery tasks, Django signals, configuration) lives in this app; nothing ACE-specific leaks into the `osidb` core.
* **Optional dependency** — `lib_newtopia` is an internal package not available on PyPI. If it is not installed the Celery task is a no-op and logs a warning; OSIDB continues to operate normally without it. Version comparison (OSV ranging) uses the version range engine shipped in `lib_newtopia` 1.2.1+, so the image must install `lib-newtopia>=1.2.1` for ranging to work. Comparable versions are selected with the library's `VersionRangeEvaluator`: only versions that belong to the queried component are compared, so a parent build PURL (an RPM src package, a container image, a product ZIP) that merely bundles the component is never ranged by the parent build's version.
* **Configurable scope** — the set of PS modules targeted by auto-creation is controlled at runtime via environment variables (see [Configuration](#configuration)).
* **Idempotent** — running the task more than once for the same flaw and component never creates duplicate affects; existing `(ps_update_stream, ps_component)` pairs are silently skipped.
* **Opt-in** — disabled by default; operators enable it by setting `OSIDB_AFFECTS_AUTO_CREATE=true`.

## How it works

ACE qualifies a flaw once, the first time it transitions from `DEFAULT/NEW`, `DEFAULT` workflow with an empty state, an empty workflow, or `EMBARGOED` workflow to a processable `DEFAULT` state (i.e. any `DEFAULT` state excluding `NEW` and `DONE`). That check applies pre-filter labels and records `assist_meta["ace_qualified"]`. It does not run again when components change, or when a flaw leaves `DEFAULT/DONE`, `MANUAL` workflow, or `REJECTED` workflow.

Affect creation runs only when an `auto-affects` workflow label is created. That happens automatically for a strict or special-case component during qualification. A user can run it again by deleting that label and creating it while the flaw is still eligible (`TRIAGE` through `SECONDARY_ASSESSMENT`). A label created while the flaw is `NEW`, `DONE`, or not in `DEFAULT` is stored, and the task skips.

The task:

1. Checks that `lib_newtopia` is installed; if not, logs a warning and returns immediately.
2. Refuses flaws that are not in an eligible state in the `DEFAULT` workflow.
3. Pre-filters each component and applies the relevant label.
4. Calls `NewtopiaQuerier().search([component], strict=True).filter(products=ps_modules).all()` for components whose pre-filter action is search, including low-confidence components labeled `potential-rejection`.
5. Creates an `Affect` for each result that does not already have a matching affect on the flaw. Existing `(ps_update_stream, ps_component)` pairs are left unchanged, so a later run can still add streams that did not exist before.

## Version ranging

When an upstream range is available (OSV or CVE.org `UpstreamData`, or the sibling `ranges`/`versions` supplied with the Aegis `_downstream` catalog), each result is ranged by the queried component's own versions:

* **Dependency matches** — a build that embeds the component — are judged by the embedded copies' own versions with the full upstream range: any in-range copy wins, and the affect is `NOTAFFECTED` only when every copy is conclusively out of range (OSIDB-5947).
* **Direct RPM build matches** — a build whose comparable version is the queried component's own RPM build version — are ranged by the **fix boundaries only** (OSIDB-5953): RHEL backports can add vulnerable code without changing the base version, so an upstream introduced bound never proves an RPM unaffected. A build **below every known first-fixed version** resolves as affected through the normal auto-resolution rules; a build **at or above every known first-fixed version** is `NOTAFFECTED` — which requires every range group to carry a fix, because an open-ended or `last_affected` group leaves a branch that cannot be ruled out. Anything between fix boundaries of disjoint release branches is inconclusive (`NEW`, manual triage), and evidence without any fixed version can still confirm in-range affectedness but never rules a build out. `assist_meta` records the boundary that decided — `rpm_upper_bound` for a single fix, `rpm_fix_bounds` when several were used — or `rpm_upper_bound_skipped` with the reason when none could.

The same policy applies to the regular component search, the Aegis `_downstream` catalog, and the Hummingbird task (whose non-negative fallback stays `AFFECTED/DELEGATED` so trackers are still filed).

## Architecture

```
Flaw.save()
  └─▶ classification_changed, first entry into an eligible state
          └─▶ transaction.on_commit
                  └─▶ qualify_flaw_for_ace(flaw_id)
                          └─▶ pre-filter labels
                          └─▶ auto-affects WorkflowLabel, when a component qualifies
                                  └─▶ post_save
                                          └─▶ sync_flaw_affects_from_newcli.delay(...)
```

## Installation of lib-newtopia

`lib_newtopia` and its dependency `deptopia-client` are hosted on the internal Nexus
repository — they are **not** available on PyPI. When building the container image, pass
the Nexus simple-index URL as the `PRODSEC_PYPI_INDEX_URL` build argument:

```bash
docker build \
  --build-arg PRODSEC_PYPI_INDEX_URL=$PRODSEC_PYPI_INDEX_URL \
  .
```

or via `docker-compose` by setting the environment variable before running:

```bash
export PRODSEC_PYPI_INDEX_URL=...
podman compose up --build
```

If `PRODSEC_PYPI_INDEX_URL` is not set the image is built without `lib_newtopia` and ACE
runs as a no-op (the task returns `{"skipped_reason": "lib_newtopia not installed"}`).

### Testing against the real library

The ACE unit tests run without `lib_newtopia` (public CI cannot install it): the
`ace_enabled` fixture replaces the version comparison engine with scripted test
doubles. `apps/ace/tests/test_version_engine.py` verifies the real engine instead
and is skipped where the library is missing — see
[Testing ACE with lib-newtopia](../../docs/developer/DEVELOP.md#testing-ace-with-lib-newtopia)
in the developer guide for how to install the package into the testrunner
container and run that suite locally (e.g. via `make testrunner.ace-version-engine`).

## Configuration

ACE reads its settings from environment variables via `AffectSettings` (pydantic-settings, prefix `OSIDB_AFFECTS_`):

| Environment variable | Default | Description |
|---|---|---|
| `OSIDB_AFFECTS_AUTO_CREATE` | `false` | Enable qualification on first entry and affect creation when the `auto-affects` label is created. |
| `OSIDB_AFFECTS_AUTO_CREATE_PS_MODULES` | `["hummingbird-1"]` | JSON list of PS module names passed to `NewtopiaQuerier.filter(products=…)`. |
| `OSIDB_AFFECTS_DOWNSTREAM_CATALOG_ENABLED_IMPACTS` | `[]` | JSON list of flaw impacts that use the Aegis `_downstream` catalog path instead of `Flaw.components` (e.g. `["IMPORTANT"]`). Empty keeps the component search. |
| `OSIDB_AFFECTS_CHROMIUM_COMPONENTS` | `["chrome", "chromium", "chromium-browser", "google-chrome"]` | JSON list of flaw component names identifying a Chromium CVE. Such flaws run the Chromium workflow and get the `manual-triage` label, so no trackers are filed automatically. |

## Structure

| Path | Purpose |
|---|---|
| `apps/ace/apps.py` | `AppConfig` — registers the app and imports signals on `ready()` |
| `apps/ace/signals.py` | Qualifies a flaw on its first eligible classification, and enqueues ACE when the `auto-affects` label is created |
| `apps/ace/tasks.py` | Celery task `sync_flaw_affects_from_newcli` and its helpers |
| `apps/ace/tests/` | Unit tests |
