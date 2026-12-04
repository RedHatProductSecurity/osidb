import enum
import importlib.metadata
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from celery.utils.log import get_task_logger
from django.db import transaction
from packageurl import PackageURL

from apps.ace.constants import (
    CHROMIUM_CVSS_TABLE,
    CHROMIUM_MANUAL_TRIAGE_REASON,
    CHROMIUM_STATEMENT,
    CHROMIUM_STREAMS,
    GO_STDLIB_BUILDER_PRODUCTS,
    GO_STDLIB_BUILDER_PURL,
    GO_STDLIB_PACKAGES,
    LABEL_AUTO_AFFECTS,
    LABEL_AUTO_REJECTED,
    LABEL_MANUAL_TRIAGE,
    LABEL_POTENTIAL_REJECTION,
    NEWTOPIA_ECOSYSTEMS,
    OSV_ECOSYSTEM_MAP,
)
from apps.ace.osv_ranges import (
    PackageInfo,
    entry_to_package_info,
    match_component_to_upstream,
)
from apps.ace.version import (
    OsvStatus,
    determine_status,
    extract_upstream_version,
    parse_version_range_or,
)
from collectors.component_mapping.models import (
    AmbiguousNpmPackage,
    BlocklistEntry,
    ComponentMapEntry,
    CrossEcosystemName,
    SemiStrictReviewEntry,
    StrictNpmPackage,
    StrictPackage,
    VerifiedMapping,
)
from config.celery import app
from osidb.helpers import bypass_rls
from osidb.models import Flaw, FlawCVSS, PsModule
from osidb.models.affect import Affect, AffectSettings, NotAffectedJustification
from osidb.models.flaw.label import WorkflowLabel
from osidb.models.flaw.upstream import UpstreamData

logger = get_task_logger(__name__)

try:
    from lib_newtopia import (  # type: ignore[import-untyped]
        DownstreamCatalogQueryError,
        NewtopiaQuerier,
    )

    HAS_LIB_NEWTOPIA = True
except ImportError:
    DownstreamCatalogQueryError = None  # type: ignore[assignment,misc]
    NewtopiaQuerier = None  # type: ignore[assignment,misc]
    HAS_LIB_NEWTOPIA = False

_SKIPPED_BOT_TYPE = "AI-Bot-Skipped"


def _latest_downstream_entry(aegis_meta) -> tuple[list, list] | None:
    """Return ``(value, ranges)`` from the latest usable ``_downstream`` entry.

    Aegis appends newest entries last. Only that last entry is considered.
    A usable catalog is a list (including an empty list) on an entry whose
    ``type`` is not ``AI-Bot-Skipped``. Missing or non-list ``ranges`` becomes
    ``[]``. Missing, malformed, or skipped metadata returns None so ACE keeps
    the component search.
    """
    if not isinstance(aegis_meta, dict):
        return None
    entries = aegis_meta.get("_downstream")
    if not isinstance(entries, list) or not entries:
        return None
    last = entries[-1]
    if not isinstance(last, dict) or last.get("type") == _SKIPPED_BOT_TYPE:
        return None
    value = last.get("value")
    if not isinstance(value, list):
        return None
    ranges = last.get("ranges")
    if not isinstance(ranges, list):
        ranges = []
    return value, ranges


def _enabled_downstream_catalog(
    flaw: Flaw, settings: AffectSettings
) -> tuple[list, list] | None:
    """Return ``(value, ranges)`` when the flaw impact uses the catalog path."""
    if flaw.impact not in settings.downstream_catalog_enabled_impacts:
        return None
    return _latest_downstream_entry(flaw.aegis_meta)


def _aegis_ecosystems(flaw: Flaw) -> list[str]:
    """
    Extract ecosystem suggestions from aegis_meta._ecosystems.

    AEGIS populates this field early in the flaw lifecycle — typically before
    OSV upstream_data is available — so it serves as a fallback when
    component_ecosystems (derived from UpstreamData) is empty.

    Multiple entries may exist (e.g. from different AEGIS runs); their values
    are combined.
    """
    ecosystems = []
    entries = (flaw.aegis_meta or {}).get("_ecosystems", [])
    if not isinstance(entries, list):
        return ecosystems
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        value = entry.get("value")
        if isinstance(value, list):
            ecosystems.extend(
                v.strip().lower() for v in value if isinstance(v, str) and v.strip()
            )
    return ecosystems


def _resolve_ecosystems(
    component: str,
    component_ecosystems: dict[str, list[str]],
    aegis_ecosystems: list[str],
) -> list[str]:
    """
    Determine the ecosystem(s) for a component using OSV data with AEGIS fallback.

    Resolution order:
    1. OSV component_ecosystems (from UpstreamData)
    2. AEGIS ecosystems (if OSV data is unavailable)
    3. Empty string (ecosystem-agnostic query)

    Normalizes ecosystems to NEWTOPIA_ECOSYSTEMS, converting unknown values to "".
    """
    ecosystems = component_ecosystems.get(component.strip().lower())
    if not ecosystems and aegis_ecosystems:
        ecosystems = aegis_ecosystems
    if not ecosystems:
        ecosystems = [""]
    return list(set(e if e in NEWTOPIA_ECOSYSTEMS else "" for e in ecosystems))


def _nonempty_components(components) -> list[str]:
    """Return component names after dropping empty or whitespace-only entries."""
    return [c for c in (components or []) if c and str(c).strip()]


def _flaw_components(flaw: Flaw) -> list[str]:
    """Return non-empty ``Flaw.components``, or raise if none remain."""
    components = _nonempty_components(flaw.components)
    if not components:
        raise ValueError(f"Flaw {flaw.uuid} has no non-empty components to search")
    return components


def _skip_if_blocklisted(flaw: Flaw, components: list[str]) -> dict[str, int] | None:
    """Reject the whole flaw when any ``Flaw.components`` entry is blocklisted."""
    for component in components:
        block = BlocklistEntry.objects.filter(name=component.strip().lower()).first()
        if block:
            reason = (
                f"Flaws affected by {component} are configured to be "
                f"auto-rejected: {block.reason}"
            )
            _apply_label(flaw, LABEL_AUTO_REJECTED, reason=reason)
            logger.info("Pre-filter skip for flaw=%s: %s", flaw.uuid, reason)
            return {
                "created": 0,
                "skipped": 0,
                "skipped_existing": 0,
                "marked_notaffected": 0,
                "pre_filtered": 1,
            }
    return None


def _apply_special_component_workflows(
    flaw: Flaw,
    components: list[str],
    settings: AffectSettings,
    trigger: str,
) -> dict[str, int]:
    """Run Go stdlib handlers for matching ``Flaw.components`` entries.

    Chromium is owned by :func:`_run_chromium_workflow_if_needed` (runs before
    catalog ranging so advisory CVSS is visible to ``auto_resolve``).
    """
    totals: dict[str, int] = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    if not components:
        return totals

    osv_data = flaw.upstream_data.filter(source=UpstreamData.Source.OSV).first()
    upstream_purls: list[dict] = osv_data.upstream_purls if osv_data else []

    for component in components:
        pf = _pre_filter_component(flaw, component, "")
        if pf.action is not PreFilterAction.SPECIAL:
            continue
        if pf.workflow is SpecialWorkflow.CHROMIUM:
            # Already handled by _run_chromium_workflow_if_needed on the catalog
            # path; skip here so Chromium is not fetched/saved twice.
            continue
        _apply_label(flaw, pf.label, reason=pf.reason)
        if pf.workflow is SpecialWorkflow.GO_STDLIB:
            stats = _handle_go_stdlib(
                flaw,
                component,
                settings.auto_create_ps_modules,
                upstream_purls,
                exclude_products=settings.exclude_ps_modules,
                trigger=trigger,
            )
        else:
            stats = {}
        for key, value in stats.items():
            totals[key] = totals.get(key, 0) + value
    return totals


class PreFilterAction(enum.Enum):
    SEARCH = "search"
    SKIP = "skip"
    MANUAL = "manual"
    SPECIAL = "special"


class SpecialWorkflow(enum.Enum):
    NONE = ""
    CHROMIUM = "chromium"
    GO_STDLIB = "go_stdlib"


@dataclass
class PreFilterResult:
    action: PreFilterAction
    label: str = ""
    resolved_names: list[str] = field(default_factory=list)
    reason: str = ""
    workflow: SpecialWorkflow = SpecialWorkflow.NONE


def _resolve_component(component: str) -> tuple[list[str], bool]:
    """
    Translate an OSIDB component name to upstream package identifier.

    Checks the ComponentMapEntry table (populated by the component_mapping
    collector) with case-insensitive lookup. Falls back to "space to dash"
    normalization if no mapping exists.

    Returns ``(resolved_names, has_mapping)`` where ``has_mapping`` is True
    when the component was found in the ComponentMapEntry table.
    """
    component = component.strip()
    entry = ComponentMapEntry.objects.filter(name__iexact=component).first()
    if entry:
        pkgs = entry.upstream_packages
        resolved = pkgs if isinstance(pkgs, list) else [pkgs]
        return resolved, True
    return [component.replace(" ", "-")], False


def _is_go_stdlib_component(component: str, all_components: list[str]) -> bool:
    """
    Check if ``component`` is part of a Go stdlib CVE.

    Returns True when ``component`` is either "golang" or a stdlib package
    path (e.g., "net/http"), AND "golang" is present in the flaw's components.
    """
    if component.lower() == "golang":
        return True
    if not any(c.lower() == "golang" for c in all_components):
        return False
    first_seg = component.split("/")[0]
    return (
        "." not in first_seg
        and "-" not in first_seg
        and first_seg.lower() in GO_STDLIB_PACKAGES
    )


_TRUSTED_PAIR_PREFIXES = ("python-", "rust-", "rubygem-")


def _is_trusted_pair(resolved: list[str]) -> bool:
    """
    Return True when ``resolved`` is a trusted pair.

    Either order counts, both ``["a2wsgi", "python-a2wsgi"]`` and
    ``["python-a2wsgi", "a2wsgi"]`` are valid pairs.
    """
    if len(resolved) != 2:
        return False
    left, right = resolved[0].strip().lower(), resolved[1].strip().lower()
    return any(
        left == prefix + right or right == prefix + left
        for prefix in _TRUSTED_PAIR_PREFIXES
    )


def _is_identity_mapping(component: str, resolved: list[str]) -> bool:
    """
    Return True when the component resolves to exactly its own name.

    component_map.json contains such identity rows for plain RPM source
    package names (e.g. ``"avahi" -> "avahi"``). They add no resolution
    value over the space-to-dash fallback used when no mapping row exists,
    so they must not arm the verified mapping guard.
    """
    if len(resolved) != 1:
        return False
    return resolved[0].strip().lower() == component.strip().lower()


def _is_verified_mapping(component: str, resolved: list[str]) -> bool:
    """
    Check if the component has a verified mapping using the table collected
    by the component_mapping collector.

    Trusted pairs and identity mappings do not require a ``VerifiedMapping``
    row: a component without any component_map row resolves to its own name
    via the fallback and bypasses this guard entirely, so an explicit
    identity row must not be treated as less trusted than no row at all.
    Other multi-name lists must be verified before they are treated as
    trusted.
    """
    if _is_trusted_pair(resolved):
        return True
    if _is_identity_mapping(component, resolved):
        return True
    return VerifiedMapping.objects.filter(name__iexact=component).exists()


def _is_manual_triage_component(resolved: list[str], ecosystem: str) -> bool:
    """
    Check whether any of the resolved upstream names is configured
    (via ``OSIDB_AFFECTS_MANUAL_TRIAGE_COMPONENTS``) to require manual
    triage, optionally restricted to specific ecosystems.
    """
    manual_triage_components = AffectSettings().manual_triage_components
    ecosystem_lower = ecosystem.strip().lower()
    for name in resolved:
        allowed_ecosystems = manual_triage_components.get(name.strip().lower())
        if allowed_ecosystems is None:
            continue
        if not allowed_ecosystems:
            return True
        if ecosystem_lower in (eco.lower() for eco in allowed_ecosystems):
            return True
    return False


def _is_chromium_component(component: str) -> bool:
    """
    Check whether the component identifies a Chromium CVE, as configured
    via ``OSIDB_AFFECTS_CHROMIUM_COMPONENTS``.
    """
    return component.strip().lower() in AffectSettings().chromium_components


def _apply_label(flaw: Flaw, label: str, reason: str = "") -> None:
    if not label:
        return
    WorkflowLabel.objects.get_or_create(
        flaw=flaw, name=label, defaults={"reason": reason}
    )


def _pre_filter_component(
    flaw: Flaw, component: str, ecosystem: str
) -> PreFilterResult:
    """
    Check a component against mapping data (source-component-mapping)
    before querying lib-newtopia.

    Decision tree (checks run in order, first match wins):
      1. Blocklist -> skip (auto-rejected)
      2. Go stdlib -> special workflow
      3. Chromium -> special workflow
      4. Resolve component name
      5. Manual-triage guard -> manual triage if configured (e.g. kernel)
      6. Verified mapping guard -> manual triage if unverified
      7. Cross-ecosystem guard -> manual triage if ambiguous
      8. Semi-strict review -> manual triage if unresolved
      9. Confidence check -> potential-rejection if low confidence
      10. All checks pass -> search (auto-affects)
    """
    component_lower = component.strip().lower()

    # Blocklist check
    block = BlocklistEntry.objects.filter(name=component_lower).first()
    if block:
        return PreFilterResult(
            action=PreFilterAction.SKIP,
            label=LABEL_AUTO_REJECTED,
            reason=f"Flaws affected by {component} are configured to be auto-rejected: {block.reason}",
        )

    # Go stdlib check: the handler runs per stdlib subcomponent path.
    # "golang" component itself is skipped here as it's automatically handled later.
    if _is_go_stdlib_component(component, flaw.components or []):
        if component_lower == "golang":
            return PreFilterResult(
                action=PreFilterAction.MANUAL,
                reason="Flaws affecting the Go programming language require manual processing.",
            )
        return PreFilterResult(
            action=PreFilterAction.SPECIAL,
            label=LABEL_AUTO_AFFECTS,
            workflow=SpecialWorkflow.GO_STDLIB,
        )

    # Chromium check
    if _is_chromium_component(component):
        return PreFilterResult(
            action=PreFilterAction.SPECIAL,
            label=LABEL_AUTO_AFFECTS,
            workflow=SpecialWorkflow.CHROMIUM,
        )

    resolved, has_custom_mapping = _resolve_component(component)

    # Manual-triage guard (e.g. Linux kernel: ACE is not equipped yet
    # for its special handling), configurable via
    # OSIDB_AFFECTS_MANUAL_TRIAGE_COMPONENTS.
    if _is_manual_triage_component(resolved, ecosystem):
        return PreFilterResult(
            action=PreFilterAction.MANUAL,
            label=LABEL_MANUAL_TRIAGE,
            resolved_names=resolved,
            reason=f"Flaws affecting '{component}' are configured for manual triage.",
        )

    # Verified mapping guard
    if has_custom_mapping and not _is_verified_mapping(component, resolved):
        return PreFilterResult(
            action=PreFilterAction.MANUAL,
            label=LABEL_MANUAL_TRIAGE,
            resolved_names=resolved,
            reason=f"The component '{component}' has no verified source component mapping, requiring manual triage.",
        )

    # Cross-ecosystem guard
    cross_eco = CrossEcosystemName.objects.filter(name=component_lower).first()
    if cross_eco and not ecosystem:
        return PreFilterResult(
            action=PreFilterAction.MANUAL,
            label=LABEL_MANUAL_TRIAGE,
            resolved_names=resolved,
            reason=(
                f"The '{component}' component exists in ecosystems: {cross_eco.ecosystems}. "
                "Ecosystem could not be automatically determined in order to narrow down query, requiring manual triage."
            ),
        )

    # Semi-strict review
    semi_strict = SemiStrictReviewEntry.objects.filter(name=component_lower).first()
    if semi_strict:
        pick = (
            semi_strict.data.get("pick", "")
            if isinstance(semi_strict.data, dict)
            else ""
        )
        if not pick:
            return PreFilterResult(
                action=PreFilterAction.MANUAL,
                label=LABEL_MANUAL_TRIAGE,
                resolved_names=resolved,
                reason=f"The '{component}' component has ambiguous SBOM matches, requiring manual triage.",
            )
        resolved = [pick]

    # Strict package check
    if not _is_strict_package(resolved, ecosystem):
        return PreFilterResult(
            action=PreFilterAction.SEARCH,
            label=LABEL_POTENTIAL_REJECTION,
            resolved_names=resolved,
            reason=f"The '{component}' component is not in the strict package list, low confidence, results could contain false positives.",
        )

    # Continue with auto-affects process
    return PreFilterResult(
        action=PreFilterAction.SEARCH,
        label=LABEL_AUTO_AFFECTS,
        resolved_names=resolved,
    )


def _is_strict_package(resolved: list[str], ecosystem: str) -> bool:
    """A resolved name is strict when it is safe to search without manual review."""
    resolved_lower = [r.strip().lower() for r in resolved]
    is_strict = StrictPackage.objects.filter(name__in=resolved_lower).exists()
    is_strict_npm = StrictNpmPackage.objects.filter(name__in=resolved_lower).exists()
    is_ambiguous_npm = AmbiguousNpmPackage.objects.filter(
        name__in=resolved_lower
    ).exists()
    return bool(is_strict or is_strict_npm or (is_ambiguous_npm and ecosystem == "npm"))


def _collect_pre_filter_results(
    flaw: Flaw,
) -> list[tuple[str, str, PreFilterResult]]:
    """Run the pre-filter for every component and resolved ecosystem."""
    osv_data = flaw.upstream_data.filter(source=UpstreamData.Source.OSV).first()
    component_ecosystems = osv_data.component_ecosystems if osv_data else {}
    aegis_ecosystems = _aegis_ecosystems(flaw)
    pre_filter_results: list[tuple[str, str, PreFilterResult]] = []
    for flaw_component in _flaw_components(flaw):
        for ecosystem in _resolve_ecosystems(
            flaw_component, component_ecosystems, aegis_ecosystems
        ):
            pre_filter_results.append(
                (
                    flaw_component,
                    ecosystem,
                    _pre_filter_component(flaw, flaw_component, ecosystem),
                )
            )
    return pre_filter_results


def _parse_chrome_advisory(advisory_url: str, cve_id: str) -> dict:
    """
    Fetch and parse a Chrome release blog post containing CVE information,
    returning per-CVE metadata.

    Returns a dict with keys: title, cve_description, impact (or empty dict on failure)
    """
    if not advisory_url:
        return {}
    try:
        from advisory_parser import Parser

        flaws, _ = Parser.parse_from_url(advisory_url)
        for flaw in flaws:
            if cve_id in (flaw.cves or []):
                # advisory-parser returns summary as "chromium-browser: <issue>"
                # and impact is equivalent to lowercase RH impact (e.g., "important") as
                # the parser explicitly converts the impacts in that way (e.g. "medium" -> "moderate")
                return {
                    "title": flaw.summary or "",
                    "cve_description": getattr(flaw, "description", "") or "",
                    "impact": (getattr(flaw, "impact", "") or "").upper(),
                }
    except Exception as exc:
        logger.warning("Could not parse Chrome advisory %s: %s", advisory_url, exc)
    return {}


def _handle_chromium(flaw: Flaw) -> dict[str, int]:
    """
    Handle Chromium CVEs: create fedora-all + epel-all affects, parse the
    Chrome advisory for CVE information, update flaw fields, and add CVSS estimate.
    """
    created = 0
    tool_name = _ace_tool_name()

    for ps_update_stream, ps_component in CHROMIUM_STREAMS:
        if Affect.objects.filter(
            flaw=flaw,
            ps_update_stream=ps_update_stream,
            ps_component=ps_component,
        ).exists():
            continue

        affect = Affect(
            flaw=flaw,
            ps_update_stream=ps_update_stream,
            ps_component=ps_component,
            affectedness=Affect.AffectAffectedness.AFFECTED,
            resolution=Affect.AffectResolution.DELEGATED,
            acl_read=flaw.acl_read,
            acl_write=flaw.acl_write,
            impact=flaw.impact,
            created_by="AffectCreationEngine",
            updated_by="AffectCreationEngine",
            assist_meta={
                "tool_name": tool_name,
                "workflow": "chromium",
            },
        )
        affect.save(raise_validation_error=False)
        created += 1

    # Extract advisory URL from references
    advisory_url = ""
    cve_id = flaw.cve_id or ""
    for ref in flaw.references.all():
        url = ref.url or ""
        if "chromereleases.googleblog.com" in url:
            advisory_url = url
            break

    advisory = _parse_chrome_advisory(advisory_url, cve_id)

    # If no advisory is found (URL not found or parsing failed) we don't need to go further
    if not advisory:
        logger.info(
            "Chromium workflow flaw=%s: created=%d, no advisory URL found",
            flaw.uuid,
            created,
        )
        return {
            "created": created,
            "skipped": 0,
            "skipped_existing": 0,
            "marked_notaffected": 0,
        }

    # Update flaw with advisory information
    update_fields = ["statement", "updated_dt"]
    flaw.statement = CHROMIUM_STATEMENT
    if advisory.get("title"):
        flaw.title = advisory["title"]
        update_fields.append("title")
    if advisory.get("cve_description"):
        flaw.cve_description = advisory["cve_description"]
        update_fields.append("cve_description")
    flaw.save(raise_validation_error=False, update_fields=update_fields)

    # Impact is only used for CVSS calculation, but ACE should not set the flaw's impact directly
    cvss_added = False
    impact = advisory.get("impact") or flaw.impact or ""
    if (
        impact
        and not flaw.cvss_scores.filter(
            issuer=FlawCVSS.CVSSIssuer.REDHAT,
            version=FlawCVSS.CVSSVersion.VERSION3,
        ).exists()
    ):
        vector = CHROMIUM_CVSS_TABLE.get(impact)
        if vector:
            cvss = FlawCVSS.objects.create_cvss(
                flaw=flaw,
                issuer=FlawCVSS.CVSSIssuer.REDHAT,
                version=FlawCVSS.CVSSVersion.VERSION3,
                vector=vector,
                acl_read=flaw.acl_read,
                acl_write=flaw.acl_write,
            )
            # create_cvss returns an unsaved instance. pre_save sets score when
            # signals run; set it here so unit tests (signals disabled) and the
            # catalog path's has_high_cvss_score refresh still see a real score.
            cvss.score = float(cvss.cvss_object.base_score)
            cvss.save()
            cvss_added = True

    logger.info(
        "Chromium workflow flaw=%s: created=%d, cvss_added=%s, advisory=%s",
        flaw.uuid,
        created,
        cvss_added,
        advisory_url,
    )

    return {
        "created": created,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
    }


def _handle_go_stdlib(
    flaw: Flaw,
    component: str,
    ps_modules: list[str],
    upstream_purls: list[dict],
    exclude_products: list[str] | None = None,
    trigger: str = "unknown",
    cveorg_purls_loader=None,
) -> dict[str, int]:
    """
    Handle Go stdlib CVEs with a 4-phase affect creation workflow.

    Phase 1: golang compiler builds
    Phase 2: component RPM affects
    Phase 3: component container affects (one per product)
    Phase 4: openshift-golang-builder for OCP/CNV/OSSM active streams
    """
    totals: dict[str, int] = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
    }
    query_log: list[dict] = []

    def _run_phase(phase_description, results, query_name=""):
        stats = _sync_affects_from_results(
            flaw,
            results,
            component,
            ps_modules,
            ecosystem="golang",
            upstream_purls=upstream_purls,
            resolved_name=query_name or component,
            exclude_products=exclude_products,
            trigger=trigger,
            cveorg_purls_loader=cveorg_purls_loader,
        )
        for key in stats:
            totals[key] += stats[key]
        logger.info(
            "Go stdlib %s flaw=%s: created=%d",
            phase_description,
            flaw.uuid,
            stats["created"],
        )

    # Phase 1: golang compiler builds
    try:
        results = _query_newtopia(
            "golang",
            ps_modules,
            builds_only=True,
            no_community=True,
            exclude_products=exclude_products,
            query_log=query_log,
        )
        _run_phase("Phase 1 (golang builds)", results, query_name="golang")
    except Exception as exc:
        logger.warning("Go stdlib Phase 1 failed for flaw=%s: %s", flaw.uuid, exc)

    # Phase 2: component RPM affects
    try:
        results = _query_newtopia(
            component,
            ps_modules,
            ecosystem="golang",
            build_type="rpm",
            no_community=True,
            exclude_products=exclude_products,
            query_log=query_log,
        )
        _run_phase("Phase 2 (RPMs)", results)
    except Exception as exc:
        logger.warning("Go stdlib Phase 2 failed for flaw=%s: %s", flaw.uuid, exc)

    # Phase 3: component container affects (one per product)
    try:
        results = _query_newtopia(
            component,
            ps_modules,
            ecosystem="golang",
            build_type="container",
            one_component=True,
            no_community=True,
            exclude_products=exclude_products,
            query_log=query_log,
        )
        _run_phase("Phase 3 (containers)", results)
    except Exception as exc:
        logger.warning("Go stdlib Phase 3 failed for flaw=%s: %s", flaw.uuid, exc)

    # Phase 4: openshift-golang-builder for active streams
    tool_name = _ace_tool_name()
    phase4_created = 0
    for product_name in GO_STDLIB_BUILDER_PRODUCTS:
        try:
            ps_module = PsModule.objects.get(name=product_name)
        except PsModule.DoesNotExist:
            logger.warning(
                "Go stdlib Phase 4: PsModule %r not found",
                product_name,
            )
            continue

        for stream in ps_module.active_ps_update_streams.all():
            if Affect.objects.filter(
                flaw=flaw,
                ps_update_stream=stream.name,
                ps_component="rh-osbs/openshift-golang-builder",
            ).exists():
                totals["skipped_existing"] += 1
                continue

            affect = Affect(
                flaw=flaw,
                ps_update_stream=stream.name,
                purl=GO_STDLIB_BUILDER_PURL,
                ps_component="rh-osbs/openshift-golang-builder",
                affectedness=Affect.AffectAffectedness.AFFECTED,
                resolution=Affect.AffectResolution.DELEGATED,
                acl_read=flaw.acl_read,
                acl_write=flaw.acl_write,
                impact=flaw.impact,
                created_by="AffectCreationEngine",
                updated_by="AffectCreationEngine",
                assist_meta={
                    "tool_name": tool_name,
                    "workflow": "go_stdlib",
                    "phase": "4-builder-container",
                },
            )
            affect.save(raise_validation_error=False)
            phase4_created += 1

    totals["created"] += phase4_created
    logger.info(
        "Go stdlib Phase 4 (builder-container) flaw=%s: created=%d",
        flaw.uuid,
        phase4_created,
    )

    if query_log or phase4_created:
        _write_flaw_assist_meta(
            flaw,
            "go_stdlib",
            {
                "tool_name": tool_name,
                "trigger": trigger,
                "queries": query_log,
                "phase4_created": phase4_created,
            },
        )

    return totals


def _write_flaw_assist_meta(flaw: Flaw, workflow: str, data: dict) -> None:
    """Store data under `workflow` in flaw.assist_meta, keeping other workflows' keys."""
    with transaction.atomic():
        locked = Flaw.objects.select_for_update(no_key=True).get(uuid=flaw.uuid)
        assist_meta = dict(locked.assist_meta or {})
        assist_meta[workflow] = data
        Flaw.objects.filter(uuid=flaw.uuid).update(
            assist_meta=assist_meta, auto_timestamps=False
        )
    flaw.assist_meta = assist_meta


def _query_newtopia(
    flaw_component: str,
    ps_modules: list[str],
    ecosystem: str = "",
    builds_only: bool = False,
    build_type: str = "",
    one_component: bool = False,
    no_community: bool = False,
    exclude_products: list[str] | None = None,
    query_log: list | None = None,
) -> list:
    nq = NewtopiaQuerier()  # type: ignore[misc]
    qs = nq.search(
        [flaw_component],
        strict=True,
        ecosystem=ecosystem,
        builds_only=builds_only,
        no_community=no_community,
    )
    if build_type:
        qs = qs.filter(build_type=build_type)
    qs = qs.filter(products=ps_modules)
    if exclude_products:
        qs = qs.exclude(products=exclude_products)
    if one_component:
        qs = qs.deduplicate(aggressive=True)
    desc = (
        f"NewtopiaQuerier().search([{flaw_component!r}], strict=True, "
        f"ecosystem={ecosystem!r}, builds_only={builds_only!r}, "
        f"no_community={no_community!r})"
    )
    if build_type:
        desc += f".filter(build_type={build_type!r})"
    desc += f".filter(products={ps_modules!r})"
    if exclude_products:
        desc += f".exclude(products={exclude_products!r})"
    if one_component:
        desc += ".deduplicate(aggressive=True)"
    desc += ".all()"
    results = list(qs.all())
    if query_log is not None:
        query_log.append({"tool_input": desc, "results": [repr(r) for r in results]})
    return results


def _ace_tool_name() -> str:
    try:
        osidb_version = importlib.metadata.version("osidb")
    except importlib.metadata.PackageNotFoundError:
        osidb_version = "unknown"
    try:
        newtopia_version = importlib.metadata.version("lib-newtopia")
        return f"osidb {osidb_version} (lib-newtopia {newtopia_version})"
    except importlib.metadata.PackageNotFoundError:
        return f"osidb {osidb_version}"


def _purl_version_ecosystem(purl_str: str) -> str | None:
    """Return ``rpm`` when the PURL type is rpm so EVR epochs normalize correctly.

    Returns ``None`` for non-rpm PURLs so callers fall back to
    ``pkg_info.ecosystem`` (or empty-ecosystem heuristics) instead of forcing
    RPM-lookalike stripping on Maven/npm/Go build versions.
    """
    try:
        return "rpm" if PackageURL.from_string(purl_str).type == "rpm" else None
    except Exception:
        return None


def _extract_version_from_result(
    purl_str: str, result, query_component: str = ""
) -> str | None:
    """Extract a meaningful package version from a lib_newtopia result.

    Priority:
      1. PURL version — used for every PURL type that carries an explicit version
         (rpm, npm, pypi, maven, generic, github, etc.).  Only OCI PURLs are
         expected to lack a meaningful package version.
      2. ``sources[].dependencies[].version`` — for container/OCI PURLs where the
         real dependency version lives inside the build manifest.  When
         *query_component* is given, only the dependency whose name matches is
         used (prevents picking an unrelated dependency's version).
      3. ``build_nvr`` minus ``build_name`` prefix — last-resort heuristic

    Returns ``None`` when no version can be determined.
    """
    try:
        purl_obj = PackageURL.from_string(purl_str)
        purl_type = purl_obj.type
        purl_version = purl_obj.version
    except Exception:
        return None

    if purl_version and purl_type != "oci":
        return purl_version

    # Container/build PURLs — recover version from sources.dependencies
    _arch_suffixes = (".x86_64", ".aarch64", ".ppc64le", ".s390x", ".noarch", ".i686")
    needle = query_component.strip().lower()
    sources = getattr(result, "sources", None) or []
    for src in sources:
        for dep in getattr(src, "dependencies", None) or []:
            # When we know the query component, only match that dependency
            if needle:
                dep_name = (getattr(dep, "name", "") or "").strip().lower()
                if dep_name != needle:
                    continue
            raw_ver = getattr(dep, "version", "") or ""
            if not raw_ver:
                continue
            for suf in _arch_suffixes:
                if raw_ver.endswith(suf):
                    raw_ver = raw_ver[: -len(suf)]
                    break
            return raw_ver

    # Fallback: build_nvr minus build_name prefix.
    # Only trust build_nvr when the build describes the queried component,
    # otherwise the version belongs to an unrelated container build.
    build_name = getattr(result, "build_name", "") or ""
    build_nvr = getattr(result, "build_nvr", "") or ""
    if build_nvr and build_name and build_nvr.startswith(build_name + "-"):
        if not needle or build_name.strip().lower() == needle:
            return build_nvr[len(build_name) + 1 :]

    return None


def load_cveorg_upstream_purls(flaw: Flaw) -> list[dict]:
    """Return CVE.org ranges stored by the collector, including an empty list."""
    existing = flaw.upstream_data.filter(source=UpstreamData.Source.CVEORG).first()
    if existing is None:
        return []
    return list(existing.upstream_purls or [])


def _cveorg_purls_loader(flaw: Flaw):
    """Load CVE.org ranges on first use and reuse them for the rest of the task."""
    cached: dict[str, list[dict]] = {}

    def load() -> list[dict]:
        if "purls" not in cached:
            cached["purls"] = load_cveorg_upstream_purls(flaw)
        return cached["purls"]

    return load


# Ecosystems whose version ordering is not interchangeable. A semver, custom,
# or rpm CVE range is neutral and can be compared with the build ecosystem.
_CVEORG_SPECIFIC_ECOSYSTEMS = frozenset(
    {"cargo", "gem", "golang", "maven", "npm", "nuget", "pypi"}
)


def _cveorg_entry_ecosystem(entry: dict) -> str:
    """Normalized package type of one CVE.org entry. PURL type wins."""
    purl_str = entry.get("purl") or ""
    if purl_str:
        try:
            purl_type = (PackageURL.from_string(purl_str).type or "").lower()
        except Exception:
            purl_type = ""
        if purl_type:
            return OSV_ECOSYSTEM_MAP.get(purl_type, purl_type)
    raw = (entry.get("ecosystem") or "").strip().lower()
    return OSV_ECOSYSTEM_MAP.get(raw, raw)


def _cveorg_candidates(purls: list[dict], ecosystem: str) -> list[dict]:
    """Specific-ecosystem entries, or neutral ranges when that ecosystem is absent."""
    classified = [(_cveorg_entry_ecosystem(entry), entry) for entry in purls]
    if ecosystem in _CVEORG_SPECIFIC_ECOSYSTEMS:
        specific = [entry for eco, entry in classified if eco == ecosystem]
        if specific:
            return specific
    return [
        entry for eco, entry in classified if eco not in _CVEORG_SPECIFIC_ECOSYSTEMS
    ]


def _cveorg_package_info(
    component: str, purls: list[dict], ecosystem: str
) -> PackageInfo | None:
    """Match one CVE.org interval for ``component`` and ``ecosystem``."""
    ecosystem = (ecosystem or "").strip().lower()
    info = match_component_to_upstream(
        component, _cveorg_candidates(purls, ecosystem), ecosystem=""
    )
    if info is None or not info.affected_range():
        return None
    info.ecosystem = ecosystem
    return info


def _package_info_for_component(
    flaw_component: str,
    upstream_purls: list[dict] | None,
    ecosystem: str,
    cveorg_purls_loader=None,
) -> tuple[PackageInfo | None, str]:
    """
    Prefer an OSV range. Fall back to a name-matched CVE.org range.

    The returned source is ``cveorg`` only when that fallback range is usable.
    CVE.org entries for another ecosystem are not relabeled as this one.
    """
    pkg_info = match_component_to_upstream(
        flaw_component, upstream_purls or [], ecosystem=ecosystem
    )
    if pkg_info is not None and pkg_info.affected_range():
        return pkg_info, "osv"
    if cveorg_purls_loader is None:
        return pkg_info, "osv"
    cve_pkg = _cveorg_package_info(
        flaw_component, cveorg_purls_loader() or [], ecosystem
    )
    if cve_pkg is not None:
        return cve_pkg, "cveorg"
    return pkg_info, "osv"


def _range_assist_meta(
    range_str: str | None,
    version_checked: str | None,
    osv_status: OsvStatus,
    range_source: str,
) -> dict[str, str | None]:
    meta: dict[str, str | None] = {
        "osv_range_used": range_str,
        "osv_version_checked": version_checked,
        "osv_status": osv_status.value,
    }
    if range_source == "cveorg":
        meta["range_source"] = "cveorg"
    return meta


def _not_affected_explanation(range_source: str) -> str:
    source = "CVE.org" if range_source == "cveorg" else "OSV"
    return (
        f"{source} data indicates the vulnerable code is not present in this version. "
        "Affectedness set to NOTAFFECTED with justification 'Vulnerable Code not Present'."
    )


def _osv_version_status(
    purl_str: str,
    pkg_info: PackageInfo | None,
    result=None,
    query_component: str = "",
    version_ecosystem: str | None = None,
) -> tuple[OsvStatus, str | None, str | None]:
    """
    Determine the OSV affectedness status for a single lib_newtopia result purl.

    Returns ``(status, range_str, version_checked)`` where:
      - ``status`` is an :class:`OsvStatus` member
      - ``range_str`` is the range expression derived from upstream_purls, or ``None``
        when no range could be determined (NO_MATCH / NO_RANGE)
      - ``version_checked`` is the upstream version extracted from the result purl, or
        ``None`` when no version was available (NO_MATCH / NO_RANGE / NO_VERSION)

    When ``version_ecosystem`` is set, it is used only for extracting the
    downstream build version (e.g. RPM epoch stripping). Range parsing still
    uses ``pkg_info.ecosystem``.
    """
    if pkg_info is None:
        return OsvStatus.NO_MATCH, None, None

    range_str = pkg_info.affected_range()
    if range_str is None:
        return OsvStatus.NO_RANGE, None, None

    version_str = _extract_version_from_result(
        purl_str, result, query_component=query_component
    )
    extract_eco = pkg_info.ecosystem if version_ecosystem is None else version_ecosystem
    upstream_version = extract_upstream_version(version_str, extract_eco)
    if upstream_version is None:
        return OsvStatus.NO_VERSION, range_str, None

    status = determine_status(
        upstream_version,
        parse_version_range_or(range_str, pkg_info.ecosystem),
        cve_default_status=pkg_info.cve_default_status,
    )
    return status, range_str, upstream_version


def _sync_affects_from_results(
    flaw: Flaw,
    results: list,
    flaw_component: str = "",
    ps_modules: list[str] | None = None,
    ecosystem: str = "",
    upstream_purls: list[dict] | None = None,
    resolved_name: str = "",
    apply_labels: bool = True,
    exclude_products: list[str] | None = None,
    trigger: str = "unknown",
    cveorg_purls_loader=None,
) -> dict[str, int]:
    """Create affects on ``flaw`` for each entry in ``results``.

    Each entry is a ``NewcliBuildResult`` or ``NewcliDepResult`` from lib_newtopia.
    Existing affects matching ``(flaw, ps_update_stream, ps_component)`` are skipped.

    When ``upstream_purls`` is provided (from ``UpstreamData``), each result's purl
    version is checked against the OSV version range for the matched component.
    A CVE.org range is used when OSV has no usable range. Results whose version
    falls outside the range are created as NOTAFFECTED affects. A missing range
    or build version stays NEW / NOVALUE.

    When ``apply_labels`` is False, no labels are applied to the flaw.
    """
    created = 0
    skipped = 0
    skipped_existing = 0
    marked_notaffected = 0
    flaw_has_high_cvss_score = flaw.has_high_cvss_score

    pkg_info, range_source = _package_info_for_component(
        flaw_component, upstream_purls, ecosystem, cveorg_purls_loader
    )

    with transaction.atomic():
        for result in results:
            ps_update_stream = getattr(result, "ps_update_stream", None)
            purls = getattr(result, "purls", None) or []
            purl_str = purls[0] if purls else None

            if not ps_update_stream or not purl_str:
                logger.warning(
                    "Skipping lib_newtopia result missing ps_update_stream or purls: %s",
                    getattr(result, "build_nvr", None),
                )
                skipped += 1
                continue

            ps_component = Affect(purl=purl_str).ps_component_from_purl()

            if (
                ps_component
                and Affect.objects.filter(
                    flaw=flaw,
                    ps_update_stream=ps_update_stream,
                    ps_component=ps_component,
                ).exists()
            ):
                skipped_existing += 1
                continue

            osv_status, range_str, version_checked = _osv_version_status(
                purl_str,
                pkg_info,
                result=result,
                query_component=resolved_name or flaw_component,
            )

            affect = Affect(
                flaw=flaw,
                ps_update_stream=ps_update_stream,
                purl=purl_str,
                ps_component=ps_component,
                acl_read=flaw.acl_read,
                acl_write=flaw.acl_write,
                created_by="AffectCreationEngine",
                updated_by="AffectCreationEngine",
                assist_meta=_range_assist_meta(
                    range_str, version_checked, osv_status, range_source
                ),
            )

            if osv_status is OsvStatus.NOT_AFFECTED:
                affect.affectedness = Affect.AffectAffectedness.NOTAFFECTED
                affect.resolution = Affect.AffectResolution.NOVALUE
                affect.not_affected_justification = (
                    NotAffectedJustification.VULN_CODE_NOT_PRESENT
                )
                affect.affectedness_explanation = _not_affected_explanation(
                    range_source
                )
                affect._auto_resolved = True
                marked_notaffected += 1
            elif osv_status is OsvStatus.AFFECTED:
                affect.auto_resolve(flaw_has_high_cvss_score=flaw_has_high_cvss_score)
                if (
                    apply_labels
                    and affect.affectedness == Affect.AffectAffectedness.NEW
                ):
                    _apply_label(flaw, LABEL_MANUAL_TRIAGE)
            else:
                affect.affectedness = Affect.AffectAffectedness.NEW
                affect.resolution = Affect.AffectResolution.NOVALUE
                if apply_labels:
                    _apply_label(flaw, LABEL_MANUAL_TRIAGE)

            affect.save(raise_validation_error=False)
            created += 1

    return {
        "created": created,
        "skipped": skipped,
        "skipped_existing": skipped_existing,
        "marked_notaffected": marked_notaffected,
    }


def _sync_hummingbird_affects_from_results(
    flaw: Flaw,
    results: list,
    flaw_component: str,
    *,
    ecosystem: str = "",
    upstream_purls: list[dict] | None = None,
    resolved_name: str = "",
    cveorg_purls_loader=None,
) -> dict[str, int]:
    """Create Hummingbird affects independently of ACE's resolution policy."""
    stats = {"created": 0, "skipped": 0, "skipped_existing": 0, "marked_notaffected": 0}
    pkg_info, range_source = _package_info_for_component(
        flaw_component, upstream_purls, ecosystem, cveorg_purls_loader
    )

    with transaction.atomic():
        for result in results:
            ps_update_stream = getattr(result, "ps_update_stream", None)
            purls = getattr(result, "purls", None) or []
            purl_str = purls[0] if purls else None
            if not ps_update_stream or not purl_str:
                logger.warning(
                    "Skipping lib_newtopia result missing ps_update_stream or purls: %s",
                    getattr(result, "build_nvr", None),
                )
                stats["skipped"] += 1
                continue

            ps_component = Affect(purl=purl_str).ps_component_from_purl()
            if (
                ps_component
                and Affect.objects.filter(
                    flaw=flaw,
                    ps_update_stream=ps_update_stream,
                    ps_component=ps_component,
                ).exists()
            ):
                stats["skipped_existing"] += 1
                continue

            osv_status, range_str, version_checked = _osv_version_status(
                purl_str,
                pkg_info,
                result=result,
                query_component=resolved_name or flaw_component,
            )
            affect = Affect(
                flaw=flaw,
                ps_update_stream=ps_update_stream,
                purl=purl_str,
                ps_component=ps_component,
                acl_read=flaw.acl_read,
                acl_write=flaw.acl_write,
                created_by="AffectCreationEngine",
                updated_by="AffectCreationEngine",
                assist_meta=_range_assist_meta(
                    range_str, version_checked, osv_status, range_source
                ),
            )
            if osv_status is OsvStatus.NOT_AFFECTED:
                affect.affectedness = Affect.AffectAffectedness.NOTAFFECTED
                affect.resolution = Affect.AffectResolution.NOVALUE
                affect.not_affected_justification = (
                    NotAffectedJustification.VULN_CODE_NOT_PRESENT
                )
                affect.affectedness_explanation = _not_affected_explanation(
                    range_source
                )
                stats["marked_notaffected"] += 1
            else:
                affect.affectedness = Affect.AffectAffectedness.AFFECTED
                affect.resolution = Affect.AffectResolution.DELEGATED
                origin = "CVE.org" if range_source == "cveorg" else "OSV"
                affect.affectedness_explanation = (
                    f"{origin} status '{osv_status.value}' does not establish that "
                    "the vulnerable code is absent. Hummingbird affects default to "
                    "AFFECTED/DELEGATED so a tracker can be filed regardless of "
                    "impact or CVSS score."
                )

            affect._auto_resolved = True
            affect.save(raise_validation_error=False)
            stats["created"] += 1

    return stats


def _is_ace_eligible(flaw: Flaw) -> bool:
    return (
        flaw.workflow_name in ("DEFAULT", "REVIEW")
        and flaw.workflow_state not in ("", "NEW", "DONE")
        and not (flaw.assist_meta or {}).get("ace_qualified")
    )


def qualify_flaw_for_ace(flaw_id: str) -> None:
    """
    Apply pre-filter labels once, the first time a flaw is processable.

    Applying the ``auto-affects`` label enqueues affect creation. Other
    outcomes (``manual-triage``, ``potential-rejection``, ``auto-rejected``)
    are labels only. A later entry into an eligible state does not run again.
    """
    flaw = Flaw.objects.get(uuid=flaw_id)
    if not _is_ace_eligible(flaw):
        return
    if not any(c and str(c).strip() for c in (flaw.components or [])):
        return

    pre_filter_results = _collect_pre_filter_results(flaw)
    skip_result = next(
        (pf for _, _, pf in pre_filter_results if pf.action is PreFilterAction.SKIP),
        None,
    )
    if skip_result:
        with transaction.atomic():
            _ace_qualified(flaw, [skip_result.label] if skip_result.label else [])
            _apply_label(flaw, skip_result.label, reason=skip_result.reason)
        logger.info(
            "ACE qualification skip for flaw=%s: %s", flaw_id, skip_result.reason
        )
        return

    auto = next(
        (pf for _, _, pf in pre_filter_results if pf.label == LABEL_AUTO_AFFECTS),
        None,
    )
    if auto:
        with transaction.atomic():
            _ace_qualified(flaw, [LABEL_AUTO_AFFECTS])
            _apply_label(flaw, LABEL_AUTO_AFFECTS, reason=auto.reason)
        logger.info("ACE qualification applied auto-affects for flaw=%s", flaw_id)
        return

    labels: list[str] = []
    pending: list[PreFilterResult] = []
    for _, _, pre_filter in pre_filter_results:
        if pre_filter.label and pre_filter.label not in labels:
            labels.append(pre_filter.label)
            pending.append(pre_filter)
    with transaction.atomic():
        _ace_qualified(flaw, labels)
        for pre_filter in pending:
            _apply_label(flaw, pre_filter.label, reason=pre_filter.reason)
    logger.info("ACE qualification labels=%s for flaw=%s", labels, flaw_id)


def _ace_qualified(flaw: Flaw, labels: list[str]) -> None:
    _write_flaw_assist_meta(flaw, "ace_qualified", {"labels": labels})


def _ranges_by_source_component(ranges: list) -> dict[str, dict]:
    """Index sibling range objects by exact ``source_component`` string."""
    indexed: dict[str, dict] = {}
    for entry in ranges or []:
        if not isinstance(entry, dict):
            continue
        source = entry.get("source_component")
        if not isinstance(source, str) or not source.strip():
            continue
        indexed[source.strip()] = entry
    return indexed


def _is_downstream_catalog_query_error(hit) -> bool:
    """True when lib-newtopia returned a catalog query failure sentinel."""
    if DownstreamCatalogQueryError is not None and isinstance(
        hit, DownstreamCatalogQueryError
    ):
        return True
    return bool(getattr(hit, "query_error", None))


def _apply_catalog_range_status(
    flaw: Flaw,
    affect: Affect,
    osv_status: OsvStatus,
    *,
    flaw_has_high_cvss_score: bool,
) -> str:
    """Apply classic OSV ranging outcomes to a newly created catalog affect."""
    if osv_status is OsvStatus.NOT_AFFECTED:
        affect.affectedness = Affect.AffectAffectedness.NOTAFFECTED
        affect.resolution = Affect.AffectResolution.NOVALUE
        affect.not_affected_justification = (
            NotAffectedJustification.VULN_CODE_NOT_PRESENT
        )
        affect.affectedness_explanation = (
            "OSV data indicates the vulnerable code is not present in this version. "
            "Affectedness set to NOTAFFECTED with justification "
            "'Vulnerable Code not Present'."
        )
        affect._auto_resolved = True
        return "notaffected"

    if osv_status is OsvStatus.AFFECTED:
        affect.auto_resolve(flaw_has_high_cvss_score=flaw_has_high_cvss_score)
        if affect.affectedness == Affect.AffectAffectedness.NEW:
            _apply_label(
                flaw,
                LABEL_MANUAL_TRIAGE,
                reason=(
                    f"Downstream catalog range marked "
                    f"{affect.assist_meta.get('downstream_name')} affected, "
                    "but its PS update stream or module is not resolvable; "
                    "left NEW for manual triage."
                ),
            )
            return "new"
        return "affected"

    affect.affectedness = Affect.AffectAffectedness.NEW
    affect.resolution = Affect.AffectResolution.NOVALUE
    _apply_label(
        flaw,
        LABEL_MANUAL_TRIAGE,
        reason=(
            f"Downstream catalog ranging for "
            f"{affect.assist_meta.get('downstream_name')} is "
            f"{osv_status.value}; left NEW for manual triage."
        ),
    )
    return "new"


def _catalog_status_from_package(
    purl_str: str,
    hit,
    source_component: str,
    pkg_info: PackageInfo,
    range_source: str,
) -> tuple[OsvStatus, dict[str, Any]]:
    """Run ``_osv_version_status`` and build assist_meta for a catalog hit."""
    osv_status, range_str, version_checked = _osv_version_status(
        purl_str,
        pkg_info,
        result=hit,
        query_component=source_component,
        version_ecosystem=_purl_version_ecosystem(purl_str),
    )
    return osv_status, {
        "osv_range_used": range_str,
        "osv_version_checked": version_checked,
        "osv_status": osv_status.value,
        "range_source": range_source,
    }


def _catalog_hit_range_outcome(
    hit,
    ranges_index: dict[str, dict],
    osv_purls: list[dict] | None = None,
    cveorg_purls: list[dict] | None = None,
) -> tuple[OsvStatus, str, str | None, dict[str, Any]]:
    """Evaluate one porcelain hit: OSV, then CVE.org, then sibling extract.

    Returns ``(osv_status, purl_str, ps_component, assist_meta)``.
    ``NO_VERSION`` / ``UNKNOWN`` from a usable OSV or CVE.org range stop the
    chain. Only ``NO_MATCH`` / ``NO_RANGE`` fall through.
    """
    purl_str = (getattr(hit, "purls", None) or [None])[0]
    source_component = getattr(hit, "source_component", None)
    if isinstance(source_component, str):
        source_component = source_component.strip() or None
    else:
        source_component = None
    downstream_name = getattr(hit, "downstream_name", None)
    downstream_query = getattr(hit, "downstream_query", None)

    assist_meta: dict[str, Any] = {
        "downstream_name": downstream_name,
        "downstream_query": downstream_query,
    }
    osv_status = OsvStatus.NO_MATCH
    ps_component = Affect(purl=purl_str).ps_component_from_purl()
    needle = source_component or ""

    if needle:
        osv_pkg = match_component_to_upstream(
            needle, osv_purls or [], ecosystem="", fuzzy=True
        )
        if osv_pkg is not None:
            status, meta = _catalog_status_from_package(
                purl_str, hit, needle, osv_pkg, "osv"
            )
            if status not in (OsvStatus.NO_MATCH, OsvStatus.NO_RANGE):
                assist_meta.update(meta)
                return status, purl_str, ps_component, assist_meta

        cve_pkg = match_component_to_upstream(
            needle, cveorg_purls or [], ecosystem="", fuzzy=True
        )
        if cve_pkg is not None:
            status, meta = _catalog_status_from_package(
                purl_str, hit, needle, cve_pkg, "cveorg"
            )
            if status not in (OsvStatus.NO_MATCH, OsvStatus.NO_RANGE):
                assist_meta.update(meta)
                return status, purl_str, ps_component, assist_meta

    range_entry = ranges_index.get(source_component) if source_component else None

    if range_entry is None:
        osv_status = OsvStatus.NO_MATCH
    elif isinstance(range_entry.get("ranges"), list) and range_entry.get("ranges"):
        pkg_info = entry_to_package_info(
            {
                "name": source_component,
                "ranges": range_entry["ranges"],
            }
        )
        osv_status, meta = _catalog_status_from_package(
            purl_str, hit, needle, pkg_info, "sibling"
        )
        assist_meta.update(meta)
    elif isinstance(range_entry.get("versions"), list) and range_entry.get("versions"):
        versions_used = [
            str(v) for v in range_entry["versions"] if v is not None and str(v).strip()
        ]
        if not versions_used:
            osv_status = OsvStatus.NO_RANGE
        else:
            version_eco = _purl_version_ecosystem(purl_str)
            version_str = _extract_version_from_result(
                purl_str,
                hit,
                query_component=source_component or "",
            )
            version_checked = extract_upstream_version(version_str, version_eco or "")
            # Upstream sibling versions must not use the downstream rpm
            # override (e.g. 1.0.0-beta1 must not collapse to 1.0.0).
            versions_normalized = [
                extract_upstream_version(v, "") for v in versions_used
            ]
            versions_normalized = [v for v in versions_normalized if v is not None]
            if version_checked is None:
                osv_status = OsvStatus.NO_VERSION
            elif version_checked in versions_normalized:
                osv_status = OsvStatus.AFFECTED
            else:
                osv_status = OsvStatus.NOT_AFFECTED
            assist_meta["osv_versions"] = versions_used
            assist_meta["osv_version_checked"] = version_checked
        assist_meta["osv_status"] = osv_status.value
        assist_meta["range_source"] = "sibling"
    else:
        osv_status = OsvStatus.NO_MATCH

    if "osv_status" not in assist_meta:
        assist_meta["osv_status"] = osv_status.value
    return osv_status, purl_str, ps_component, assist_meta


def _prefer_catalog_range_outcome(
    current: tuple[OsvStatus, str, str | None, dict[str, Any]] | None,
    candidate: tuple[OsvStatus, str, str | None, dict[str, Any]],
) -> tuple[OsvStatus, str, str | None, dict[str, Any]]:
    """Pick the most-affected ranging outcome for a shared affect key."""
    if current is None:
        return candidate
    cur_status = current[0]
    new_status = candidate[0]
    if new_status is OsvStatus.AFFECTED:
        return candidate
    if cur_status is OsvStatus.AFFECTED:
        return current
    if (
        cur_status is OsvStatus.NOT_AFFECTED
        and new_status is not OsvStatus.NOT_AFFECTED
    ):
        return candidate
    return current


def _run_chromium_workflow_if_needed(
    flaw: Flaw, components: list[str]
) -> dict[str, int]:
    """Run the legacy Chromium handler when a component selects that workflow."""
    empty = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    for component in components:
        pf = _pre_filter_component(flaw, component, "")
        if pf.action is not PreFilterAction.SPECIAL:
            continue
        if pf.workflow is not SpecialWorkflow.CHROMIUM:
            continue
        _apply_label(flaw, pf.label, reason=pf.reason)
        return _handle_chromium(flaw)
    return empty


def _sync_downstream_affects(
    flaw: Flaw,
    hits: list,
    ranges: list,
) -> dict[str, int]:
    """Create affects from porcelain hits and range each build.

    Prefer ``UpstreamData`` OSV, then a stored CVE.org row, then the
    description-extract sibling ``ranges`` list.

    Multiple builds that share ``(ps_update_stream, ps_component)`` are combined
    before save: any ``AFFECTED`` hit wins; ``NOT_AFFECTED`` only when every hit
    in the group is out of range. Chromium stream keys are left to
    :func:`_handle_chromium`.
    """
    created = 0
    skipped = 0
    skipped_existing = 0
    marked_notaffected = 0
    flaw_has_high_cvss_score = flaw.has_high_cvss_score
    ranges_index = _ranges_by_source_component(ranges)
    osv_data = flaw.upstream_data.filter(source=UpstreamData.Source.OSV).first()
    osv_purls = list(osv_data.upstream_purls or []) if osv_data is not None else []
    cve_data = flaw.upstream_data.filter(source=UpstreamData.Source.CVEORG).first()
    cveorg_purls = list(cve_data.upstream_purls or []) if cve_data is not None else []
    chromium_keys = frozenset(CHROMIUM_STREAMS)
    grouped: dict[tuple[str, str | None], list] = defaultdict(list)

    with transaction.atomic():
        for hit in hits:
            if _is_downstream_catalog_query_error(hit):
                _apply_label(
                    flaw,
                    LABEL_MANUAL_TRIAGE,
                    reason=(
                        "Downstream catalog query failed for "
                        f"{getattr(hit, 'downstream_name', None) or 'unknown'}; "
                        f"{getattr(hit, 'query_error', 'unknown error')}. "
                        "No affect created; left for manual triage."
                    ),
                )
                skipped += 1
                continue

            ps_update_stream = getattr(hit, "ps_update_stream", None)
            purls = getattr(hit, "purls", None) or []
            purl_str = purls[0] if purls else None
            if not ps_update_stream or not purl_str:
                logger.warning(
                    "Skipping _downstream result missing ps_update_stream or purl: %s",
                    getattr(hit, "build_nvr", None),
                )
                skipped += 1
                continue

            try:
                ps_component = Affect(purl=purl_str).ps_component_from_purl()
            except Exception:
                logger.exception(
                    "Skipping _downstream result with invalid purl for flaw=%s stream=%s",
                    flaw.uuid,
                    ps_update_stream,
                )
                try:
                    with transaction.atomic():
                        _apply_label(
                            flaw,
                            LABEL_MANUAL_TRIAGE,
                            reason=(
                                "Downstream catalog ranging failed for "
                                f"{getattr(hit, 'downstream_name', None)}; "
                                "left for manual triage."
                            ),
                        )
                except Exception:
                    logger.exception(
                        "Failed to apply manual-triage label for flaw=%s", flaw.uuid
                    )
                skipped += 1
                continue
            key = (ps_update_stream, ps_component)
            if key in chromium_keys:
                skipped_existing += 1
                continue
            grouped[key].append(hit)

        for (ps_update_stream, ps_component), group_hits in grouped.items():
            if (
                ps_component
                and Affect.objects.filter(
                    flaw=flaw,
                    ps_update_stream=ps_update_stream,
                    ps_component=ps_component,
                ).exists()
            ):
                skipped_existing += len(group_hits)
                continue

            chosen: tuple[OsvStatus, str, str | None, dict[str, Any]] | None = None
            downstream_name = None
            try:
                with transaction.atomic():
                    for hit in group_hits:
                        downstream_name = getattr(hit, "downstream_name", None)
                        outcome = _catalog_hit_range_outcome(
                            hit,
                            ranges_index,
                            osv_purls=osv_purls,
                            cveorg_purls=cveorg_purls,
                        )
                        chosen = _prefer_catalog_range_outcome(chosen, outcome)

                    if chosen is None:
                        logger.warning(
                            "No ranging outcome for _downstream group flaw=%s "
                            "stream=%s component=%s",
                            flaw.uuid,
                            ps_update_stream,
                            ps_component,
                        )
                        skipped += len(group_hits)
                        continue
                    osv_status, purl_str, resolved_component, assist_meta = chosen
                    affect = Affect(
                        flaw=flaw,
                        ps_update_stream=ps_update_stream,
                        purl=purl_str,
                        ps_component=resolved_component or ps_component,
                        acl_read=flaw.acl_read,
                        acl_write=flaw.acl_write,
                        created_by="AffectCreationEngine",
                        updated_by="AffectCreationEngine",
                        assist_meta=assist_meta,
                    )
                    apply_outcome = _apply_catalog_range_status(
                        flaw,
                        affect,
                        osv_status,
                        flaw_has_high_cvss_score=flaw_has_high_cvss_score,
                    )
                    affect.save(raise_validation_error=False)
            except Exception:
                logger.exception(
                    "Failed to save _downstream affect for flaw=%s stream=%s",
                    flaw.uuid,
                    ps_update_stream,
                )
                try:
                    with transaction.atomic():
                        _apply_label(
                            flaw,
                            LABEL_MANUAL_TRIAGE,
                            reason=(
                                f"Downstream catalog ranging failed for "
                                f"{downstream_name}; left for manual triage."
                            ),
                        )
                except Exception:
                    logger.exception(
                        "Failed to apply manual-triage label for flaw=%s", flaw.uuid
                    )
                skipped += len(group_hits)
                continue

            created += 1
            if apply_outcome == "notaffected":
                marked_notaffected += 1

    return {
        "created": created,
        "skipped": skipped,
        "skipped_existing": skipped_existing,
        "marked_notaffected": marked_notaffected,
    }


def _sync_downstream_catalog(
    flaw: Flaw,
    catalog: list,
    ranges: list,
    settings: AffectSettings,
    trigger: str,
) -> dict[str, int]:
    """Search bomq via lib-newtopia porcelain and range each hit."""
    totals: dict[str, int] = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }
    querier = NewtopiaQuerier()  # type: ignore[misc]
    desc = (
        "NewtopiaQuerier().search_from_downstream_catalog("
        f"catalog, products={settings.auto_create_ps_modules!r}, "
        f"exclude_products={settings.exclude_ps_modules!r})"
    )
    try:
        hits = querier.search_from_downstream_catalog(
            catalog,
            products=settings.auto_create_ps_modules,
            exclude_products=settings.exclude_ps_modules,
        )
    except Exception:
        logger.exception(
            "Failed to search _downstream catalog for flaw=%s",
            flaw.uuid,
        )
        _apply_label(
            flaw,
            LABEL_MANUAL_TRIAGE,
            reason=("Downstream catalog search failed; left for manual triage."),
        )
        hits = []

    _write_flaw_assist_meta(
        flaw,
        "ace",
        {
            "tool_name": _ace_tool_name(),
            "trigger": trigger,
            "queries": [
                {
                    "tool_input": desc,
                    "results": [repr(hit) for hit in hits],
                }
            ],
        },
    )
    stats = _sync_downstream_affects(flaw, hits, ranges)
    for key in stats:
        totals[key] += stats[key]

    logger.info(
        "sync_flaw_affects_from_newcli flaw=%s downstream_records=%s %s",
        flaw.uuid,
        len(catalog),
        totals,
    )
    return totals


@app.task(queue="high")
@bypass_rls
def sync_flaw_affects_from_newcli(
    flaw_id: str, trigger: str = "unknown"
) -> dict[str, Any]:
    """
    When the latest ``aegis_meta["_downstream"]`` entry is a usable catalog and
    the flaw impact is in
    :attr:`osidb.models.affect.AffectSettings.downstream_catalog_enabled_impacts`
    (default ``[]``, off; set e.g. ``["IMPORTANT"]`` to enable), ACE searches
    bomq through ``NewtopiaQuerier.search_from_downstream_catalog`` and applies
    the sibling ``ranges`` / ``versions`` per build. ``Flaw.components`` is not
    searched on that path. Otherwise, for each entry in ``Flaw.components``,
    query lib_newtopia and create affects for each result: ``ps_update_stream``
    and ``purl`` are taken from the result objects returned by
    ``NewtopiaQuerier``. Existing affects for the same flaw, stream, and
    ``ps_component`` (inferred from the purl) are left unchanged.

    ``SEARCH`` results are queried, including low-confidence components labeled
    ``potential-rejection``. Chromium and Go stdlib keep their special-case handlers.

    The set of PS modules queried is controlled by
    :attr:`osidb.models.affect.AffectSettings.auto_create_ps_modules`
    (``OSIDB_AFFECTS_AUTO_CREATE_PS_MODULES``, JSON list; default ``[]``).

    When :attr:`osidb.models.affect.AffectSettings.auto_create` is true
    (``OSIDB_AFFECTS_AUTO_CREATE``), applying an ``auto-affects`` workflow label
    registers this task on :func:`django.db.transaction.on_commit`. Component
    edits and later workflow moves do not.

    If ``lib_newtopia`` is not installed this task is a no-op — it logs a warning and returns
    without creating any affects. Install the package from the internal Nexus repository
    (``PRODSEC_PYPI_INDEX_URL``) to enable automatic affect creation.
    """
    if not HAS_LIB_NEWTOPIA:
        logger.warning(
            "lib_newtopia is not installed; skipping automatic affect creation for flaw %s. "
            "Install lib-newtopia from the internal Nexus repository to enable this feature.",
            flaw_id,
        )
        return {"skipped_reason": "lib_newtopia not installed"}

    flaw = Flaw.objects.get(uuid=flaw_id)

    if flaw.workflow_name not in ("DEFAULT", "REVIEW") or flaw.workflow_state in (
        "",
        "NEW",
        "DONE",
    ):
        logger.info(
            "Skipping auto-affect creation for flaw %s: "
            "workflow_name=%r, workflow_state=%r "
            "(requires DEFAULT or REVIEW workflow, not NEW or DONE)",
            flaw_id,
            flaw.workflow_name,
            flaw.workflow_state,
        )
        return {"skipped_reason": "workflow gate: not eligible"}

    components = _nonempty_components(flaw.components)
    blocked = _skip_if_blocklisted(flaw, components)
    if blocked is not None:
        return blocked

    # Chromium CVEs get no automatic trackers (OSIDB-5873). Label before
    # any affect is created, on both the catalog and component paths.
    if any(_is_chromium_component(component) for component in components):
        _apply_label(flaw, LABEL_MANUAL_TRIAGE, reason=CHROMIUM_MANUAL_TRIAGE_REASON)

    settings = AffectSettings()
    catalog_entry = _enabled_downstream_catalog(flaw, settings)
    if catalog_entry is not None:
        catalog, ranges = catalog_entry
        # Empty catalog with no Flaw.components means nothing to search.
        if not catalog and not components:
            raise ValueError(f"Flaw {flaw.uuid} has no non-empty components to search")
        # Chromium owns fedora-all / epel-all before catalog ranging; catalog
        # skips those keys. Go stdlib still runs after the catalog.
        totals = _run_chromium_workflow_if_needed(flaw, components)
        # Advisory CVSS must be visible when catalog affects call auto_resolve.
        flaw.refresh_from_db()
        catalog_totals = _sync_downstream_catalog(
            flaw, catalog, ranges, settings, trigger
        )
        for key, value in catalog_totals.items():
            totals[key] = totals.get(key, 0) + value
        special = _apply_special_component_workflows(
            flaw, components, settings, trigger
        )
        for key, value in special.items():
            totals[key] = totals.get(key, 0) + value
        return totals

    if not components:
        raise ValueError(f"Flaw {flaw.uuid} has no non-empty components to search")

    ps_modules = settings.auto_create_ps_modules
    exclude_ps_modules = settings.exclude_ps_modules
    totals: dict[str, int] = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "pre_filtered": 0,
    }

    osv_data = flaw.upstream_data.filter(source=UpstreamData.Source.OSV).first()
    upstream_purls: list[dict] = osv_data.upstream_purls if osv_data else []

    # Blocklist is owned by _skip_if_blocklisted above. Per-component pre-filter
    # still labels and routes SEARCH / SPECIAL / MANUAL outcomes.
    pre_filter_results = _collect_pre_filter_results(flaw)

    query_log: list[dict] = []
    cveorg_purls = _cveorg_purls_loader(flaw)

    for flaw_component, ecosystem, pre_filter in pre_filter_results:
        _apply_label(flaw, pre_filter.label, reason=pre_filter.reason)

        if pre_filter.action is PreFilterAction.SPECIAL:
            # Special workflow handling
            if pre_filter.workflow is SpecialWorkflow.CHROMIUM:
                stats = _handle_chromium(flaw)
            elif pre_filter.workflow is SpecialWorkflow.GO_STDLIB:
                stats = _handle_go_stdlib(
                    flaw,
                    flaw_component,
                    ps_modules,
                    upstream_purls,
                    exclude_products=exclude_ps_modules,
                    trigger=trigger,
                    cveorg_purls_loader=cveorg_purls,
                )
            else:
                stats = {}
            for key in stats:
                totals[key] += stats[key]
            continue

        if pre_filter.action is not PreFilterAction.SEARCH:
            logger.info(
                "Pre-filter %s for flaw=%s component=%r: %s",
                pre_filter.action,
                flaw_id,
                flaw_component,
                pre_filter.reason,
            )
            totals["pre_filtered"] += 1
            continue

        for resolved_name in pre_filter.resolved_names:
            results = _query_newtopia(
                resolved_name,
                ps_modules,
                ecosystem=ecosystem,
                exclude_products=exclude_ps_modules,
                query_log=query_log,
            )
            stats = _sync_affects_from_results(
                flaw,
                results,
                flaw_component,
                ps_modules,
                ecosystem=ecosystem,
                upstream_purls=upstream_purls,
                resolved_name=resolved_name,
                exclude_products=exclude_ps_modules,
                trigger=trigger,
                cveorg_purls_loader=cveorg_purls,
            )
            for key in stats:
                totals[key] += stats[key]

    if query_log:
        _write_flaw_assist_meta(
            flaw,
            "ace",
            {
                "tool_name": _ace_tool_name(),
                "trigger": trigger,
                "queries": query_log,
            },
        )

    logger.info(
        "sync_flaw_affects_from_newcli flaw=%s components=%s %s",
        flaw_id,
        components,
        totals,
    )
    return totals


@app.task(queue="high")
@bypass_rls
def sync_hummingbird_affects(flaw_id: str, trigger: str = "unknown") -> dict[str, Any]:
    """
    Create hummingbird affects for a flaw based on its components.

    Unlike the main ACE task (:func:`sync_flaw_affects_from_newcli`), this task:
    - Has no workflow gate (runs regardless of workflow type/state)
    - Has minimal pre-filtering (blocklist only; no manual-triage guards)
    - Only queries hummingbird ps_modules
    - Never applies labels

    The set of PS modules queried is controlled by
    :attr:`osidb.models.affect.AffectSettings.hummingbird_ps_modules`
    (``OSIDB_AFFECTS_HUMMINGBIRD_PS_MODULES``, JSON list; default ``["hummingbird-1"]``).

    When :attr:`osidb.models.affect.AffectSettings.auto_create` is true
    (``OSIDB_AFFECTS_AUTO_CREATE``), changes to :attr:`~osidb.models.flaw.flaw.Flaw.components`
    register this task on :func:`django.db.transaction.on_commit` from a ``pre_save`` signal
    on :class:`~osidb.models.flaw.flaw.Flaw`.

    If ``lib_newtopia`` is not installed this task is a no-op — it logs a warning and returns
    without creating any affects. Install the package from the internal Nexus repository
    (``PRODSEC_PYPI_INDEX_URL``) to enable automatic affect creation.
    """
    if not HAS_LIB_NEWTOPIA:
        logger.warning(
            "lib_newtopia is not installed; skipping hummingbird affect creation for flaw %s. "
            "Install lib-newtopia from the internal Nexus repository to enable this feature.",
            flaw_id,
        )
        return {"skipped_reason": "lib_newtopia not installed"}

    flaw = Flaw.objects.get(uuid=flaw_id)
    settings = AffectSettings()
    hummingbird_ps_modules = settings.hummingbird_ps_modules

    if not hummingbird_ps_modules:
        logger.info(
            "Skipping hummingbird affect creation for flaw %s: no hummingbird ps_modules configured",
            flaw_id,
        )
        return {"skipped_reason": "no hummingbird ps_modules configured"}

    components = _flaw_components(flaw)
    totals: dict[str, int] = {
        "created": 0,
        "skipped": 0,
        "skipped_existing": 0,
        "marked_notaffected": 0,
        "blocklisted": 0,
    }

    osv_data = flaw.upstream_data.filter(source=UpstreamData.Source.OSV).first()
    upstream_purls: list[dict] = osv_data.upstream_purls if osv_data else []
    component_ecosystems = osv_data.component_ecosystems if osv_data else {}
    aegis_ecosystems = _aegis_ecosystems(flaw)
    query_log: list[dict] = []
    cveorg_purls = _cveorg_purls_loader(flaw)

    for flaw_component in components:
        component_lower = flaw_component.strip().lower()

        # Blocklist check - skip this component if blocklisted, but continue processing others
        block = BlocklistEntry.objects.filter(name=component_lower).first()
        if block:
            logger.info(
                "Hummingbird: skipping blocklisted component %r for flaw=%s (reason: %s)",
                flaw_component,
                flaw_id,
                block.reason,
            )
            totals["blocklisted"] += 1
            continue

        # Determine ecosystem
        ecosystems = _resolve_ecosystems(
            flaw_component, component_ecosystems, aegis_ecosystems
        )

        # Resolve component name
        resolved, _ = _resolve_component(flaw_component)

        for ecosystem in ecosystems:
            for resolved_name in resolved:
                results = _query_newtopia(
                    resolved_name,
                    hummingbird_ps_modules,
                    ecosystem=ecosystem,
                    query_log=query_log,
                )
                stats = _sync_hummingbird_affects_from_results(
                    flaw,
                    results,
                    flaw_component,
                    ecosystem=ecosystem,
                    upstream_purls=upstream_purls,
                    resolved_name=resolved_name,
                    cveorg_purls_loader=cveorg_purls,
                )
                for key in stats:
                    totals[key] += stats[key]

    if query_log:
        _write_flaw_assist_meta(
            flaw,
            "hummingbird",
            {
                "tool_name": _ace_tool_name(),
                "trigger": trigger,
                "queries": query_log,
            },
        )

    logger.info(
        "sync_hummingbird_affects flaw=%s components=%s %s",
        flaw_id,
        components,
        totals,
    )
    return totals
