"""
osv_ranges.py — Match Flaw components to OSV upstream version ranges.

Adapts the PackageInfo / _extract_osv_packages logic from vulncli/intake.py
to work directly on the upstream_purls list stored in UpstreamData (no HTTP
fetch needed — the data is already present in the database).

Depends on lib_newtopia (>= 1.2.1) for version comparison.
"""

from __future__ import annotations

import enum
import logging
import re
from dataclasses import dataclass

from packageurl import PackageURL

from apps.ace.constants import OSV_ECOSYSTEM_MAP


class CveOrgStatus(enum.StrEnum):
    """CVE.org default status stored on a package range.

    These are the three values ACE maps back onto lib_newtopia's ``OsvStatus``
    by value. The library enum is not imported here: it is untyped, and it is
    absent from public CI.
    """

    AFFECTED = "affected"
    NOT_AFFECTED = "not_affected"
    UNKNOWN = "unknown"


log = logging.getLogger(__name__)

# Only SEMVER and ECOSYSTEM range types yield meaningful version bounds.
# GIT ranges (commit hashes) are skipped — version comparison is not possible.
_RANGE_TYPES = {"semver", "ecosystem"}

# CVE.org defaultStatus values. Anything else, including a blank field, is unknown.
_CVE_DEFAULT_STATUS = {
    "affected": CveOrgStatus.AFFECTED,
    "unaffected": CveOrgStatus.NOT_AFFECTED,
    "unknown": CveOrgStatus.UNKNOWN,
}


@dataclass
class _RangeGroup:
    """A single (introduced, fixed/last_affected) pair from an OSV range."""

    introduced: str
    fixed: str
    last_affected: str

    def to_expr(self) -> str | None:
        parts = []
        intro = self.introduced.strip()
        fixed = self.fixed.strip()
        last = self.last_affected.strip()

        is_zero_intro = intro in ("0", "0.0", "0.0.0")

        if intro and not is_zero_intro:
            parts.append(f">= {intro}")

        if fixed:
            parts.append(f"< {fixed}")
        elif last:
            parts.append(f"<= {last}")
        elif is_zero_intro:
            # Unbounded: introduced from zero with no fix — all versions affected.
            # Return ">= 0" so the group is not silently filtered out.
            return ">= 0"

        return ", ".join(parts) or None


@dataclass
class PackageInfo:
    """Package info extracted from one or more OSV upstream_purls records.

    Supports multiple disjoint version ranges (e.g. jackson-core has ranges
    across 2.15.x, 2.19.x, and 3.x branches).  ``affected_range()`` emits
    ``||``-separated OR groups that ``parse_version_range_or()`` can parse.
    """

    name: str
    ecosystem: str  # normalised (e.g. "cargo", "maven", "rpm")
    purl: str
    # Legacy single-range fields kept for backward compatibility
    introduced: str  # "" means "from the beginning"
    fixed: str  # "" means "no fix yet / unknown"
    last_affected: str  # alternative to fixed (inclusive upper bound)
    range_groups: list[_RangeGroup] | None = None
    # A CVE.org value is the status of versions outside the listed intervals.
    cve_default_status: CveOrgStatus | None = None

    def affected_range(self) -> str | None:
        """
        Convert OSV events to a lib_newtopia range expression string.

        When multiple range groups exist, they are joined with ``||`` so that
        ``parse_version_range_or()`` treats them as OR groups.

        Examples:
          Single:    introduced="0",   fixed="2.15.0"       →  "< 2.15.0"
          Disjoint:  [2.15.0-<2.18.6, 2.19.0-<2.21.1]      →  ">= 2.15.0, < 2.18.6 || >= 2.19.0, < 2.21.1"
          (no events)                                        →  None
        """
        if self.range_groups:
            exprs = []
            for rg in self.range_groups:
                expr = rg.to_expr()
                if expr:
                    exprs.append(expr)
            return " || ".join(exprs) or None

        # Fallback: legacy single-range fields — reuse _RangeGroup.to_expr()
        return _RangeGroup(
            introduced=self.introduced,
            fixed=self.fixed,
            last_affected=self.last_affected,
        ).to_expr()


@dataclass(frozen=True)
class FixBounds:
    """First-fixed versions the RPM upper-bound policy may trust.

    A first-fixed version ("upper bound" of a range) is the only bound the
    policy trusts for an RPM version of the queried component: RHEL
    backports can add vulnerable code without changing the base version, so
    an introduced bound never proves an RPM unaffected — while a build at
    or above every first-fixed version carries every fix in its upstream
    lineage and conclusively lacks the vulnerable code (with first-fixed
    versions 2.0 and 4.0, a 3.0 build is above one fix but below the
    other: a group stays unresolved, so the verdict stays inconclusive).

    ``versions`` holds every distinct ``fixed`` version in the evidence, in
    deterministic order — empty when no range group carries a ``fixed``
    event at all (introduced-only or ``last_affected`` evidence, an explicit
    affected-versions list).  ``all_bounded`` is true only when every range
    group carries a ``fixed`` event: with an open-ended or
    ``last_affected`` group present, no build can be conclusively at or
    above every fix, so only the "below every fix" region stays usable.
    """

    versions: tuple[str, ...] = ()
    all_bounded: bool = False


def resolve_fix_bounds(pkg_info: PackageInfo) -> FixBounds:
    """Collect the first-fixed versions the RPM upper-bound policy may trust.

    Identical groups (e.g. a SEMVER and an ECOSYSTEM range restating one
    interval) collapse naturally into the set. The versions are ordered
    lexicographically — only for deterministic range expressions and
    assist_meta; the comparison engine interprets them itself. The legacy
    single-range fields are used when ``range_groups`` is absent.
    """
    if pkg_info.range_groups:
        groups: list[_RangeGroup] = list(pkg_info.range_groups)
    else:
        groups = [
            _RangeGroup(
                introduced=pkg_info.introduced,
                fixed=pkg_info.fixed,
                last_affected=pkg_info.last_affected,
            )
        ]

    fixed_versions: set[str] = set()
    all_bounded = bool(groups)
    for group in groups:
        fixed = group.fixed.strip()
        if fixed:
            fixed_versions.add(fixed)
        else:
            all_bounded = False
    return FixBounds(
        versions=tuple(sorted(fixed_versions)),
        all_bounded=all_bounded,
    )


def _cve_default_status(entry: dict) -> CveOrgStatus:
    """Status of versions the CVE record does not list as affected."""
    raw = entry.get("cve_default_status")
    key = raw if isinstance(raw, str) else ""
    return _CVE_DEFAULT_STATUS.get(key, CveOrgStatus.UNKNOWN)


def entry_to_package_info(entry: dict) -> PackageInfo:
    """
    Convert one upstream_purls dict entry to a PackageInfo.

    A stored ``cve_default_status`` is the status of versions outside the
    listed intervals. An empty value is unknown. OSV entries omit the key.

    upstream_purls entries are produced by the OSV collector
    (collectors/osv/collectors.py::get_upstream_purls) and have the shape:
      {
        "purl":      "pkg:nuget/Magick.NET-Q16-AnyCPU",
        "name":      "Magick.NET-Q16-AnyCPU",
        "ecosystem": "NuGet",
        "ranges":    [{"type": "ECOSYSTEM", "events": [...]}],
        "versions":  ["10.0.0", ...],
      }

    Each OSV range object can contain multiple introduced/fixed pairs
    representing disjoint vulnerable intervals.  All pairs are collected
    into separate ``_RangeGroup`` instances so that ``affected_range()``
    emits OR groups.
    """
    raw_eco = (entry.get("ecosystem") or "").lower()
    ecosystem = OSV_ECOSYSTEM_MAP.get(raw_eco, raw_eco)

    range_groups: list[_RangeGroup] = []

    for r in entry.get("ranges", []):
        if r.get("type", "").lower() not in _RANGE_TYPES:
            continue
        # OSV events are ordered pairs: introduced → fixed/last_affected.
        # Walk events and emit a _RangeGroup for each complete pair.
        # An introduced without a subsequent fixed/last_affected represents
        # an open-ended range (no fix released yet) — emit it as well.
        current_intro = ""
        has_intro = False
        for evt in r.get("events", []):
            if "introduced" in evt:
                # Flush a pending open-ended introduced before starting a new one
                if has_intro:
                    range_groups.append(
                        _RangeGroup(
                            introduced=current_intro, fixed="", last_affected=""
                        )
                    )
                current_intro = evt["introduced"]
                has_intro = True
            elif "fixed" in evt:
                range_groups.append(
                    _RangeGroup(
                        introduced=current_intro,
                        fixed=evt["fixed"],
                        last_affected="",
                    )
                )
                current_intro = ""
                has_intro = False
            elif "last_affected" in evt:
                range_groups.append(
                    _RangeGroup(
                        introduced=current_intro,
                        fixed="",
                        last_affected=evt["last_affected"],
                    )
                )
                current_intro = ""
                has_intro = False
        # Flush trailing open-ended introduced (no fix released)
        if has_intro:
            range_groups.append(
                _RangeGroup(introduced=current_intro, fixed="", last_affected="")
            )

    # Legacy single-range fields from the first group (backward compat)
    first = range_groups[0] if range_groups else _RangeGroup("", "", "")

    return PackageInfo(
        name=entry.get("name", ""),
        ecosystem=ecosystem,
        purl=entry.get("purl", ""),
        introduced=first.introduced,
        fixed=first.fixed,
        last_affected=first.last_affected,
        range_groups=range_groups or None,
        cve_default_status=(
            _cve_default_status(entry) if "cve_default_status" in entry else None
        ),
    )


def _go_major_suffix(path: str) -> str | None:
    """Terminal ``/vN`` major-version segment, if present."""
    if "/" not in path:
        return None
    tail = path.rsplit("/", 1)[1]
    return tail if re.fullmatch(r"v[0-9]+", tail) else None


def _strip_go_major(path: str) -> str:
    """Drop a terminal ``/vN`` major-version segment from a Go module path."""
    if _go_major_suffix(path) is None:
        return path
    return path.rsplit("/", 1)[0]


def _maven_coords(name: str) -> tuple[str, str] | None:
    """Parse Maven ``group:artifact`` or two-segment ``group/artifact``."""
    if ":" in name:
        group, _, artifact = name.partition(":")
    else:
        parts = name.split("/")
        if len(parts) != 2:
            return None
        group, artifact = parts
        # Require a dotted groupId so Go hosts like github.com/… stay out
        # when they have more than two segments; two-segment dotted hosts
        # (go.mongodb.org/mongo-driver) are also possible Maven GAV paths
        # from PURLs and are disambiguated by comparing both forms below.
        if "." not in group:
            return None
    group = group.strip()
    artifact = artifact.strip()
    if not group or not artifact:
        return None
    return group, artifact


def _is_go_package(
    ecosystem: str | None = None,
    purl: str | None = None,
) -> bool:
    """True when OSV package metadata identifies a Go module."""
    if isinstance(ecosystem, str) and ecosystem.strip().casefold() in {"go", "golang"}:
        return True
    if isinstance(purl, str):
        folded = purl.strip().casefold()
        if folded.startswith("pkg:golang/") or folded.startswith("pkg:go/"):
            return True
    return False


def _package_name_matches(
    needle: str,
    candidate: str,
    *,
    ecosystem: str | None = None,
    purl: str | None = None,
) -> bool:
    """True when ``candidate`` refers to the same project as ``needle``.

    Matches exact names, Go ``/vN`` major aliases (bare↔versioned only when
    explicit majors do not conflict), short seeds against a module's final
    segment, and Maven ``group:artifact`` vs ``group/artifact``. Does not
    treat an arbitrary path child (``…/project/plugin``) as the parent
    module, match scoped npm packages to an unscoped namesake, or let a
    non-Go short name cover a module-path seed.

    Kept in lockstep with Aegis ``_osv_package_matches`` so catalog seeds
    that omit a sibling extract because OSV matched still match here.
    """
    folded = candidate.casefold().rstrip("/")
    row = needle.casefold().rstrip("/")
    if not folded or not row:
        return False
    if folded == row:
        return True

    entry_maven = _maven_coords(folded)
    row_maven = _maven_coords(row)
    # Cross-form Maven identity (colon vs slash). Do not match a short
    # artifact-only seed via this path — that is handled below.
    if entry_maven and row_maven and entry_maven == row_maven:
        return True
    if (
        ":" in folded
        and entry_maven
        and (row == f"{entry_maven[0]}/{entry_maven[1]}" or row == entry_maven[1])
    ):
        return True
    if (
        ":" in row
        and row_maven
        and (folded == f"{row_maven[0]}/{row_maven[1]}" or folded == row_maven[1])
    ):
        return True

    entry_major = _go_major_suffix(folded)
    row_major = _go_major_suffix(row)
    if entry_major and row_major and entry_major != row_major:
        return False

    entry_base = _strip_go_major(folded)
    row_base = _strip_go_major(row)
    if entry_base == row_base:
        return True

    # Short seed vs full module path (after stripping /vN). Exclude scoped
    # npm identities from unscoped shorthand matching.
    if (
        "/" not in row
        and not entry_base.startswith("@")
        and (entry_base == row or entry_base.endswith("/" + row))
    ):
        return True
    # Reverse: short OSV name vs longer seed path. Only for Go records so
    # an npm "bridge" cannot suppress extract for example.com/acme/bridge.
    return bool(
        "/" not in folded
        and not row_base.startswith("@")
        and _is_go_package(ecosystem, purl)
        and (row_base == folded or row_base.endswith("/" + folded))
    )


def _entry_matches(
    needle: str,
    entry: dict,
    parsed_purl,
    ecosystem: str,
    *,
    fuzzy: bool = False,
) -> bool:
    """Check if an upstream_purls entry matches the component name and ecosystem.

    Exact matching (``fuzzy=False``) is case-insensitive equality on
    ``entry["name"]`` or the PURL ``name``. Catalog ranging opts into
    ``fuzzy=True`` for Go ``/vN``, short seeds, Maven coords, and CVE.org
    ``product`` aliases without changing component-path / Hummingbird ranging.
    """
    if ecosystem:
        if parsed_purl:
            purl_type = parsed_purl.type
        else:
            raw_eco = (entry.get("ecosystem") or "").lower()
            purl_type = OSV_ECOSYSTEM_MAP.get(raw_eco, raw_eco)
        if purl_type != ecosystem:
            return False

    if not fuzzy:
        entry_name = (entry.get("name") or "").strip().lower()
        if entry_name and entry_name == needle:
            return True
        if parsed_purl and (parsed_purl.name or "").lower() == needle:
            return True
        return False

    entry_ecosystem = entry.get("ecosystem")
    if not isinstance(entry_ecosystem, str):
        entry_ecosystem = None
    entry_purl = entry.get("purl")
    if not isinstance(entry_purl, str):
        entry_purl = None

    entry_name = (entry.get("name") or "").strip()
    if entry_name and _package_name_matches(
        needle, entry_name, ecosystem=entry_ecosystem, purl=entry_purl
    ):
        return True

    # CVE.org product alias (exact, case-insensitive).
    product = (entry.get("product") or "").strip().lower()
    if product and product == needle:
        return True

    if parsed_purl:
        purl_name = (parsed_purl.name or "").strip()
        if purl_name and _package_name_matches(
            needle, purl_name, ecosystem=entry_ecosystem, purl=entry_purl
        ):
            return True
        namespace = (parsed_purl.namespace or "").strip()
        if namespace and purl_name:
            full = f"{namespace}/{purl_name}"
            if _package_name_matches(
                needle, full, ecosystem=entry_ecosystem, purl=entry_purl
            ):
                return True

    return False


def _entry_ecosystem_matches(parsed_purl, ecosystem: str, raw_ecosystem: str) -> bool:
    """True when this entry belongs to ``ecosystem``.

    An empty ecosystem accepts every entry. A PURL is compared by its type.
    An entry with no PURL is compared by mapping its ecosystem string.
    """
    if not ecosystem:
        return True
    if parsed_purl:
        purl_type = parsed_purl.type
        return purl_type == ecosystem if isinstance(purl_type, str) else False
    raw = raw_ecosystem.lower()
    return OSV_ECOSYSTEM_MAP.get(raw, raw) == ecosystem


def match_component_to_upstream(
    component: str,
    upstream_purls: list[dict],
    ecosystem: str = "",
    *,
    fuzzy: bool = False,
) -> PackageInfo | None:
    """
    Find upstream_purls entries whose package name matches ``component``.

    When multiple entries match (e.g. disjoint version ranges for the same
    component across different ``affected[]`` blocks), their ranges are merged
    into a single ``PackageInfo`` with OR-group support.

    When ``ecosystem`` is provided, a PURL entry matches by its type. An entry
    with no PURL matches by mapping its ecosystem string through
    ``OSV_ECOSYSTEM_MAP``.

    Matching is case-insensitive. With ``fuzzy=False`` (default, used by the
    component and Hummingbird paths) only exact ``entry["name"]`` or PURL
    ``name`` matches. With ``fuzzy=True`` (catalog path) matching also covers:
      1. ``entry["name"]`` (Go ``/vN``, short seed, Maven coords)
      2. ``entry["product"]`` (exact CVE.org product alias)
      3. PURL ``name`` / ``namespace/name`` via PackageURL

    Returns a merged PackageInfo, or None if no entry matches.
    """
    needle = component.strip().lower()
    if not needle:
        return None

    named: list[PackageInfo] = []
    aliased: list[PackageInfo] = []
    purled: list[PackageInfo] = []

    for entry in upstream_purls or []:
        purl_str = entry.get("purl") or ""
        parsed_purl = None
        if purl_str:
            try:
                parsed_purl = PackageURL.from_string(purl_str)
            except Exception:
                log.debug("Skipping malformed upstream PURL %r", purl_str)
                continue

        if not _entry_ecosystem_matches(
            parsed_purl, ecosystem, entry.get("ecosystem") or ""
        ):
            continue
        info = entry_to_package_info(entry)
        name_only = {
            "name": entry.get("name"),
            "ecosystem": entry.get("ecosystem"),
            "purl": entry.get("purl"),
            "product": "",
        }
        if _entry_matches(needle, name_only, None, "", fuzzy=fuzzy):
            named.append(info)
            continue
        product = (entry.get("product") or "").strip().lower()
        if fuzzy and product == needle:
            aliased.append(info)
            continue
        purl_only = {
            "name": "",
            "product": "",
            "ecosystem": entry.get("ecosystem"),
            "purl": entry.get("purl"),
        }
        if _entry_matches(needle, purl_only, parsed_purl, "", fuzzy=fuzzy):
            purled.append(info)

    matches = named or aliased or purled
    if not matches:
        return None

    # Multiple matches may span different ecosystems even when an explicit
    # ecosystem is passed (e.g. purl type vs entry ecosystem can disagree).
    # Only merge entries that share the same normalized ecosystem as the
    # first match, so that version comparison uses the correct algorithm.
    first = matches[0]
    matches = [m for m in matches if m.ecosystem == first.ecosystem]

    if len(matches) == 1:
        return matches[0]

    # Merge ranges from all matching entries into a single PackageInfo.
    # Every entry contributes its range_groups (or a single-range fallback).
    # Introduced-only entries (no fix yet) are included — they represent
    # open-ended "still vulnerable" intervals.
    all_groups: list[_RangeGroup] = []
    for info in matches:
        if info.range_groups:
            all_groups.extend(info.range_groups)
        else:
            all_groups.append(
                _RangeGroup(
                    introduced=info.introduced,
                    fixed=info.fixed,
                    last_affected=info.last_affected,
                )
            )

    # Derive legacy fields from the first collected group
    first_group = all_groups[0] if all_groups else _RangeGroup("", "", "")
    statuses = {info.cve_default_status for info in matches}
    return PackageInfo(
        name=first.name,
        ecosystem=first.ecosystem,
        purl=first.purl,
        introduced=first_group.introduced,
        fixed=first_group.fixed,
        last_affected=first_group.last_affected,
        range_groups=all_groups or None,
        cve_default_status=(
            statuses.pop() if len(statuses) == 1 else CveOrgStatus.UNKNOWN
        ),
    )
