import fcntl
import json
import os
import re
from collections import defaultdict
from decimal import Decimal
from pathlib import Path
from time import sleep
from typing import Any, Union

from celery.utils.log import get_task_logger
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from apps.taskman.constants import JIRA_AUTH_TOKEN, JIRA_EMAIL
from collectors.cmd import Cmd
from collectors.constants import SNIPPET_CREATION_ENABLED
from collectors.cveorg.affected import upsert_affected_from_record
from collectors.cveorg.constants import (
    CELERY_PVC_PATH,
    CISA_ORG_ID,
    CVEORG_START_DATE,
    KEYWORDS_CHECK_ENABLED,
)
from collectors.cveorg.keywords import get_keywords, should_create_snippet
from collectors.cveorg.models import Keyword
from collectors.framework.models import Collector
from collectors.utils import convert_cvss_score_to_impact, handle_urls
from osidb.core import set_user_acls
from osidb.models import Flaw, FlawCVSS, FlawReference, Snippet
from osidb.models.abstract import CVSS
from osidb.validators import CVE_RE_STR

logger = get_task_logger(__name__)

# CPE URI field indices (cpe:2.3:<type>:<vendor>:<product>:...)
_CPE_TYPE_IDX = 2
_CPE_VENDOR_IDX = 3
_CPE_PRODUCT_IDX = 4

# CPE type component for operating systems
_CPE_TYPE_OS = "o"

# Vendor name as it appears in CPE URIs for Microsoft
_CPE_VENDOR_MICROSOFT = "microsoft"

# CPE product name prefixes that unambiguously identify Windows OS families.
# Matched against the product field (index 4) of a CPE URI after splitting on ':'.
_WINDOWS_OS_CPE_PRODUCT_PREFIXES = (
    "windows_10",
    "windows_11",
    "windows_server",
    "windows_rt",
    "windows_vista",
    "windows_xp",
    "windows_7",
    "windows_8",
)


def _is_windows_only_cve(file_content: dict) -> bool:
    """
    Return True if every CPE in the CNA's cpeApplicability is a Windows OS
    component (cpe:2.3:o:microsoft:windows_*) and none is an application-layer
    or non-Microsoft CPE.

    Uses the structured cpeApplicability field from the CVE 5.x schema rather
    than keyword matching on free text. Only fires when cpeApplicability is
    present and non-empty; returns False (do not filter) when the field is
    absent so that CVEs without CPE data are still processed normally.

    Application-layer CPEs from Microsoft (cpe:2.3:a:microsoft:*) are NOT
    treated as Windows-only because Microsoft ships cross-platform applications
    (e.g. .NET, VS Code, Azure CLI, PowerShell) under the microsoft vendor.
    A CVE mixing Windows OS CPEs with any application CPE will return False
    and pass through to the keyword filter.
    """
    nodes = []
    for applicability in (
        file_content.get("containers", {}).get("cna", {}).get("cpeApplicability", [])
    ):
        if applicability.get("negate"):
            return False
        for node in applicability.get("nodes", []):
            nodes.append(node)

    if not nodes:
        return False

    cpe_matches = []
    for node in nodes:
        # A negated node inverts its CPE set (meaning "all platforms except these"),
        # which we cannot evaluate without full boolean CPE logic. Bail out
        # conservatively so the CVE passes through to the keyword filter.
        if node.get("negate"):
            return False
        cpe_matches.extend(node.get("cpeMatch", []))

    if not cpe_matches:
        return False

    for match in cpe_matches:
        criteria = match.get("criteria", "")
        parts = criteria.split(":")
        # CPE 2.3 URI: cpe:2.3:<type>:<vendor>:<product>:...
        if len(parts) < 5:
            return False
        cpe_type = parts[_CPE_TYPE_IDX]
        vendor = parts[_CPE_VENDOR_IDX]
        product = parts[_CPE_PRODUCT_IDX]

        if vendor != _CPE_VENDOR_MICROSOFT:
            return False

        if cpe_type != _CPE_TYPE_OS:
            # Application, hardware, or other non-OS CPE — do not filter
            return False

        if not any(
            product.startswith(prefix) for prefix in _WINDOWS_OS_CPE_PRODUCT_PREFIXES
        ):
            return False

    return True


class CVEorgCollectorException(Exception):
    pass


class CVEorgCollectorValidationError(Exception):
    pass


class CVEorgCollector(Collector):
    # Controls whether the collector is enabled, default to True
    snippet_creation_enabled = SNIPPET_CREATION_ENABLED

    # Restricts the snippet and flaw creation by published date, default to "2024-10-01"
    # If set to a string date, CVEs older than that date will be ignored; if set to None, the restriction is disabled
    snippet_creation_start_date = CVEORG_START_DATE

    # Restricts the snippet and flaw creation by keywords, default to True
    # If set to True, CVEs not complying with keywords will be ignored; if set to False, the restriction is disabled
    keywords_check_enabled = KEYWORDS_CHECK_ENABLED

    BEGINNING = timezone.datetime(2024, 10, 1, tzinfo=timezone.get_current_timezone())

    REPO_URL = "https://github.com/CVEProject/cvelistV5.git"

    REPO_PATH = f"{CELERY_PVC_PATH}/cvelistV5"
    # Matches e.g. cves/2023/21xxx/CVE-2023-0001.json, cves/2023/22xxx/CVE-2023-22688.json
    CVE_PATH = r"cves/(?:19|20)\d{2}/.*/CVE-(?:1999|2\d{3})-(?!0{4})(?:0\d{3}|[1-9]\d{3,}).json$"

    # From https://cveproject.github.io/cve-schema/schema/docs/#oneOf_i0_containers_cna_descriptions_contains_lang
    EN_LANG = r"^en([_-][A-Za-z]{4})?([_-]([A-Za-z]{2}|[0-9]{3}))?$"

    CVSS_TO_FLAWCVSS = {
        "cvssV2_0": FlawCVSS.CVSSVersion.VERSION2,
        "cvssV3_0": FlawCVSS.CVSSVersion.VERSION3,
        "cvssV3_1": FlawCVSS.CVSSVersion.VERSION3,
        "cvssV4_0": FlawCVSS.CVSSVersion.VERSION4,
    }

    # Notes for Cmd.run(...) in clone_repo(), _run_repo_git() and get_repo_changes():
    # - shell=False is used to run the command directly, so that Bash injection is not possible.
    # - fail_silently=True is used to ignore stderr output. This does not indicate a real failure, but Cmd.run()
    #   will treat it like one. So we disable this behavior, then check only the return code here instead.

    def clone_repo(self) -> None:
        """
        Clone the cvelistV5 repository if it does not exist.
        """
        if os.path.isdir(self.REPO_PATH):
            return

        logger.info("Cloning the cvelistV5 repository...")

        cmd_parts = ("/usr/bin/git", "clone", self.REPO_URL, self.REPO_PATH)
        result = Cmd.run(
            cmd_parts, cwd=CELERY_PVC_PATH, fail_silently=True, shell=False
        )
        logger.debug(result.stdout)

        if result.returncode == 0:
            logger.info("The repository was successfully cloned.")
        else:
            msg = f"Failed to clone the repository. Returned code: {result.returncode}."
            logger.error(msg)
            raise CVEorgCollectorException(msg)

    def update_repo(self) -> None:
        """Update the checkout, recovering from a failed or interrupted run first.

        Pods share this repository, so flock prevents overlapping updates and
        cleanup. Git inherits the lock so it stays held if the worker dies but
        Git is still running. The OS releases it when both processes exit, even
        after an OOM kill. Leave the lock file on disk; unlike Git's index.lock,
        its existence does not mean the lock is held.

        The in-progress marker survives an interrupted update so the next run
        can recover even if the worker died before recording an error.

        Manual Git commands must use the same lock or run with the collector
        stopped. This relies on the shared filesystem supporting flock.
        """
        logger.info("Updating the cvelistV5 repository...")
        repo = Path(self.REPO_PATH)
        git_dir = repo / ".git"
        marker = git_dir / "osidb-update-in-progress"
        with (git_dir / "osidb-update.lock").open("a") as guard:
            try:
                fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CVEorgCollectorException(
                    "CVE.org repository update is already active; retry after it finishes."
                ) from exc

            interrupted = marker.exists()
            if self.metadata.error or interrupted:
                logger.warning(
                    "Checking CVE.org repository after a failed/interrupted run."
                )
                index_lock = git_dir / "index.lock"
                if index_lock.exists():
                    # Only recover locks associated with a managed update.
                    # An older/unmarked lock may belong to external Git work.
                    if (
                        not interrupted
                        or index_lock.stat().st_mtime < marker.stat().st_mtime
                    ):
                        raise CVEorgCollectorException(
                            "Unowned CVE.org index.lock found; verify no external Git "
                            "operation is running and remove the stale lock manually."
                        )
                    index_lock.unlink()
                    logger.warning(
                        "Removed stale CVE.org index.lock from interrupted update."
                    )
                # This checkout is an upstream cache, not a place for local
                # edits. Discard interrupted checkout changes instead of
                # accumulating recovery stashes on the shared volume.
                self._run_repo_git(guard, "reset", "--hard", "HEAD")
                self._run_repo_git(guard, "clean", "-fd")
                logger.info(
                    "Discarded local CVE.org changes and removed untracked files."
                )

            # Retained on failure or OOM termination, even when on_failure never
            # runs. Do not refresh an old marker until recovery has finished.
            marker.touch()
            self._run_repo_git(
                guard,
                "-c",
                "gc.autoDetach=false",
                "-c",
                "maintenance.autoDetach=false",
                "pull",
                "--ff-only",
            )
            marker.unlink()
            logger.info("CVE.org repository update completed successfully.")

    def _run_repo_git(self, guard, *args):
        """Run Git while retaining the repository guard in the child process."""
        result = Cmd.run(
            ["/usr/bin/git", "-c", f"safe.directory={self.REPO_PATH}", *args],
            cwd=self.REPO_PATH,
            shell=False,
            fail_silently=True,
            pass_fds=(guard.fileno(),),
        )
        if result.returncode:
            # Git diagnostics can include internal proxy or remote details.
            logger.debug(
                "CVE.org git %s diagnostics: stderr: %s stdout: %s",
                args,
                result.stderr.strip(),
                result.stdout.strip(),
            )
            message = (
                f"CVE.org git {' '.join(args)} failed (code {result.returncode}). "
                "See debug logs for Git diagnostics."
            )
            logger.error(message)
            raise CVEorgCollectorException(message)
        logger.debug("CVE.org git %s: %s", args, result.stdout)
        return result.stdout

    def get_repo_changes(self) -> tuple[str, timezone.datetime]:
        """
        Fetch recent changes from the cvelistV5 repository specified by timestamps.
        """
        period_start = self.metadata.updated_until_dt or self.BEGINNING
        period_end = timezone.now()

        logger.info("Fetching changes from the cvelistV5 repository...")

        cmd_parts = (
            "/usr/bin/git",
            # Our namespaced user is trying to fetch data on a PVC
            # which we have write access to, but git complains the owner doesn't match
            "-c",
            f"safe.directory={self.REPO_PATH}",
            "log",
            "--after",
            str(period_start),
            "--before",
            str(period_end),
            "--name-only",
            "--pretty=format:",
        )
        result = Cmd.run(cmd_parts, cwd=self.REPO_PATH, fail_silently=True, shell=False)
        logger.debug(result.stdout)

        if result.returncode == 0:
            logger.info("The repository changes were successfully fetched.")
        else:
            msg = f"Failed to fetch the repository changes. Returned code: {result.returncode}."
            logger.error(msg)
            raise CVEorgCollectorException(msg)

        return result.stdout, period_end

    def get_cve_file_path(self, cve: str) -> str:
        """
        Retrieve the CVE file path from the cvelistV5 repository for a given `cve`.
        """
        # Create a path where the CVE file should be stored
        # E. g. CVE-2024-35339 is stored as "<repo_path>/cves/2024/35xxx/CVE-2024-35339.json"
        _, year, number = cve.split("-")
        file_path = f"{self.REPO_PATH}/cves/{year}/{number[:-3]}xxx/{cve}.json"

        if not os.path.isfile(file_path):
            msg = f"Did not find a file for '{cve}' in the cvelistV5 repository."
            raise CVEorgCollectorException(msg)

        return file_path

    def _upsert_from_file_content(
        self, file_path: str, *, ignore_cna_blocklist: bool = False
    ) -> tuple[str | None, str | None]:
        """
        Process a CVE JSON file and create or update snippet, flaw, and CVSS data.

        Validates the CVE metadata (checks for blocked CNAs unless explicitly
        bypassed, and published state), extracts content, saves snippet and
        flaw data, and upserts CVSS scores.
        For existing flaws, updates the MITRE CVE description if changed.
        """
        with open(file_path) as file:
            file_content = json.load(file)

        cve = file_content["cveMetadata"]["cveId"]
        assigner_org_id = file_content["cveMetadata"]["assignerOrgId"]

        if not ignore_cna_blocklist and assigner_org_id in get_keywords(
            Keyword.Type.ASSIGNER_ORG_ID_BLOCKLIST
        ):
            raise CVEorgCollectorValidationError(
                f"Skipping '{cve}' because it assigned by a blocked CNA. assignerOrgId: {assigner_org_id}"
            )

        if file_content["cveMetadata"]["state"] != "PUBLISHED":
            raise CVEorgCollectorValidationError(
                f"Cannot create '{cve}' because it was rejected by CVE Program."
            )

        if _is_windows_only_cve(file_content):
            raise CVEorgCollectorValidationError(
                f"Skipping '{cve}' because all CPE applicability entries target Windows OS components."
            )

        try:
            content = self.extract_content(file_content)
        except Exception as exc:
            msg = f"Failed to parse data from the {file_path} file: {exc}"
            logger.error(msg)
            raise CVEorgCollectorException(msg) from exc
        try:
            with transaction.atomic():
                new_snippet, new_flaw = self.save_snippet_and_flaw(content)
                new_snippet_cve_id = content["cve_id"] if new_snippet else None

                if new_flaw:
                    new_flaw_cve_id = content["cve_id"]
                else:
                    new_flaw_cve_id = None
                    # Check for description updates if there is a change on MITRE for existing flaws
                    self.update_mitre_cve_description(
                        content["cve_id"], content["mitre_cve_description"]
                    )
                self.upsert_cvss_scores(content["cve_id"], content["cvss_scores"])
                upsert_affected_from_record(content["cve_id"], file_content)

                return new_snippet_cve_id, new_flaw_cve_id

        except Exception as exc:
            message = (
                f"Failed to save snippet and flaw for {content['cve_id']}. Error: {exc}"
            )
            raise CVEorgCollectorException(message) from exc

    def collect_cve(self, cve: str, *, ignore_cna_blocklist: bool = False) -> str:
        """
        Collect vulnerability data for a given `cve` from the cvelistV5 repository and store it in OSIDB.
        This method is intended for a manual collector run via the `create_cveorg_flaw` command.
        """
        if not re.match(CVE_RE_STR, cve):
            msg = f"Provided '{cve}' is not a valid CVE string."
            raise CVEorgCollectorException(msg)

        # Set osidb.acl to be able to CRUD database properly and essentially bypass ACLs as
        # Celery workers should be able to read/write any information in order to fulfill their jobs
        set_user_acls(settings.ALL_GROUPS)

        self.clone_repo()
        self.update_repo()
        file_path = self.get_cve_file_path(cve)
        try:
            _, new_flaw = self._upsert_from_file_content(
                file_path, ignore_cna_blocklist=ignore_cna_blocklist
            )
            return (
                f"Flaw for {cve} was created successfully."
                if new_flaw
                else f"Flaw for {cve} was not created because it already exist."
            )
        except CVEorgCollectorValidationError as exc:
            logger.error(exc)
            return str(exc)

    def collect(self) -> str:
        """
        Collect vulnerability data from the cvelistV5 repository and store them in OSIDB.
        """
        if not self.snippet_creation_enabled:
            msg = "Snippet creation is disabled. The CVEorg collector is not running."
            logger.error(msg)
            return msg

        # Set osidb.acl to be able to CRUD database properly and essentially bypass ACLs as
        # Celery workers should be able to read/write any information in order to fulfill their jobs
        set_user_acls(settings.ALL_GROUPS)

        logger.info("Starting CVEorg data collection.")
        new_snippets = []
        new_flaws = []

        self.clone_repo()
        self.update_repo()
        changes, period_end = self.get_repo_changes()

        file_paths = set(
            f"{self.REPO_PATH}/{f}"
            for f in changes.split("\n")
            if re.search(self.CVE_PATH, f)
        )
        for file_path in file_paths:
            try:
                new_snippet, new_flaw = self._upsert_from_file_content(file_path)
                if new_snippet:
                    new_snippets.append(new_snippet)
                if new_flaw:
                    new_flaws.append(new_flaw)
                    sleep(1)
            except CVEorgCollectorValidationError as exc:
                logger.error(exc)
                continue
            except CVEorgCollectorException as exc:
                logger.error(exc)
                raise

        updated_until = period_end
        self.store(complete=True, updated_until_dt=updated_until)
        msg = (
            f"{self.name} is updated until {updated_until}."
            f"Created snippets: {', '.join(new_snippets) if new_snippets else 'none'}. "
            f"Created CVEs from snippets: {', '.join(new_flaws) if new_flaws else 'none'}."
        )
        logger.info("CVEorg sync was successful.")
        return msg

    def upsert_cvss_scores(
        self, cve_id: str, cvss_scores: list[dict[str, Any]]
    ) -> None:
        if not cve_id:
            return
        try:
            flaw = Flaw.objects.get(cve_id=cve_id)
        except Flaw.DoesNotExist:
            return
        for score in cvss_scores:
            cvss_obj = CVSS.CVSS_HANDLES[score["version"]](score["vector"])
            FlawCVSS.objects.update_or_create(
                flaw=flaw,
                issuer=score["issuer"],
                version=score["version"],
                defaults={
                    "vector": score["vector"],
                    "score": float(cvss_obj.base_score),
                    "acl_read": flaw.acl_read,
                    "acl_write": flaw.acl_write,
                },
            )

    @staticmethod
    def update_mitre_cve_description(
        cve_id: str,
        mitre_cve_description: str,
        enable_timestamp: bool = True,
    ) -> None:
        if not cve_id:
            return
        try:
            flaw = Flaw.objects.get(cve_id=cve_id)
        except Flaw.DoesNotExist:
            return

        if flaw.mitre_cve_description != mitre_cve_description:
            flaw.mitre_cve_description = mitre_cve_description
            flaw.save(
                raise_validation_error=False,
                auto_timestamps=enable_timestamp,
            )

    def save_snippet_and_flaw(self, content: dict) -> tuple[bool, bool]:
        """
        Create and save snippet with flaw from normalized `content` if they do not already exist.
        The creation may be restricted by the published date and checked keywords.
        """
        if self.snippet_creation_start_date:
            # If unembargo_dt is missing, a flaw is always historical
            if not content["unembargo_dt"] or (
                self.snippet_creation_start_date
                > parse_datetime(content["unembargo_dt"])
            ):
                return False, False

        if self.keywords_check_enabled:
            if not should_create_snippet(content["comment_zero"]) or (
                not should_create_snippet(content["title"])
                and content["title"] != "From CVEorg collector"
            ):
                return False, False

        snippet, snippet_created = Snippet.objects.get_or_create(
            source=Snippet.Source.CVEORG,
            external_id=content["cve_id"],
            defaults={"content": content},
        )
        flaw_created = (
            bool(
                snippet.convert_snippet_to_flaw(
                    jira_token=JIRA_AUTH_TOKEN, jira_email=JIRA_EMAIL
                )
            )
            if snippet_created
            else False
        )

        return snippet_created, flaw_created

    def extract_content(self, content: dict) -> dict:
        """
        Extract data from raw `content` and normalize to Flaw model fields.
        CVE format is described in https://cveproject.github.io/cve-schema/schema/docs.
        """

        def get_comment_zero(data: dict) -> str:
            for description in data["containers"]["cna"].get("descriptions", []):
                if re.match(self.EN_LANG, description["lang"]):
                    return description["value"]
            return "N/A"

        def get_cvss_and_impact(data: dict) -> tuple[list, str]:
            # Keep only data we are interested in (provider, version, vector, score)
            cvss_scores = defaultdict(dict)
            containers = [data["containers"]["cna"]] + data["containers"].get("adp", [])
            for adp in containers:
                provider = adp["providerMetadata"]["orgId"]
                metrics = adp.get("metrics", [])
                for metric in metrics:
                    for k, v in metric.items():
                        if k in self.CVSS_TO_FLAWCVSS:
                            cvss_scores[provider][k] = (
                                v["baseScore"],
                                v["vectorString"],
                            )

            # Only one CVSS v3 can be stored per provider
            for provider, scores in cvss_scores.items():
                if bool(scores.get("cvssV3_0") and scores.get("cvssV3_1")):
                    cvss_scores[provider].pop("cvssV3_0")

            # Create resulted CVSS and get the highest score for Impact calculation
            cvss_data = []
            highest_score = Decimal("0.0")
            for provider, scores in cvss_scores.items():
                for version, values in scores.items():
                    score, vector = values
                    cvss_data.append(
                        {
                            "issuer": (
                                FlawCVSS.CVSSIssuer.CISA
                                if provider == CISA_ORG_ID
                                else FlawCVSS.CVSSIssuer.CVEORG
                            ),
                            "version": self.CVSS_TO_FLAWCVSS[version],
                            "vector": vector,
                            # Actual score is generated automatically when FlawCVSS is saved
                        }
                    )
                    if score > highest_score:
                        highest_score = score

            # Create resulted Impact
            highest_impact = convert_cvss_score_to_impact(highest_score)

            return cvss_data, highest_impact

        def get_refs(data: dict) -> list:
            references = [
                {
                    "type": FlawReference.FlawReferenceType.SOURCE,
                    "url": f"https://www.cve.org/CVERecord?id={data['cveMetadata']['cveId']}",
                }
            ]

            # Collect all references from CNA and ADP containers
            all_references = data["containers"]["cna"].get("references", [])
            for a in data["containers"].get("adp", []):
                all_references.extend(a.get("references", []))

            # Keep only data we are interested in (url)
            external = list(set([r["url"] for r in all_references]))

            references.extend(handle_urls(external, references[0]["url"]))
            return references

        def get_title(data: dict) -> str:
            return data["containers"]["cna"].get("title", "From CVEorg collector")

        def get_unembargo_dt(data: dict) -> Union[str, None]:
            if published := data["cveMetadata"].get("datePublished"):
                return published if published.endswith("Z") else f"{published}Z"
            return None

        cvss_scores, impact = get_cvss_and_impact(content)
        return {
            "comment_zero": get_comment_zero(content),
            "mitre_cve_description": get_comment_zero(content),
            "cve_id": content["cveMetadata"]["cveId"],
            "cvss_scores": cvss_scores,
            "impact": impact,
            "references": get_refs(content),
            "source": Snippet.Source.CVEORG,
            "title": get_title(content),
            "unembargo_dt": get_unembargo_dt(content),
        }
