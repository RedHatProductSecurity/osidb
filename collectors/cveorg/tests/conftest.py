import json
import os
import subprocess
from pathlib import Path

import pytest

from collectors.cveorg.client import CVEorgAPIClient
from collectors.cveorg.models import Keyword


@pytest.fixture(autouse=True)
def enable_db_access_for_all_tests(db):
    pass


@pytest.fixture
def _enable_sync(enable_jira_task_sync, enable_bz_sync):
    pass


@pytest.fixture(autouse=True)
def auto_enable_sync(request):
    # only activate this autouse fixture for integration tests
    if request.node.get_closest_marker("integration"):
        request.getfixturevalue("_enable_sync")


@pytest.fixture()
def mock_keywords(monkeypatch) -> None:
    """
    Set testing keywords to mock the ones from the ps-constants repository.
    """
    Keyword(keyword="kernel", type=Keyword.Type.ALLOWLIST).save()
    Keyword(keyword=r"(?:\W|^)\.NET\b", type=Keyword.Type.ALLOWLIST_SPECIAL_CASE).save()
    Keyword(keyword=".*plugin.*for WordPress", type=Keyword.Type.BLOCKLIST).save()
    Keyword(keyword="Cisco", type=Keyword.Type.BLOCKLIST).save()
    Keyword(keyword="IBM Tivoli", type=Keyword.Type.BLOCKLIST).save()
    Keyword(keyword="iTunes", type=Keyword.Type.BLOCKLIST).save()
    Keyword(keyword="iOS", type=Keyword.Type.BLOCKLIST_SPECIAL_CASE).save()
    Keyword(
        keyword="461b2335-328f-427d-ae3d-eff7d6814455",
        type=Keyword.Type.ASSIGNER_ORG_ID_BLOCKLIST,
    ).save()  # Assigner id for larry cashdollar


@pytest.fixture
def repo_path():
    return f"{Path(__file__).resolve().parent}/cvelistV5"


@pytest.fixture()
def mock_repo(monkeypatch, repo_path) -> None:
    """
    Set testing data and variables to mock the cvelistV5 repository.
    """

    def search(self, start, end):
        for cve in (
            "CVE-2024-0181",
            "CVE-2024-0203",
            "CVE-2024-1087",
            "CVE-2024-4923",
        ):
            with open(f"{repo_path}/{cve}.json") as f:
                yield json.load(f)

    monkeypatch.setattr(CVEorgAPIClient, "search", search)

    def fetch_record(self, cve_id):
        path = Path(f"{repo_path}/{cve_id}.json")
        if not path.exists():
            return None
        with open(path) as f:
            return json.load(f)

    monkeypatch.setattr(CVEorgAPIClient, "fetch_record", fetch_record)
    monkeypatch.setattr(CVEorgAPIClient, "is_ready", lambda self: True)


@pytest.fixture
def cna_cvss_content(repo_path):
    with open(f"{repo_path}/CVE-2024-0203.json", "r") as f:
        return json.load(f)


@pytest.fixture
def cisa_cvss_content(repo_path):
    with open(f"{repo_path}/CVE-2025-22871.json", "r") as f:
        return json.load(f)


@pytest.fixture
def no_descriptions_content(repo_path):
    with open(f"{repo_path}/CVE-2025-37902.json", "r") as f:
        return json.load(f)


@pytest.fixture
def windows_os_only_cve_content(repo_path):
    """CVE-2026-50462: all CPEs are cpe:2.3:o:microsoft:windows_* — no application CPEs."""
    with open(f"{repo_path}/CVE-2026-50462.json", "r") as f:
        return json.load(f)


@pytest.fixture
def windows_with_dotnet_cve_content(repo_path):
    """CVE-2026-50355: mixes windows OS CPEs with cpe:2.3:a:microsoft:.net — cross-platform app."""
    with open(f"{repo_path}/CVE-2026-50355.json", "r") as f:
        return json.load(f)


@pytest.fixture
def repo_git():
    def git(repo, *args):
        return subprocess.run(
            ["/usr/bin/git", *args],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
            env={
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": "/dev/null",
            },
        ).stdout

    return git


@pytest.fixture
def checkout(tmp_path, monkeypatch, repo_git):
    git = repo_git
    # Keep repository tests independent of the developer's Git configuration.
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    # Inherited Git variables can override cwd and target another repository.
    for name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_PREFIX",
    ):
        monkeypatch.delenv(name, raising=False)
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    git(upstream, "init", "-b", "main")
    (upstream / "cve.json").write_text("original\n")
    git(upstream, "add", ".")
    git(upstream, "commit", "-m", "Initial CVE")
    repo = tmp_path / "checkout"
    git(tmp_path, "clone", str(upstream), str(repo))
    (upstream / "cve.json").write_text("updated\n")
    (upstream / "new.json").write_text("upstream\n")
    git(upstream, "add", ".")
    git(upstream, "commit", "-m", "Update CVEs")
    return repo
