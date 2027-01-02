"""Regression tests for Jira tracker description size limits (OSIDB-5728)."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from apps.trackers.common import (
    JIRA_DESCRIPTION_LIMIT,
    JIRA_TRUNCATION_NOTICE,
    _limit_jira_description,
)
from apps.trackers.jira.query import OldTrackerJiraQueryBuilder, TrackerJiraQueryBuilder
from osidb.models import Tracker


@pytest.fixture
def bypass_rls():
    """These builder tests use no database."""


@pytest.fixture
def enable_db_access_for_all_tests():
    """These builder tests use no database."""


def make_builder(
    builder_class, comments, *, community=False, embargoed=False, existing=False
):
    flaws = [
        SimpleNamespace(title=f"Flaw title {i}", comment_zero=comment)
        for i, comment in enumerate(comments)
    ]
    tracker = SimpleNamespace(
        type=Tracker.TrackerType.JIRA,
        is_embargoed=embargoed,
        external_system_id="TEST-1" if existing else None,
        affects=SimpleNamespace(all=Mock(return_value=[])),
    )
    builder = builder_class(tracker)
    builder.__dict__.update(
        flaws=flaws,
        ps_module=SimpleNamespace(
            bts_key="TEST",
            private_trackers_allowed=True,
            ps_product=SimpleNamespace(is_community=community),
        ),
        ps_update_stream=SimpleNamespace(rhsa_sla_applicable=False),
    )
    return builder


def jira_length(text):
    return len(text.encode("utf-16-le")) // 2


@pytest.mark.unit
@pytest.mark.parametrize(
    "builder_class", [OldTrackerJiraQueryBuilder, TrackerJiraQueryBuilder]
)
@pytest.mark.parametrize("existing", [False, True])
def test_large_description_preserves_required_sections(
    builder_class, existing, monkeypatch
):
    monkeypatch.setattr(
        "apps.trackers.common.VULN_MGMT_INFO_URL", "https://example.com/info"
    )
    monkeypatch.setattr(
        "apps.trackers.common.TRACKER_FEEDBACK_FORM_URL", "https://example.com/feedback"
    )
    builder = make_builder(
        builder_class,
        ["first " * 8000, "second " * 8000],
        embargoed=True,
        existing=existing,
    )
    builder.generate_base()
    builder.generate_description()
    # Jira REST v2 receives this decoded string, not its JSON-escaped representation.
    description = json.loads(json.dumps(builder._query))["fields"]["description"]
    assert jira_length(description) <= 32767
    assert "CURRENTLY EMBARGOED" in description
    assert "MAY BREAK THE EMBARGO" in description
    assert "Flaw title 0" in description and "Flaw title 1" in description
    assert "first " in description and "second " in description
    assert "https://example.com/info" in description
    assert "https://example.com/feedback" in description
    assert "truncat" in description.lower()


@pytest.mark.unit
@pytest.mark.parametrize("community", [False, True])
def test_unicode_and_json_escaping(community):
    builder = make_builder(
        OldTrackerJiraQueryBuilder, ['😀\\"\n' * 10000], community=community
    )
    builder.generate_base()
    builder.generate_description()
    description = json.loads(json.dumps(builder._query))["fields"]["description"]
    assert jira_length(description) <= 32767
    assert "truncat" in description.lower()


@pytest.mark.unit
def test_description_at_limit_is_unchanged():
    builder = make_builder(OldTrackerJiraQueryBuilder, [""])
    overhead = jira_length(builder.description)
    builder = make_builder(OldTrackerJiraQueryBuilder, ["x" * (32767 - overhead)])
    builder.generate_base()
    builder.generate_description()
    assert jira_length(builder._query["fields"]["description"]) == 32767
    assert "truncat" not in builder.description.lower()


@pytest.mark.unit
def test_description_one_over_limit_is_truncated():
    builder = make_builder(OldTrackerJiraQueryBuilder, [""])
    overhead = jira_length(builder.description)
    builder = make_builder(OldTrackerJiraQueryBuilder, ["x" * (32768 - overhead)])
    assert jira_length(builder.description) <= 32767
    assert "truncat" in builder.description.lower()


@pytest.mark.unit
def test_json_escape_sequences_do_not_reduce_available_space():
    comment = '\\"\n' * 6000
    builder = make_builder(OldTrackerJiraQueryBuilder, [comment])
    builder.generate_base()
    builder.generate_description()
    description = builder._query["fields"]["description"]
    assert len(json.dumps(description)) > 32767
    assert comment in json.loads(json.dumps(description))
    assert "truncat" not in description.lower()


@pytest.mark.unit
def test_large_non_comment_parts_are_also_bounded(monkeypatch):
    monkeypatch.setattr(
        "apps.trackers.common.VULN_MGMT_INFO_URL", "https://example.com/" + "x" * 40000
    )
    builder = make_builder(OldTrackerJiraQueryBuilder, ["comment"], embargoed=True)
    builder.flaws[0].title = "large title " * 4000
    assert jira_length(builder.description) <= 32767
    assert "CURRENTLY EMBARGOED" in builder.description
    assert "MAY BREAK THE EMBARGO" in builder.description
    assert "truncat" in builder.description.lower()


@pytest.mark.unit
def test_short_comment_is_not_truncated_by_a_long_comment():
    builder = make_builder(OldTrackerJiraQueryBuilder, ["x" * 40000, "short comment"])
    assert "short comment" in builder.description
    assert jira_length(builder.description) <= 32767


@pytest.mark.unit
def test_manifest_is_preserved_before_comment_text(monkeypatch):
    monkeypatch.setattr(
        OldTrackerJiraQueryBuilder,
        "_description_manifest",
        lambda self: ["Manifest: https://example.com/manifest"],
    )
    builder = make_builder(OldTrackerJiraQueryBuilder, ["x" * 40000])
    assert "Manifest: https://example.com/manifest" in builder.description
    assert jira_length(builder.description) <= 32767


@pytest.mark.unit
def test_excessive_number_of_flaws_is_bounded():
    builder = make_builder(OldTrackerJiraQueryBuilder, ["😀"] * 3000)
    assert jira_length(builder.description) <= 32767
    assert "truncat" in builder.description.lower()


@pytest.mark.unit
def test_many_emoji_comments_retain_complete_characters():
    builder = make_builder(OldTrackerJiraQueryBuilder, ["😀"] * 9000, community=True)
    description = builder.description

    assert jira_length(description) <= 32767
    assert description.split("\n\n").count("😀") > 8000
    assert "truncat" in description.lower()


@pytest.mark.unit
def test_mixed_ascii_and_emoji_comments_retain_complete_characters():
    builder = make_builder(
        OldTrackerJiraQueryBuilder, ["a"] * 3000 + ["😀"] * 8000, community=True
    )
    description = builder.description
    parts = description.split("\n\n")

    assert jira_length(description) <= 32767
    assert parts.count("a") == 3000
    assert parts.count("😀") > 5000
    assert "truncat" in description.lower()


@pytest.mark.unit
def test_ascii_comment_allocation_is_unchanged():
    comments = ["a" * 20000, "b" * 40000, "c"]
    budget = JIRA_DESCRIPTION_LIMIT - len(JIRA_TRUNCATION_NOTICE) - 2 * len(comments)
    share = (budget - 1) // 2

    assert _limit_jira_description(comments, [3, 3, 3]) == "\n\n".join(
        ["a" * share, "b" * share, "c", JIRA_TRUNCATION_NOTICE]
    )


@pytest.mark.unit
def test_bugzilla_community_description_is_not_shortened():
    builder = make_builder(OldTrackerJiraQueryBuilder, ["x" * 40000], community=True)
    builder.instance.type = Tracker.TrackerType.BUGZILLA
    assert "x" * 40000 in builder.description
