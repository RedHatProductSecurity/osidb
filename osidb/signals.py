import logging
from contextlib import contextmanager
from typing import Any, Iterator

import pghistory
from bugzilla import Bugzilla
from django.contrib.auth.models import User
from django.db.models.signals import post_delete, post_save, pre_save
from django.dispatch import receiver
from django.template.loader import render_to_string
from django.utils import timezone
from jira import JIRA

from collectors.jiraffe.constants import HTTPS_PROXY
from config.settings import EmailSettings
from osidb.helpers import get_env, get_execution_env
from osidb.models import (
    Affect,
    AffectCVSS,
    AliasLabel,
    BULabel,
    CollaboratorLabel,
    Flaw,
    FlawCVSS,
    FlawLabel,
    Impact,
    ProductFamilyLabel,
    Profile,
    PsModule,
    PsUpdateStream,
    Tracker,
    WorkflowLabel,
)
from osidb.models.flaw.acknowledgment import FlawAcknowledgment
from osidb.models.flaw.comment import FlawComment
from osidb.models.flaw.reference import FlawReference
from osidb.tasks import async_send_email

logger = logging.getLogger(__name__)


@contextmanager
def signal_pghistory_context(
    signal_name: str, sender: Any = None, instance: Any = None
) -> Iterator[None]:
    """
    Attribute Flaw re-saves triggered by post_save/post_delete signals.

    Uses `signal` / `signal_sender` keys so nested celery `action` metadata is
    preserved. When no parent context exists, also sets action/user so the UI
    does not show a bare "system"/None context.
    """
    metadata = {
        "source": "signal",
        "signal": signal_name,
        "signal_sender": getattr(sender, "__name__", str(sender)),
        "instance": getattr(instance, "uuid", instance),
    }
    if getattr(pghistory.runtime._tracker, "value", None) is None:
        metadata["action"] = signal_name
        metadata["user"] = "system"
    with pghistory.context(**metadata):
        yield


def get_bz_user_id(email: str) -> str:
    api_key = get_env("BZIMPORT_BZ_API_KEY")
    bz_url = get_env("BZIMPORT_BZ_URL", "https://bugzilla.redhat.com")
    try:
        bz_api = Bugzilla(
            bz_url,
            api_key=api_key,
            force_rest=True,
        )
        users = bz_api.searchusers([email])
    except Exception:
        logger.error(
            f"Failed to fetch Bugzilla username for {email}, is the Bugzilla token valid?"
        )
        return ""
    else:
        if users:
            return users[0].name
        return ""


def get_jira_user_id(email: str) -> str:
    auth_token = get_env("JIRA_AUTH_TOKEN")
    jira_url = get_env("JIRA_URL", "https://redhat.atlassian.net")
    try:
        jira_api = JIRA(
            options={
                "server": jira_url,
                # avoid auto-updating the lib
                "check_update": False,
            },
            token_auth=auth_token,
            get_server_info=False,
            proxies={
                "https": HTTPS_PROXY,
            },
        )
        users = jira_api.search_users([email])
    except Exception:
        logger.error(
            f"Failed to fetch JIRA username for {email}, is the JIRA token valid?"
        )
        return ""
    else:
        if users:
            return users[0].name
        return ""


def update_major_incident_start_dt(flaw: Flaw) -> None:
    # Set the date when the flaw became a MI if needed
    is_major_incident = flaw.major_incident_state in {
        Flaw.FlawMajorIncident.MAJOR_INCIDENT_APPROVED,
        Flaw.FlawMajorIncident.EXPLOITS_KEV_APPROVED,
        # Flaw.FlawMajorIncident.MINOR_INCIDENT_APPROVED is not
        # included as it has no impact on the SLO
    }
    if is_major_incident and flaw.major_incident_start_dt is None:
        flaw.major_incident_start_dt = timezone.now()
    elif not is_major_incident:
        flaw.major_incident_start_dt = None


@receiver(post_save, sender=User)
def auto_create_profile(sender, instance, created, **kwargs):
    if created:
        Profile.objects.create(
            user=instance,
            # TODO I am disabling the external system queries for now to safe the extra API calls
            # and dependencies but the full removal requires User-Profile rework and major release
            # bz_user_id=get_bz_user_id(instance.email),
            # jira_user_id=get_jira_user_id(instance.email),
        ).save()


@receiver(pre_save, sender=FlawCVSS)
@receiver(pre_save, sender=AffectCVSS)
def populate_cvss_score(sender, instance, **kwargs):
    instance.score = float(instance.cvss_object.base_score)


@receiver(pre_save, sender=Flaw)
def update_flaw_fields(sender, instance, **kwargs):
    instance.local_updated_dt = timezone.now()
    update_major_incident_start_dt(instance)


@receiver(post_save, sender=FlawComment)
@receiver(post_save, sender=AliasLabel)
@receiver(post_save, sender=BULabel)
@receiver(post_save, sender=CollaboratorLabel)
@receiver(post_save, sender=ProductFamilyLabel)
def flaw_metadata_update_local_updated_dt(sender, instance, **kwargs):
    # these nested entities feed neither flaw workflow classification nor any
    # flaw-level alert so only the denormalized local_updated_dt needs refreshing;
    # auto_timestamps=False keeps updated_dt untouched so this does not trip the
    # mid-air collision check or create a spurious flaw audit event
    Flaw.objects.filter(uuid=instance.flaw_id).update(
        auto_timestamps=False, local_updated_dt=timezone.now()
    )


@receiver(post_save, sender=FlawAcknowledgment)
@receiver(post_save, sender=FlawCVSS)
@receiver(post_save, sender=FlawReference)
@receiver(post_save, sender=WorkflowLabel)
def flaw_dependant_update_local_updated_dt(sender, instance, **kwargs):
    # these nested entities either feed flaw-level validators/alerts
    # or drive workflow so the full flaw save is necessary
    flaw = Flaw.objects.get(pk=instance.flaw_id)
    with signal_pghistory_context(
        "flaw_dependant_update_local_updated_dt", sender=sender, instance=instance
    ):
        flaw.save(auto_timestamps=False, raise_validation_error=False)


@receiver(post_save, sender=Flaw)
def add_review_label_to_new_critical_flaw(sender, instance, created, **kwargs):
    if not created or instance.impact != Impact.CRITICAL:
        return
    with signal_pghistory_context(
        "add_review_label_to_new_critical_flaw", sender=sender, instance=instance
    ):
        WorkflowLabel.objects.get_or_create(flaw=instance, name="review-needed")


@receiver(post_delete, sender=FlawLabel)
def flaw_label_delete_update_local_updated_dt(sender, instance, **kwargs):
    # only WorkflowLabel presence drives workflow classification
    # so the other labels do not require full save
    if instance.get_real_instance_class() is WorkflowLabel:
        with signal_pghistory_context(
            "flaw_label_delete_update_local_updated_dt",
            sender=sender,
            instance=instance,
        ):
            instance.flaw.save(auto_timestamps=False, raise_validation_error=False)
    else:
        Flaw.objects.filter(uuid=instance.flaw_id).update(
            auto_timestamps=False, local_updated_dt=timezone.now()
        )


@receiver(post_save, sender=Tracker)
def update_local_updated_dt_tracker(sender, instance, **kwargs):
    # Flaw validators use tracker presence or status only when flaw fields change;
    # tracker-only edits cannot change those results or workflow classification.
    Flaw.objects.filter(affects__tracker=instance).update(
        auto_timestamps=False, local_updated_dt=timezone.now()
    )


@receiver(post_save, sender=Affect)
@receiver(post_delete, sender=Affect)
def update_local_updated_dt_affect(sender, instance, **kwargs):
    if getattr(instance, "_defer_flaw_save", False):
        return
    flaw = instance.flaw
    flaw.refresh_from_db()
    with signal_pghistory_context(
        "update_local_updated_dt_affect", sender=sender, instance=instance
    ):
        flaw.save(
            auto_timestamps=False,
            no_alerts=True,  # recreating alerts from nested entities can cause deadlocks
            raise_validation_error=False,
        )


@receiver(post_save, sender=AffectCVSS)
def updated_local_updated_dt_affectcvss(sender, instance, **kwargs):
    # AffectCVSS feeds neither flaw workflow classification nor any
    # flaw-level alert so only the denormalized local_updated_dt needs refreshing;
    # auto_timestamps=False keeps updated_dt untouched so this does not trip the
    # mid-air collision check or create a spurious flaw audit event
    Flaw.objects.filter(uuid=instance.affect.flaw_id).update(
        auto_timestamps=False, local_updated_dt=timezone.now()
    )


@receiver(post_save, sender=Affect)
def create_flaw_labels(sender, instance, created, **kwargs):
    if created:
        ProductFamilyLabel.create_from_affect(instance)
    else:
        ProductFamilyLabel.update_relevance(instance.flaw)
    BULabel.sync_for_flaw(instance.flaw)


@receiver(post_delete, sender=Affect)
def delete_flaw_labels(sender, instance, **kwargs):
    ProductFamilyLabel.update_relevance(instance.flaw)
    BULabel.sync_for_flaw(instance.flaw)


@receiver(pre_save, sender=Affect)
def update_last_impact_increase_dt_affect(sender, instance, **kwargs):
    if not instance._state.adding and Impact(instance.impact) > Impact(
        Affect.objects.get(pk=instance.pk).impact
    ):
        if (
            instance.tracker is not None
            and Impact(instance.impact) > instance.tracker.aggregated_impact
        ):
            Tracker.objects.filter(uuid=instance.tracker.uuid).update(
                last_impact_increase_dt=timezone.now()
            )


@receiver(pre_save, sender=Affect)
def remove_not_affected_justification(sender, instance, **kwargs):
    """
    Remove the not affected justification if the affect has an affectedness different
    to NOT_AFFECTED.
    """
    if instance.affectedness != Affect.AffectAffectedness.NOTAFFECTED:
        instance.not_affected_justification = ""


@receiver(pre_save, sender=Affect)
def clear_stale_affectedness_explanation(sender, instance, **kwargs):
    """
    Clear the affectedness_explanation when affectedness or resolution is changed
    outside of auto_resolve (i.e., by a user or any non-automated path).

    If the instance was populated by auto_resolve() or the ACE manual path,
    the _auto_resolved flag will be set and the explanation is preserved.

    If a human manually edited the explanation to something different, it is
    preserved even if affectedness/resolution changed.
    """
    if getattr(instance, "_auto_resolved", False):
        # Explanation was just set by auto_resolve or the ACE engine; keep it.
        # The flag will be cleared in post_save to allow future manual changes.
        return

    if instance._state.adding:
        # New instance not from auto_resolve; clear any explanation (should already be empty).
        instance.affectedness_explanation = ""
        return

    try:
        old = Affect.objects.get(uuid=instance.uuid)
    except Affect.DoesNotExist:
        return

    # If status didn't change, nothing to do
    if (
        old.affectedness == instance.affectedness
        and old.resolution == instance.resolution
    ):
        return

    # Status changed - check if human manually changed the explanation
    if old.affectedness_explanation == instance.affectedness_explanation:
        # Explanation unchanged, so clear it since status changed
        instance.affectedness_explanation = ""
    # else: human edited the explanation, preserve it


@receiver(post_save, sender=Affect)
def clear_auto_resolved_flag(sender, instance, **kwargs):
    """
    Clear the _auto_resolved flag after save completes.

    This ensures that subsequent manual changes to affectedness/resolution
    will properly clear stale explanations, even after an auto_resolve() + save().
    """
    if hasattr(instance, "_auto_resolved"):
        delattr(instance, "_auto_resolved")


@receiver(pre_save, sender=Flaw)
def update_last_impact_increase_dt_flaw(sender, instance, **kwargs):
    if not instance._state.adding and Impact(instance.impact) > Impact(
        Flaw.objects.get(pk=instance.pk).impact
    ):
        to_update = set()
        for tracker in Tracker.objects.filter(affects__flaw=instance).distinct():
            # Tracker will only take the flaw's impact if none of its affects have an impact
            if (
                not tracker.affects.exclude(impact="").exists()
                and Impact(instance.impact) > tracker.aggregated_impact
            ):
                to_update.add(tracker.uuid)

        if to_update:
            Tracker.objects.filter(uuid__in=to_update).update(
                last_impact_increase_dt=timezone.now()
            )


@receiver(pre_save, sender=Flaw)
def update_denormalized_cve_ids_on_flaw_update(sender, instance, **kwargs):
    # while it's very unlikely for a Flaw's CVE ID to be updated, it's best
    # to cover this scenario for denormalized CVE IDs in other models.
    if not instance._state.adding:
        db_instance = Flaw.objects.get(pk=instance.pk)
        trackers = set()
        if instance.cve_id != db_instance.cve_id:
            instance.affects.all().update(cve_id=instance.cve_id)
            for affect in instance.affects.all():
                if affect.tracker is not None:
                    affect.tracker.cve_id = instance.cve_id
                    trackers.add(affect.tracker)
            Tracker.objects.bulk_update(list(trackers), fields=["cve_id"])


@receiver(pre_save, sender=PsModule)
@receiver(pre_save, sender=PsUpdateStream)
def update_denormalized_ps_module(sender, instance, **kwargs):
    # Cover the extremely unlikely case in which a ps_module changes name or a
    # ps_update_stream changes module
    if not instance._state.adding:
        if sender is PsModule:
            db_instance = PsModule.objects.get(pk=instance.pk)
            if instance.name != db_instance.name:
                Affect.objects.filter(ps_module=db_instance.name).update(
                    ps_module=instance.name
                )
        elif sender is PsUpdateStream:
            db_instance = PsUpdateStream.objects.get(pk=instance.pk)
            new_ps_module = PsModule.objects.filter(name=instance.ps_module).first()
            old_ps_module = PsModule.objects.filter(name=db_instance.ps_module).first()
            if new_ps_module != old_ps_module:
                Affect.objects.filter(ps_module=db_instance.ps_module).update(
                    ps_module=new_ps_module.name
                )


@receiver(pre_save, sender=Affect)
@receiver(pre_save, sender=Tracker)
def mirror_parent_cve_id(sender, instance, **kwargs):
    if sender is Affect:
        parent = instance.flaw
    else:
        parent = instance.affects.first()
    if parent:
        instance.cve_id = parent.cve_id


@receiver(pre_save, sender=Affect)
def update_denormalized_labels_on_affect_change(sender, instance, **kwargs):
    """
    Update denormalized labels when ps_module or ps_component change.
    """
    if instance._state.adding:
        # New affect - always update labels
        instance.update_denormalized_labels()
    else:
        # Existing affect - check if ps_module or ps_component changed
        db_instance = Affect.objects.get(pk=instance.pk)
        if (
            instance.ps_module != db_instance.ps_module
            or instance.ps_component != db_instance.ps_component
        ):
            instance.update_denormalized_labels()


@receiver(pre_save, sender=Flaw)
def send_email_on_incident_state_change(
    sender: type[Flaw], instance: Flaw, **kwargs
) -> None:
    """
    Sends a notification email to key stakeholders whenever the incident
    state field on Flaw changes.
    """
    previous_incident_state = None
    if (
        instance._state.adding
        and instance.major_incident_state == Flaw.FlawMajorIncident.NOVALUE
    ):
        # No notification on Flaw creation with empty incident value
        return
    elif not instance._state.adding:
        # No notification on Flaw update with no incident state changes
        db_instance = Flaw.objects.get(pk=instance.pk)
        if instance.major_incident_state == db_instance.major_incident_state:
            return
        previous_incident_state = db_instance.major_incident_state

    def get_osim_url():
        if (env := get_execution_env()) == "prod":
            return "https://osim.prodsec.redhat.com"
        elif env in ["stage", "uat"]:
            return f"https://osim-{env}.prodsec.redhat.com"
        return "http://localhost:8000"

    flaw_id = instance.cve_id or instance.uuid
    context = {
        "flaw_id": flaw_id,
        "previous_incident_state": previous_incident_state,
        "new_incident_state": instance.major_incident_state,
        "osim_url": get_osim_url(),
    }

    text_body = render_to_string("email/incident_state_change.txt", context=context)
    html_body = render_to_string("email/incident_state_change.html", context=context)

    recipient = EmailSettings().incident_request_recipient
    payload = {
        "subject": f"Incident state change for Flaw {flaw_id}",
        "to": [recipient],
        "body": text_body,
        # We don't want to receive replies as service providers, assumes
        # recipient is a mailing list
        "reply_to": [recipient],
        "headers": {
            "List-Post": f"<mailto:{recipient}>",
        },
    }
    # Celery dynamically adds the .delay() method to task functions at runtime,
    # which static type checkers don't recognize, hence the type ignore
    async_send_email.delay(**payload, html_body=html_body)  # type: ignore[attr-defined]
