import logging
import uuid
from contextlib import contextmanager

import pghistory
from django.contrib.postgres import fields
from django.contrib.postgres.indexes import GinIndex
from django.core.exceptions import ObjectDoesNotExist, ValidationError
from django.db import models
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone
from django.utils.translation import gettext_lazy as _
from psqlextra.fields import HStoreField
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from apps.ace.constants import CHROMIUM_NAMES
from apps.bbsync.constants import RHSCL_BTS_KEY
from apps.bbsync.mixins import BugzillaSyncMixin
from apps.bbsync.models import BugzillaComponent
from apps.exploits.mixins import AffectExploitExtensionMixin
from apps.exploits.query_sets import AffectQuerySetExploitExtension
from collectors.component_mapping.models import PackageScope
from osidb.acls import ACL
from osidb.mixins import (
    ACLMixin,
    AlertMixin,
    NullStrFieldsMixin,
    TrackingMixin,
    TrackingMixinManager,
    validator,
)
from osidb.models.fields import CVEIDField, PURLField
from osidb.query_sets import CustomQuerySetUpdatedDt
from osidb.watermark_triggers import track_flaw_changes

from .abstract import CVSS, Impact
from .flaw.flaw import Flaw
from .ps_constants import SpecialConsiderationPackage, UbiPackage
from .ps_module import PsModule
from .ps_update_stream import PsUpdateStream

logger = logging.getLogger(__name__)


class AffectSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="OSIDB_AFFECTS_")

    require_purl_for_middleware: bool = False
    auto_create: bool = False
    # PS modules for ACE to query. Empty list means all products.
    # Changed from ["hummingbird-1"] to [] for hummingbird separation (OSIDB-5534).
    auto_create_ps_modules: list[str] = Field(default_factory=list)
    # Resolved upstream component names (see collectors.component_mapping)
    # that ACE should route to manual triage instead of auto-creating affects.
    # Maps a lowercase component name to the lowercase ecosystems it should
    # apply to; an empty ecosystem list means "any ecosystem".
    manual_triage_components: dict[str, list[str]] = Field(default_factory=dict)
    # Flaw component names identifying a Chromium CVE. ACE runs its Chromium
    # workflow for these and moves the flaw to manual triage so that no
    # trackers are filed automatically (OSIDB-5873).
    chromium_components: list[str] = Field(
        default_factory=lambda: sorted(CHROMIUM_NAMES),
    )
    # PS modules to include when querying lib-newtopia for hummingbird affects.
    # Hummingbird affects are created immediately on component change, with no workflow gate.
    hummingbird_ps_modules: list[str] = Field(
        default_factory=lambda: ["hummingbird-1"],
    )
    # PS modules to exclude from ACE lib-newtopia queries.
    # Used to prevent ACE from creating hummingbird affects (handled by separate task).
    exclude_ps_modules: list[str] = Field(
        default_factory=lambda: ["hummingbird-1"],
    )
    # Flaw impacts that use the Aegis ``_downstream`` catalog path instead of
    # searching ``Flaw.components``. Empty by default (catalog path off);
    # set e.g. ``["IMPORTANT"]`` to enable.
    downstream_catalog_enabled_impacts: list[Impact] = Field(
        default_factory=list,
    )

    @field_validator("downstream_catalog_enabled_impacts", mode="before")
    @classmethod
    def _normalize_downstream_catalog_impacts(cls, value):
        """Upper-case string impacts before enum validation."""
        if not isinstance(value, list):
            return value
        normalized = []
        for item in value:
            if isinstance(item, str):
                normalized.append(item.strip().upper())
            else:
                normalized.append(item)
        return normalized


class NotAffectedJustification(models.TextChoices):
    """Valid choices for not affected justifications in affects and trackers."""

    NOVALUE = ""
    COMPONENT_NOT_PRESENT = "Component not Present"
    INLINE_MITIGATIONS_ALREADY_EXIST = "Inline Mitigations already Exist"
    VULN_CODE_CANNOT_BE_CONTROLLED = "Vulnerable Code cannot be Controlled by Adversary"
    VULN_CODE_NOT_IN_EXECUTE_PATH = "Vulnerable Code not in Execute Path"
    VULN_CODE_NOT_PRESENT = "Vulnerable Code not Present"


class AffectManager(TrackingMixinManager):
    """affect manager"""

    def get_queryset(self):
        return super().get_queryset().prefetch_related("tracker")

    def all_resolved(self) -> bool:
        """
        whether all affects in the queryset are resolved
        """
        return not self.get_queryset().filter(**Affect.UNRESOLVED).exists()

    @staticmethod
    def create_affect(flaw, ps_update_stream, ps_component, **extra_fields):
        """return a new affect or update an existing affect without saving"""

        try:
            affect = Affect.objects.get(
                flaw=flaw, ps_update_stream=ps_update_stream, ps_component=ps_component
            )
            for attr, value in extra_fields.items():
                setattr(affect, attr, value)
            return affect
        except ObjectDoesNotExist:
            return Affect(
                flaw=flaw,
                ps_update_stream=ps_update_stream,
                ps_component=ps_component,
                **extra_fields,
            )


class AffectV1Manager(TrackingMixinManager):
    """affect v1 manager"""

    def get_queryset(self):
        return (
            super()
            .get_queryset()
            .annotate(
                ps_product_name=models.Subquery(
                    PsModule.objects.filter(name=models.OuterRef("ps_module")).values(
                        "ps_product__name"
                    )
                )
            )
        )


def hummingbird_ps_update_stream_names():
    """
    PS update stream names belonging to the HUM project
    (to be consistent with Affect.is_hummingbird)
    """
    return PsUpdateStream.objects.filter(ps_module__bts_key="HUM").values_list(
        "name", flat=True
    )


class AffectQuerySet(AffectQuerySetExploitExtension):
    """
    the exploit-report queries plus general Affect filters
    """

    def hummingbird(self):
        """
        only affects targeting the Hummingbird
        """
        return self.filter(ps_update_stream__in=hummingbird_ps_update_stream_names())

    def not_hummingbird(self):
        """
        exclude affects targeting the Hummingbird
        """
        return self.exclude(ps_update_stream__in=hummingbird_ps_update_stream_names())


@track_flaw_changes(
    exclude=(
        "acl_read",
        "acl_write",
        "embargoed",
        "created_dt",
        "updated_dt",
        "last_validated_dt",
        "resolved_dt",
        "meta_attr",
        "assist_meta",
    ),
)
@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(),
    pghistory.DeleteEvent(),
    exclude="meta_attr",
    model_name="AffectAudit",
)
class Affect(
    AlertMixin,
    ACLMixin,
    AffectExploitExtensionMixin,
    BugzillaSyncMixin,
    NullStrFieldsMixin,
    TrackingMixin,
):
    """affect model definition"""

    class AffectAffectedness(models.TextChoices):
        """allowable states"""

        NOVALUE = "", _("No value")
        NEW = "NEW", _("Unknown")  # resolution is optional
        AFFECTED = "AFFECTED", _("Affected")  # always need a resolution
        NOTAFFECTED = "NOTAFFECTED", _("Not affected")  # resolution can be novalue

    class AffectResolution(models.TextChoices):
        """allowable resolution"""

        NOVALUE = ""
        FIX = "FIX"
        DEFER = "DEFER"
        WONTFIX = "WONTFIX"
        OOSS = "OOSS"
        DELEGATED = "DELEGATED"
        WONTREPORT = "WONTREPORT"

    class AffectFix(models.TextChoices):
        AFFECTED = "AFFECTED"
        NOTAFFECTED = "NOTAFFECTED"
        WONTFIX = "WONTFIX"
        OOSS = "OOSS"
        DEFER = "DEFER"

    # an affect is unresolved only when NEW without any resolution
    UNRESOLVED = {
        "affectedness": AffectAffectedness.NEW,
        "resolution": AffectResolution.NOVALUE,
    }

    # internal primary key
    uuid = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    # CVE id denormalized from parent flaw, should not be manually set
    cve_id = CVEIDField(unique=False)

    # affectedness:resolution status
    affectedness = models.CharField(
        choices=AffectAffectedness.choices,
        default=AffectAffectedness.NEW,
        max_length=100,
        blank=True,
    )
    resolution = models.CharField(
        choices=AffectResolution.choices,
        default=AffectResolution.NOVALUE,
        max_length=100,
        blank=True,
    )

    ps_update_stream = models.CharField()
    # ps_module is denormalized as it is still used extensively
    ps_module = models.CharField(blank=True)
    # derived from the ps_product team in product definitions
    team = models.CharField(max_length=50, blank=True, default="")

    tracker = models.ForeignKey(
        "Tracker",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="affects",
    )

    # the length 255 does not have any special meaning in Postgres
    # but it is the maximum SFM2 value so let us just keep parity for now
    # to fix https://redhat.atlassian.net/browse/OSIDB-635
    ps_component = models.CharField(max_length=255)

    purl = PURLField()
    subpackage_purls = fields.ArrayField(PURLField(), default=list, blank=True)

    impact = models.CharField(choices=Impact.choices, max_length=20, blank=True)

    not_affected_justification = models.CharField(
        choices=NotAffectedJustification.choices, max_length=100, blank=True
    )

    # Human-readable explanation for the affectedness/resolution decision.
    # Set by auto_resolve() or the ACE auto-creation path; cleared when
    # affectedness or resolution is changed by any other path (unless manually edited).
    affectedness_explanation = models.TextField(blank=True, default="")

    resolved_dt = models.DateTimeField(null=True, blank=True)

    # non operational meta data
    meta_attr = HStoreField(default=dict)

    # Denormalized labels that this affect would generate
    # Stored as list of label names: ["label1", "label2", ...]
    labels = models.JSONField(default=list, blank=True)

    # Who originally created this affect (user email, username, or system identifier)
    created_by = models.CharField(blank=True)

    # Who last updated this affect
    updated_by = models.CharField(blank=True)

    # Tool-assistance metadata; None means no tool involvement.
    # Expected keys: tool_name, tool_input, tool_output, tool_trigger
    assist_meta = models.JSONField(null=True, blank=True, default=None)

    # A Flaw can have many Affects
    flaw = models.ForeignKey(Flaw, on_delete=models.CASCADE, related_name="affects")

    class Meta:
        """define meta"""

        unique_together = ("flaw", "ps_update_stream", "ps_component")
        ordering = (
            "created_dt",
            "uuid",
        )
        verbose_name = "Affect"
        indexes = TrackingMixin.Meta.indexes + [
            models.Index(fields=["cve_id"]),
            models.Index(fields=["flaw", "ps_update_stream"]),
            models.Index(fields=["flaw", "ps_component"]),
            GinIndex(fields=["acl_read"]),
        ]

    # objects = AffectManager()
    objects = AffectManager.from_queryset(AffectQuerySet)()

    def __str__(self):
        return str(self.uuid)

    def ps_component_from_purl(self, should_raise=False):
        try:
            # try to parse the PS component from the PURL but do not raise any
            # error on failure as that will be done as part of the validations
            if self.purl.type == "oci":
                try:
                    prefix = self.purl.qualifiers["repository_url"].split("/")[1]
                    return f"{prefix}/{self.purl.name}"
                except (KeyError, IndexError):
                    raise ValueError("Invalid repository_url in OCI PURL")
            elif "rpmmod" in self.purl.qualifiers:
                return f"{self.purl.qualifiers['rpmmod']}/{self.purl.name}"
            else:
                return self.purl.name
        except ValueError:
            if should_raise:
                raise
            else:
                pass

    def update_denormalized_labels(self):
        """Update the denormalized labels field based on current ps_module and ps_component."""
        from osidb.models.flaw.label import ProductFamilyLabelDefinition

        if not self.ps_module or not self.ps_component:
            self.labels = []
            return

        matching = ProductFamilyLabelDefinition.get_matching(
            [self.ps_module], [self.ps_component]
        )
        labels = [d.name for d in matching]
        if self.is_ubi():
            labels.append("ubi")
        self.labels = labels

    def context_string(self, msg):
        affect_id = self.uuid
        ps_update_stream = self.ps_update_stream or "None"
        ps_component = self.ps_component or "None"

        return f"Affect ({affect_id}) for {ps_update_stream}/{ps_component} {msg}"

    @contextmanager
    def defer_flaw_save(self):
        """Defer the affect signal's flaw save until the caller finishes the batch."""
        previous = getattr(self, "_defer_flaw_save", False)
        self._defer_flaw_save = True
        try:
            yield
        finally:
            self._defer_flaw_save = previous

    def prepare_save_fields(self, old_affect, *, streams=None):
        """Apply Affect.save's field derivations, also usable before bulk writes.

        Callers must supply the persisted old instance on updates. A supplied
        stream map must be resolved under the caller's normal permissions.
        This does not validate, set ACLs, write, or run Django signals.
        """
        if self.purl and (
            not self.ps_component or (old_affect and old_affect.purl != self.purl)
        ):
            try:
                maybe_ps_component = self.ps_component_from_purl()
                if maybe_ps_component:
                    self.ps_component = maybe_ps_component
            except ValueError:
                pass

        if self.is_resolved and not (old_affect and old_affect.is_resolved):
            self.resolved_dt = timezone.now().replace(microsecond=0)
        elif not self.is_resolved:
            self.resolved_dt = None

        if streams is None:
            ps_update_stream = PsUpdateStream.objects.filter(
                name=self.ps_update_stream
            ).first()
        else:
            ps_update_stream = streams.get(self.ps_update_stream)
        if ps_update_stream and ps_update_stream.ps_module:
            self.ps_module = ps_update_stream.ps_module.name
            self.team = ps_update_stream.ps_module.ps_product.team
        else:
            self.ps_module = None
            self.team = ""

    def clear_not_affected_justification(self):
        if self.affectedness != self.AffectAffectedness.NOTAFFECTED:
            self.not_affected_justification = ""

    def clear_stale_affectedness_explanation(self, old_affect):
        if getattr(self, "_auto_resolved", False):
            return
        if self._state.adding:
            self.affectedness_explanation = ""
        elif (
            old_affect
            and (
                old_affect.affectedness != self.affectedness
                or old_affect.resolution != self.resolution
            )
            and old_affect.affectedness_explanation == self.affectedness_explanation
        ):
            self.affectedness_explanation = ""

    def mirror_parent_cve_id(self):
        self.cve_id = self.flaw.cve_id

    def refresh_denormalized_labels(self, old_affect, *, include_stream=False):
        if self._state.adding or (
            old_affect is not None
            and (
                (self.ps_module, self.ps_component)
                != (old_affect.ps_module, old_affect.ps_component)
                or (
                    include_stream
                    and self.ps_update_stream != old_affect.ps_update_stream
                )
            )
        ):
            self.update_denormalized_labels()

    def prepare_bulk_signal_fields(self, old_affect):
        """Apply the field-only Affect pre-save signals before a bulk write.

        Tracker impact updates and validation are deliberately separate: they
        must not write anything until the whole batch has passed validation.
        """
        self.mirror_parent_cve_id()
        self.clear_not_affected_justification()
        self.clear_stale_affectedness_explanation(old_affect)
        self.refresh_denormalized_labels(old_affect, include_stream=True)

    def update_flaw_labels(self, *, created, sync_bu=True):
        """Run label effects; batches may defer the BU sync to once per flaw."""
        from osidb.models.flaw.label import BULabel, ProductFamilyLabel

        if created:
            ProductFamilyLabel.create_from_affect(self)
        else:
            ProductFamilyLabel.update_relevance(self.flaw)
        if sync_bu:
            BULabel.sync_for_flaw(self.flaw)

    def save(self, *args, **kwargs):
        old_affect = None
        if not self._state.adding:
            old_affect = Affect.objects.get(uuid=self.uuid)
        self.prepare_save_fields(old_affect)

        update_fields = kwargs.get("update_fields")
        if update_fields is not None:
            update_fields = set(update_fields)
            if update_fields & {"ps_update_stream", "ps_module"}:
                update_fields.add("team")
            kwargs["update_fields"] = update_fields

        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        """
        Prevents deleting the affect if it has an open tracker
        """
        if self.tracker and not self.tracker.is_closed:
            tracker_id = self.tracker.external_system_id or self.tracker.uuid
            raise ValidationError(
                f"Cannot delete affect for {self.ps_update_stream}/{self.ps_component}: "
                f"tracker {tracker_id} must be closed before deletion."
            )
        return super().delete(*args, **kwargs)

    @validator
    def _validate_ps_module_old_flaw(self, **kwargs):
        """
        Checks that an affect from an older flaw contains a valid ps_module.

        This method will only generate an alert and will not raise a ValidationError,
        this is because there is legacy data in external systems that we pull from
        (i.e. BZ) that worked under a different system (ps_update_stream instead of
        ps_module for affects) and thus raising a ValidationError would make legacy
        flaws unupdatable.
        """
        from osidb.constants import BZ_ID_SENTINEL

        bz_id = self.flaw.bz_id
        if bz_id and int(bz_id) <= BZ_ID_SENTINEL:
            if self.is_unknown:
                self.alert(
                    "old_flaw_affect_ps_module",
                    f"{self.ps_module} is not a valid ps_module "
                    f"for flaw with bz_id {bz_id}.",
                    **kwargs,
                )

    @validator
    def _validate_ps_module_new_flaw(self, **kwargs):
        """
        Checks that an affect from a newer flaw contains a valid ps_module.

        This method will raise a ValidationError if the ps_module being passed
        is not a valid one, this is the standard for "newer" flaws and violation
        of this constraint by newer flaws should outright block the creation or
        update of an affect.
        """
        from osidb.constants import BZ_ID_SENTINEL

        bz_id = self.flaw.bz_id
        if bz_id and int(bz_id) > BZ_ID_SENTINEL:
            if self.is_unknown:
                raise ValidationError(
                    f"{self.ps_module} is not a valid ps_module "
                    f"for flaw with bz_id {bz_id}."
                )

    @validator
    def _validate_sofware_collection(self, **kwargs):
        """
        Check that all RHSCL components in flaw's affects start with a valid collection.
        """
        from osidb.constants import COMPONENTS_WITHOUT_COLLECTION

        if not self.is_rhscl or self.ps_component in COMPONENTS_WITHOUT_COLLECTION:
            return

        streams = PsUpdateStream.objects.filter(ps_module__name=self.ps_module)
        collections = streams.values_list("collections", flat=True).all()

        is_valid_component = False
        is_meta_package = False
        for collection in collections:
            for component in collection:
                if self.ps_component == component:
                    is_meta_package = True
                if self.ps_component.startswith(component + "-"):
                    is_valid_component = True

        is_valid_component = is_valid_component and not is_meta_package

        if is_meta_package:
            self.alert(
                "flaw_affects_rhscl_collection_only",
                f"PSComponent {self.ps_component} for {self.ps_module} indicates collection "
                "meta-package rather than a specific component in the collection",
                **kwargs,
            )

        if not is_valid_component:
            self.alert(
                "flaw_affects_rhscl_invalid_collection",
                f"PSComponent {self.ps_component} for {self.ps_module} "
                "does not match any valid collection",
                **kwargs,
            )

    @validator
    def _validate_historical_affectedness_resolution(self, **kwargs):
        """
        Alerts that an old flaw has an affectedness/resolution combination that is now invalid,
        but was valid in the past.
        """
        if (
            self.resolution
            in AFFECTEDNESS_HISTORICAL_VALID_RESOLUTIONS[self.affectedness]
        ):
            # Don't allow new records with historical combinations, or changing old records
            # to an invalid combination
            old_affect = (
                Affect.objects.get(uuid=self.uuid) if not self._state.adding else None
            )
            if (
                self._state.adding
                or self.affectedness != old_affect.affectedness
                or self.resolution != old_affect.resolution
            ):
                raise ValidationError(
                    f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} has an invalid "
                    f"affectedness/resolution combination: {self.resolution} is not a valid resolution "
                    f"for {self.affectedness}."
                )

            # If modifying something else from a record with an invalid combination, e.g. the
            # impact, throw an alert
            self.alert(
                "flaw_historical_affect_status",
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} has a "
                "historical affectedness/resolution combination which is not valid anymore: "
                f"{self.resolution} is not a valid resolution for {self.affectedness}.",
                **kwargs,
            )

    @validator
    def _validate_affect_status_resolution(self, **kwargs):
        """
        Validates that affected products have a valid combination (currently or historically)
        of affectedness and resolution.
        """
        if (
            self.resolution not in AFFECTEDNESS_VALID_RESOLUTIONS[self.affectedness]
            and self.resolution
            not in AFFECTEDNESS_HISTORICAL_VALID_RESOLUTIONS[self.affectedness]
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} has an invalid "
                f"affectedness/resolution combination: {self.resolution} is not a valid resolution "
                f"for {self.affectedness}."
            )

    @validator
    def _validate_impact_not_above_flaw(self, **kwargs):
        """
        Check that an affect's impact override is never higher than its flaw's impact.
        """
        if not self.flaw or not self.impact:
            return

        if Impact(self.impact) > Impact(self.flaw.impact):
            raise ValidationError(
                f"Affect impact ({self.impact}) cannot be higher than the flaw "
                f"impact ({self.flaw.impact or 'NOVALUE'}). Raise the flaw "
                f"impact first, then raise the affect impact override."
            )

    @validator
    def _validate_notaffected_open_tracker(self, **kwargs):
        """
        Check whether notaffected products have open trackers.
        """
        if (
            self.affectedness == Affect.AffectAffectedness.NOTAFFECTED
            and self.tracker is not None
            and self.tracker.status.upper() != "CLOSED"  # see tracker.is_closed
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} is marked as "
                "NOTAFFECTED but has open tracker(s).",
            )

    @validator
    def _validate_ooss_open_tracker(self, **kwargs):
        """
        Check whether out of support scope products have open trackers.
        """
        if (
            self.resolution == Affect.AffectResolution.OOSS
            and self.tracker is not None
            and self.tracker.status.upper() != "CLOSED"  # see tracker.is_closed
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} is marked as "
                "OOSS but has open tracker(s).",
            )

    @validator
    def _validate_wontfix_open_tracker(self, **kwargs):
        """
        Check whether wontfix affects have open trackers.
        """
        if (
            self.resolution == Affect.AffectResolution.WONTFIX
            and self.tracker is not None
            and self.tracker.status.upper() != "CLOSED"  # see tracker.is_closed
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} is marked as "
                "WONTFIX but has open tracker(s).",
            )

    @validator
    def _validate_defer_open_trackers(self, **kwargs):
        """
        Prevent an affect with open trackers from having a resolution of DEFER
        """
        if (
            self.resolution == Affect.AffectResolution.DEFER
            and self.tracker is not None
            and self.tracker.status.upper() != "CLOSED"  # see tracker.is_closed
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} cannot have "
                "resolution DEFER with open tracker(s).",
            )

    @validator
    def _validate_delegated_below_stream_impact(self, **kwargs):
        """
        Prevent an AFFECTED:DELEGATED affect whose aggregated impact is below the
        minimum impact configured on its PS update stream. An affect below the
        threshold must be set as DEFER instead to avoid undesired tracker filing.

        A newly introduced below-threshold ones are hard-rejected
        and must be set as DEFER instead. An affect that was already
        AFFECTED:DELEGATED and only now falls below the threshold just
        gets an alert not to retrospectively block it.
        """
        if not (
            self.affectedness == Affect.AffectAffectedness.AFFECTED
            and self.resolution == Affect.AffectResolution.DELEGATED
        ):
            return

        ps_update_stream = PsUpdateStream.objects.filter(
            name=self.ps_update_stream
        ).first()
        if ps_update_stream is None or not ps_update_stream.impact:
            return

        if self.aggregated_impact < Impact(ps_update_stream.impact):
            message = (
                f"Affect ({self.uuid}) for {self.ps_update_stream}/{self.ps_component} is "
                f"AFFECTED:DELEGATED: impact {self.aggregated_impact.value or 'NOVALUE'} is below "
                f"the minimum impact '{ps_update_stream.impact}' configured for the stream."
            )

            # only warn for affects that were already AFFECTED:DELEGATED before
            # this update; a newly introduced ones are hard-rejected
            old_affect = (
                Affect.objects.get(uuid=self.uuid) if not self._state.adding else None
            )
            was_delegated = (
                old_affect is not None
                and old_affect.affectedness == Affect.AffectAffectedness.AFFECTED
                and old_affect.resolution == Affect.AffectResolution.DELEGATED
            )
            if not was_delegated:
                raise ValidationError(message)

            self.alert(
                "affect_delegated_below_stream_impact",
                f"{message} Its resolution should be migrated to DEFER once the "
                "related tracker is closed.",
                **kwargs,
            )

    @validator
    def _validate_ps_update_stream(self, **kwargs):
        if not PsUpdateStream.objects.filter(name=self.ps_update_stream).exists():
            raise ValidationError(
                f"{self.ps_update_stream} is not a valid ps_update_stream."
            )

    @validator
    def _validate_unknown_component(self, **kwargs):
        """
        Alerts that a flaw affects a component not tracked in Bugzilla.
        Alternatively, the PSComponent should have an override set in Product Definitions.
        The used PSComponent is either misspelled or the override is missing.
        """
        from osidb.cc import BugzillaAffectCCBuilder, RHSCLBugzillaAffectCCBuilder

        if not self.ps_component:
            return

        ps_module = PsModule.objects.filter(name=self.ps_module).first()
        if not ps_module:
            # unknown PSModule; should be checked in other function
            return

        if ps_module.default_component:
            # PSModule has a default component set; assume all as valid
            return

        if self.is_rhscl:
            cc_affect = RHSCLBugzillaAffectCCBuilder(
                affect=self, embargoed=self.is_embargoed
            )
            _, component = cc_affect.collection_component()
        else:
            cc_affect = BugzillaAffectCCBuilder(
                affect=self, embargoed=self.is_embargoed
            )
            component = cc_affect.ps2bz_component()

        if not cc_affect.is_bugzilla:
            # only Bugzilla BTS is supported
            return

        if ps_module.component_overrides and component in ps_module.component_overrides:
            # PSComponent is being overridden for BTS; assume its correct
            return

        if not BugzillaComponent.objects.filter(name=component).exists():
            # Components for BTS key does not exist; maybe cache is not populated yet.
            # Instead of raising warning for all flaw bugs when metadata are not
            # cache, we will stay quiet.
            return

        bts_component = BugzillaComponent.objects.filter(
            name=component, product__name=ps_module.bts_key
        )
        if not bts_component.exists():
            alert_text = (
                f'Component "{component}" for {self.ps_module} did not match BTS component '
                f"(in {ps_module.bts_name}) nor component from Product Definitions"
            )
            self.alert(
                "flaw_affects_unknown_component",
                alert_text,
                **kwargs,
            )

    @validator
    def _validate_special_consideration_flaw(self, **kwargs):
        """
        Checks that a flaw affecting special consideration package(s) has both
        cve_description and statement
        """
        if not self.flaw or (self.flaw.cve_description and self.flaw.statement):
            return

        affected_special_consideration_package = (
            SpecialConsiderationPackage.objects.filter(name=self.ps_component)
        ).values_list("name", flat=True)
        if affected_special_consideration_package.exists():
            if not self.flaw.cve_description:
                self.flaw.alert(
                    "special_consideration_flaw_missing_cve_description",
                    "Flaw affecting special consideration package "
                    f"{affected_special_consideration_package} is missing cve_description.",
                )
            if not self.flaw.statement:
                self.flaw.alert(
                    "special_consideration_flaw_missing_statement",
                    "Flaw affecting special consideration package "
                    f"{affected_special_consideration_package} is missing statement.",
                )

    @validator
    def _validate_either_purl_or_ps_component_provided(self, **kwargs) -> None:
        """
        Check that either a PURL or PsComponent has been provided.

        This is essential to determine "what" is affected by a vulnerability.
        """
        if not self.purl and not self.ps_component:
            raise ValidationError(
                f"Affect ({self.uuid}) for {self.ps_update_stream} must have either purl or ps_component."
            )

    @validator
    def _validate_purl_and_ps_component(self, **kwargs):
        """
        Validate the provided PURL and warn in case of ps_component mismatch.

        This method checks that the PURL is syntactically valid, but also that
        it contains valid required qualifiers.

        It will also emit an alert if the extrapolated ps_component doesn't match
        the provided ps_component.
        """
        if self.purl:
            try:
                ps_component_from_purl = self.ps_component_from_purl(True)
            except ValueError as exc:
                raise ValidationError(
                    self.context_string(f"has an invalid purl '{self.purl}': {exc}.")
                )

            if self.ps_component and self.ps_component != ps_component_from_purl:
                raise ValidationError(
                    self.context_string(
                        f"Extrapolated ps_component ({ps_component_from_purl}) "
                        f"from PURL ({self.purl}) "
                        f"does not match user-provided ps_component ({self.ps_component}).",
                    )
                )

    @validator
    def _validate_purl_existence(self, **kwargs):
        """
        Validate that a PURL exists for affects. This does not include
        affects for services or community affects.
        """

        ps_module = PsModule.objects.filter(name=self.ps_module).first()
        if not ps_module:
            return

        ps_product = ps_module.ps_product
        if ps_product.is_community or ps_product.is_service:
            return

        if not self.purl:
            raise ValidationError(self.context_string("is missing a PURL."))

    @validator
    def _validate_not_affected_justification(self, **kwargs):
        """
        The not affected justification field becomes mandatory if the affectedness is NOTAFFECTED
        and there are no trackers to compute the justification from.
        If the affectedness is set at a different value than NOTAFFECTED, then the justification should
        be empty.
        """
        if (
            self.affectedness == Affect.AffectAffectedness.NOTAFFECTED
            and not self.not_affected_justification
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) is set as NOTAFFECTED but the 'not affected justification' is empty."
            )

    @validator
    def _validate_cvss_not_affected(self, **kwargs):
        """
        Validate that affects marked as NOTAFFECTED do not have any CVSS scores associated.
        """
        if (
            self.affectedness == Affect.AffectAffectedness.NOTAFFECTED
            and self.cvss_scores.exists()
        ):
            raise ValidationError(
                f"Affect ({self.uuid}) is set as NOTAFFECTED but has CVSS scores associated."
            )

    @property
    def aggregated_impact(self):
        """
        this property equals Flaw's impact if the Affect's impact is blank, or
        equals the Affect's impact if the Affect's impact is not blank
        """
        if not self.impact:
            return Impact(self.flaw.impact)
        else:
            return Impact(self.impact)

    @property
    def delegated_resolution(self):
        """affect delegated resolution based on the resolution of its related tracker"""
        if not (
            self.affectedness == Affect.AffectAffectedness.AFFECTED
            and self.resolution == Affect.AffectResolution.DELEGATED
        ):
            return None

        # exclude the trackers closed as duplicates
        if not self.tracker or self.tracker.is_duplicate:
            return Affect.AffectFix.AFFECTED

        tracker_status = self.tracker.fix_state
        for status in (
            Affect.AffectFix.AFFECTED,
            Affect.AffectFix.WONTFIX,
            Affect.AffectFix.OOSS,
            Affect.AffectFix.DEFER,
            Affect.AffectFix.NOTAFFECTED,
        ):
            if status == tracker_status:
                if (
                    self.aggregated_impact == Impact.LOW
                    and status == Affect.AffectFix.WONTFIX
                ):
                    # special handling for LOWs
                    return Affect.AffectFix.DEFER

                return status

        # We don't know. Maybe the tracker doesn't have a valid resolution; default to "Affected".
        logger.error("How did we get here??? %s, %s", self.tracker, tracker_status)

        return Affect.AffectFix.AFFECTED

    @property
    def delegated_not_affected_justification(self):
        """
        Delegated not affected justification based on the not affected justification of
        its related Jira tracker.

        If the related tracker is closed as 'Not a Bug' then use its justification, otherwise
        the delegated justification is empty.
        """
        from apps.taskman.service import TaskResolution
        from osidb.models.tracker import Tracker

        if (
            self.tracker is None
            or self.tracker.type != Tracker.TrackerType.JIRA
            or self.tracker.resolution != TaskResolution.NOT_A_BUG
        ):
            return NotAffectedJustification.NOVALUE
        return self.tracker.not_affected_justification

    @property
    def is_community(self) -> bool:
        """
        check and return whether the given affect is community one
        """
        return PsModule.objects.filter(
            name=self.ps_module, ps_product__business_unit="Community"
        ).exists()

    def auto_resolve(self, *, flaw_has_high_cvss_score: bool | None = None) -> None:
        """
        Automatically determine affectedness and resolution based on PsUpdateStream,
        package scope, PsModule, PsProduct, impact, and flaw CVSS data. Conditions are
        evaluated in order; the first matching condition wins. Does not call save().

        A missing stream sets NEW/NOVALUE. For a known stream, explicit package
        exclusions take precedence over the missing-module NEW/NOVALUE fallback.

        Pass ``flaw_has_high_cvss_score`` to avoid a per-affect DB query when resolving
        multiple affects for the same flaw.
        """
        try:
            ps_update_stream_obj = PsUpdateStream.objects.get(
                name=self.ps_update_stream
            )
        except PsUpdateStream.DoesNotExist:
            self.affectedness = self.AffectAffectedness.NEW
            self.resolution = self.AffectResolution.NOVALUE
            self.affectedness_explanation = (
                f"PS update stream '{self.ps_update_stream}' was not found in product definitions. "  # noqa: S608
                "Affectedness set to NEW pending manual review."
            )
            self._auto_resolved = True
            return

        # Scope lists are exhaustive and prepared upstream, including any aliases.
        # Streams without a configured list retain the normal resolution rules.
        if (
            PackageScope.objects.filter(ps_update_stream=self.ps_update_stream)
            .exclude(components__contains=[self.ps_component.lower()])
            .exists()
        ):
            self.affectedness = self.AffectAffectedness.AFFECTED
            self.resolution = self.AffectResolution.OOSS
            self.affectedness_explanation = (
                f"Package '{self.ps_component}' is outside the component inclusion list "
                f"for stream '{self.ps_update_stream}'. Resolution set to OOSS."
            )
            self._auto_resolved = True
            return

        ps_module_obj = ps_update_stream_obj.ps_module
        if ps_module_obj is None:
            self.affectedness = self.AffectAffectedness.NEW
            self.resolution = self.AffectResolution.NOVALUE
            self.affectedness_explanation = (
                f"PS update stream '{self.ps_update_stream}' has no associated PS module. "  # noqa: S608
                "Affectedness set to NEW pending manual review."
            )
            self._auto_resolved = True
            return

        self.affectedness = self.AffectAffectedness.AFFECTED
        is_community = ps_module_obj.ps_product.is_community
        impact = self.aggregated_impact

        # AFFECTED/OOSS — LOW/MODERATE and stream not in full support scope
        if impact in (Impact.LOW, Impact.MODERATE):
            if is_community:
                is_full_support = (
                    ps_update_stream_obj.is_moderate or ps_update_stream_obj.is_default
                )
            else:
                is_full_support = ps_update_stream_obj.is_moderate
            if not is_full_support:
                self.resolution = self.AffectResolution.OOSS
                self.affectedness_explanation = (
                    f"Impact is {impact.value} and stream '{self.ps_update_stream}' is not in "
                    "full support scope (not a moderate-priority stream and/or is a community stream). "
                    "Resolution set to Out of Support Scope (OOSS)."
                )
                self._auto_resolved = True
                return

        # AFFECTED/WONTFIX — no tracker streams defined for this impact level
        if impact in (Impact.IMPORTANT, Impact.CRITICAL):
            tracker_streams = ps_module_obj.default_ps_update_streams.all()
        elif impact in (Impact.LOW, Impact.MODERATE):
            tracker_streams = ps_module_obj.moderate_ps_update_streams.all()
            if not tracker_streams.exists():
                tracker_streams = ps_module_obj.unacked_ps_update_stream.all()
            if not tracker_streams.exists() and is_community:
                tracker_streams = ps_module_obj.default_ps_update_streams.all()
        else:
            tracker_streams = None

        if tracker_streams is not None and not tracker_streams.exists():
            self.resolution = self.AffectResolution.WONTFIX
            self.affectedness_explanation = (
                f"No tracker streams are defined for {impact.value} impact on module "
                f"'{ps_module_obj.name}' (stream '{self.ps_update_stream}'). "
                "Resolution set to WONTFIX."
            )
            self._auto_resolved = True
            return

        # AFFECTED/DEFER — low severity or moderate without high CVSS (non-community)
        # Hummingbird (HUM) modules and UBI packages skip this check and always get AFFECTED/DELEGATED
        if not is_community and not self.is_hummingbird() and not self.is_ubi():
            # AFFECTED/DEFER — impact below the stream's configured minimum impact.
            # A stream may declare the lowest impact for which trackers are filed;
            # affects below that threshold are deferred (no tracker).
            if ps_update_stream_obj.impact and impact < Impact(
                ps_update_stream_obj.impact
            ):
                self.resolution = self.AffectResolution.DEFER
                self.affectedness_explanation = (
                    f"Impact {impact.value or 'NOVALUE'} is below the minimum impact "
                    f"'{ps_update_stream_obj.impact}' configured for stream "
                    f"'{self.ps_update_stream}'. Resolution set to DEFER as no trackers "
                    "are filed below the stream's impact threshold."
                )
                self._auto_resolved = True
                return
            if impact == Impact.LOW:
                self.resolution = self.AffectResolution.DEFER
                self.affectedness_explanation = "Impact is LOW. Resolution set to DEFER as we do not file trackers for LOW severity."
                self._auto_resolved = True
                return
            has_high_cvss = (
                flaw_has_high_cvss_score
                if flaw_has_high_cvss_score is not None
                else self.flaw.has_high_cvss_score
            )
            if impact == Impact.MODERATE and not has_high_cvss:
                self.resolution = self.AffectResolution.DEFER
                self.affectedness_explanation = (
                    "Impact is MODERATE with CVSS score below 7.0. Resolution set to DEFER as we do not "
                    "file trackers for MODERATE severity without high CVSS."
                )
                self._auto_resolved = True
                return

        # AFFECTED/DELEGATED — fallback
        self.resolution = self.AffectResolution.DELEGATED

        # Build explanation with special case context
        is_ubi = self.is_ubi()
        is_hummingbird = self.is_hummingbird()

        if is_hummingbird:
            self.affectedness_explanation = (
                "Hummingbird module: trackers are always filed regardless of impact and/or CVSS score. "
                "Resolution set to DELEGATED; a tracker should be filed."
            )
        elif is_ubi:
            self.affectedness_explanation = (
                "UBI component: trackers are always filed regardless of impact and/or CVSS score. "
                "Resolution set to DELEGATED; a tracker should be filed."
            )
        else:
            self.affectedness_explanation = (
                "Resolution set to DELEGATED; a tracker should be filed."
            )

        self._auto_resolved = True

    def is_hummingbird(self) -> bool:
        """
        check and return whether the given affect is targeting HUM project

        Looks the module up via ps_update_stream rather than the denormalized
        ps_module field, as ps_update_stream is a required field that is always set
        by the time this is called (even on an unsaved instance), whereas ps_module
        is only populated by save().
        """
        return PsUpdateStream.objects.filter(
            name=self.ps_update_stream, ps_module__bts_key="HUM"
        ).exists()

    def is_ubi(self) -> bool:
        """
        Check whether this affect's component is a UBI package AND
        the update stream is a current UBI stream (latest Z or future Y-streams).

        UBI images track the latest minor release of each RHEL major version:
        - Latest Z-stream (e.g., rhel-9.8.z, not rhel-9.2.z)
        - All future Y-streams newer than latest Z (e.g., rhel-9.9 and rhel-9.10
          when latest Z is rhel-9.8.z, but not rhel-9.7)

        Older EUS/AUS streams and Y-streams older than the latest Z do not get the UBI label.

        Looks the module up via ps_update_stream rather than the denormalized
        ps_module field, as ps_update_stream is a required field that is always set
        by the time this is called (even on an unsaved instance), whereas ps_module
        is only populated by save().
        """
        return (
            PsUpdateStream.objects.filter(
                name=self.ps_update_stream,
            )
            .annotate(
                is_ubi_package=Exists(
                    UbiPackage.objects.filter(
                        name=self.ps_component,
                        ps_module=OuterRef("ps_module__name"),
                    )
                ),
                latest_z_name=models.Subquery(
                    PsUpdateStream.objects.get_z_streams(OuterRef("ps_module")).values(
                        "name"
                    )[:1],
                    output_field=models.CharField(),
                ),
                is_future_y=Exists(
                    PsUpdateStream.objects.get_y_streams(OuterRef("ps_module")).filter(
                        name=OuterRef("name"),
                        # Y-stream must be greater than latest Z when using natural sort
                        name__gt=models.functions.Collate(
                            OuterRef("latest_z_name"), "natural"
                        ),
                    )
                ),
            )
            .filter(
                Q(name=models.F("latest_z_name")) | Q(is_future_y=True),
                is_ubi_package=True,
            )
            .exists()
        )

    @property
    def is_notaffected(self) -> bool:
        """
        check and return whether the given affect is set as not affected or not to be fixed
        """
        return (
            self.affectedness == Affect.AffectFix.NOTAFFECTED
            or self.resolution == Affect.AffectResolution.WONTFIX
        )

    @property
    def awaits_tracker(self) -> bool:
        """
        check and return whether the affect is AFFECTED:DELEGATED
        but its tracker has not been filed yet
        """
        return (
            self.affectedness == Affect.AffectAffectedness.AFFECTED
            and self.resolution == Affect.AffectResolution.DELEGATED
            and self.tracker_id is None
        )

    @property
    def is_resolved(self) -> bool:
        """
        check and return whether the affect is considered resolved
        """
        return (
            self.affectedness != self.UNRESOLVED["affectedness"]
            or self.resolution != self.UNRESOLVED["resolution"]
        )

    @property
    def is_rhscl(self) -> bool:
        """
        check and return whether the given affect is RHSCL one
        """
        return PsModule.objects.filter(
            name=self.ps_module, bts_key=RHSCL_BTS_KEY
        ).exists()

    @property
    def is_unknown(self) -> bool:
        """
        check and return whether the given affect has unknown PS module
        """
        return not PsModule.objects.filter(name=self.ps_module).exists()

    @property
    def ps_product(self):
        if hasattr(self, "ps_product_name"):
            # If the queryset was annotated with ps_product_name, use it
            return self.ps_product_name
        ps_module = PsModule.objects.filter(name=self.ps_module).first()
        if not ps_module:
            return None
        return ps_module.ps_product.name

    def bzsync(self, *args, **kwargs):
        """
        Bugzilla sync of the Affect instance
        """
        self.save()
        # Affect needs to be synced through flaw
        self.flaw.save(*args, **kwargs)


class AffectV1(AffectExploitExtensionMixin):
    """
    Read-only model that maps to the 'affect_v1' database view, used to maintain
    compatibility with v1 of the API.
    """

    uuid = models.UUIDField(primary_key=True, editable=False)
    cve_id = CVEIDField(unique=False)
    affectedness = models.CharField(
        max_length=100, choices=Affect.AffectAffectedness.choices
    )
    resolution = models.CharField(
        max_length=100, choices=Affect.AffectResolution.choices
    )
    ps_module = models.CharField(max_length=100)
    ps_component = models.CharField(max_length=255)
    purl = models.TextField(blank=True)
    impact = models.CharField(max_length=20, blank=True, choices=Impact.choices)
    not_affected_justification = models.CharField(max_length=100, blank=True)
    resolved_dt = models.DateTimeField(null=True, blank=True)
    meta_attr = HStoreField(default=dict)
    flaw = models.ForeignKey(
        Flaw, null=True, on_delete=models.DO_NOTHING, db_column="flaw_id"
    )

    # Mirrored fields from mixins
    last_validated_dt = models.DateTimeField(blank=True, default=timezone.now)
    created_dt = models.DateTimeField()
    updated_dt = models.DateTimeField()
    acl_read = fields.ArrayField(models.UUIDField(), default=list)
    acl_write = fields.ArrayField(models.UUIDField(), default=list)
    embargoed = models.BooleanField()

    # Map to the array_agg SQL field that have all the related trackers/cvss scores
    # from the v2 affects
    all_tracker_ids = fields.ArrayField(models.UUIDField(), blank=True, null=True)
    all_cvss_score_ids = fields.ArrayField(models.UUIDField(), blank=True, null=True)

    class Meta:
        managed = False
        db_table = "affect_v1"
        verbose_name = "Affect V1"
        ordering = ["created_dt", "uuid"]

    objects = AffectV1Manager.from_queryset(AffectQuerySetExploitExtension)()

    @property
    def trackers(self):
        from osidb.models import Tracker

        if not self.all_tracker_ids:
            return Tracker.objects.none()
        return Tracker.objects.filter(uuid__in=self.all_tracker_ids)

    @property
    def aggregated_impact(self):
        """
        this property equals Flaw's impact if the Affect's impact is blank, or
        equals the Affect's impact if the Affect's impact is not blank
        """
        if not self.impact:
            return Impact(self.flaw.impact)
        else:
            return Impact(self.impact)

    @property
    def delegated_resolution(self):
        """affect delegated resolution based on resolutions of related trackers"""
        if not (
            self.affectedness == Affect.AffectAffectedness.AFFECTED
            and self.resolution == Affect.AffectResolution.DELEGATED
        ):
            return None

        # exclude the trackers closed as duplicates
        trackers = [
            tracker for tracker in self.trackers.all() if not tracker.is_duplicate
        ]
        if not trackers:
            return Affect.AffectFix.AFFECTED

        statuses = [tracker.fix_state for tracker in trackers]
        # order is **very** important here, if there are multiple trackers
        # the order of these statuses determines which tracker status takes
        # precedence over all the rest, meaning that if one tracker is affected
        # and another is not affected, the overall affect delegated_resolution
        # will be affected and not notaffected.
        for status in (
            Affect.AffectFix.AFFECTED,
            Affect.AffectFix.WONTFIX,
            Affect.AffectFix.OOSS,
            Affect.AffectFix.DEFER,
            Affect.AffectFix.NOTAFFECTED,
        ):
            if status in statuses:
                if (
                    self.aggregated_impact == Impact.LOW
                    and status == Affect.AffectFix.WONTFIX
                ):
                    # special handling for LOWs
                    return Affect.AffectFix.DEFER

                return status

        # We don't know. Maybe none of the trackers have a valid resolution; default to "Affected".
        logger.error("How did we get here??? %s, %s", trackers, statuses)

        return Affect.AffectFix.AFFECTED

    @property
    def delegated_not_affected_justification(self):
        """
        Delegated not affected justification based on the not affected justifications of
        related Jira trackers.

        If all the trackers related to an affect are closed as 'Not a Bug' and their justifications
        are equal, then pick that value. If they are all closed as 'Not a Bug' but the
        justifications differ, pick 'Component not Present' even if no justification has that
        value.
        If any tracker has a resolution different to 'Not a Bug', then the delegated justification
        becomes empty.
        """
        from apps.taskman.service import TaskResolution
        from osidb.models.tracker import Tracker

        trackers = [
            tracker
            for tracker in self.trackers.all()
            if tracker.type == Tracker.TrackerType.JIRA
        ]
        if not trackers or any(
            tracker
            for tracker in trackers
            if tracker.resolution != TaskResolution.NOT_A_BUG
        ):
            return NotAffectedJustification.NOVALUE

        justifications = [tracker.not_affected_justification for tracker in trackers]
        if len(set(justifications)) == 1:
            return justifications[0]

        return NotAffectedJustification.COMPONENT_NOT_PRESENT

    @property
    def is_community(self) -> bool:
        """
        check and return whether the given affect is community one
        """
        return PsModule.objects.filter(
            name=self.ps_module, ps_product__business_unit="Community"
        ).exists()

    @property
    def is_notaffected(self) -> bool:
        """
        check and return whether the given affect is set as not affected or not to be fixed
        """
        return (
            self.affectedness == Affect.AffectFix.NOTAFFECTED
            or self.resolution == Affect.AffectResolution.WONTFIX
        )

    @property
    def is_rhscl(self) -> bool:
        """
        check and return whether the given affect is RHSCL one
        """
        return PsModule.objects.filter(
            name=self.ps_module, bts_key=RHSCL_BTS_KEY
        ).exists()

    @property
    def is_unknown(self) -> bool:
        """
        check and return whether the given affect has unknown PS module
        """
        return not PsModule.objects.filter(name=self.ps_module).exists()

    @property
    def ps_product(self):
        if hasattr(self, "ps_product_name"):
            # If the queryset was annotated with ps_product_name, use it
            return self.ps_product_name
        ps_module = PsModule.objects.filter(name=self.ps_module).first()
        if not ps_module:
            return None
        return ps_module.ps_product.name

    @property
    def current_acl(self):
        return ACL.from_acl_read(self.acl_read)

    @property
    def is_embargoed(self):
        return self.current_acl == ACL.EMBARGO

    @property
    def is_internal(self):
        return self.current_acl == ACL.INTERNAL

    @property
    def is_public(self):
        return self.current_acl == ACL.PUBLIC


class AffectCVSSManager(TrackingMixinManager):
    @staticmethod
    def create_cvss(affect, issuer, version, **extra_fields):
        """return a new CVSS or update an existing CVSS without saving"""

        try:
            cvss = AffectCVSS.objects.get(affect=affect, issuer=issuer, version=version)
            for attr, value in extra_fields.items():
                setattr(cvss, attr, value)
            return cvss

        except ObjectDoesNotExist:
            return AffectCVSS(
                affect=affect, issuer=issuer, version=version, **extra_fields
            )


@track_flaw_changes(
    parent="affect.flaw",
    exclude=(
        "acl_read",
        "acl_write",
        "embargoed",
        "created_dt",
        "updated_dt",
        "last_validated_dt",
    ),
)
@pghistory.track(
    pghistory.InsertEvent(),
    pghistory.UpdateEvent(),
    pghistory.DeleteEvent(),
    model_name="AffectCVSSAudit",
)
class AffectCVSS(CVSS):
    affect = models.ForeignKey(
        Affect, on_delete=models.CASCADE, blank=True, related_name="cvss_scores"
    )

    objects = AffectCVSSManager.from_queryset(CustomQuerySetUpdatedDt)()

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["affect", "version", "issuer"], name="unique CVSS of an Affect"
            ),
        ]
        indexes = TrackingMixin.Meta.indexes + [
            GinIndex(fields=["acl_read"]),
        ]

    def bzsync(self, *args, **kwargs):
        """
        Bugzilla sync of the AffectCVSS instance
        """
        self.save()
        # AffectCVSS needs to be synced through affect
        self.affect.save(*args, **kwargs)

    def sync_to_trackers(self, jira_token, jira_email):
        """Sync this CVSS in the related Jira tracker."""
        from osidb.models.tracker import Tracker

        if self.affect.is_community:
            return

        tracker = self.affect.tracker
        if (
            tracker
            and not tracker.is_closed
            and tracker.type == Tracker.TrackerType.JIRA
        ):
            # default save already sync with Jira when needed
            tracker.save(jira_token=jira_token, jira_email=jira_email)


AFFECTEDNESS_VALID_RESOLUTIONS = {
    Affect.AffectAffectedness.NEW: [
        Affect.AffectResolution.NOVALUE,
        Affect.AffectResolution.DEFER,
        Affect.AffectResolution.WONTFIX,
        Affect.AffectResolution.OOSS,
    ],
    Affect.AffectAffectedness.AFFECTED: [
        Affect.AffectResolution.DELEGATED,
        Affect.AffectResolution.DEFER,
        Affect.AffectResolution.WONTFIX,
        Affect.AffectResolution.OOSS,
    ],
    Affect.AffectAffectedness.NOTAFFECTED: [
        Affect.AffectResolution.NOVALUE,
    ],
    Affect.AffectAffectedness.NOVALUE: [],
}

# Historical affectedness/resolution combinations that were valid in the past
AFFECTEDNESS_HISTORICAL_VALID_RESOLUTIONS = {
    Affect.AffectAffectedness.NEW: [],
    Affect.AffectAffectedness.AFFECTED: [
        Affect.AffectResolution.FIX,
        Affect.AffectResolution.WONTREPORT,
    ],
    Affect.AffectAffectedness.NOTAFFECTED: [],
    Affect.AffectAffectedness.NOVALUE: [
        Affect.AffectResolution.DEFER,
        Affect.AffectResolution.WONTFIX,
    ],
}
