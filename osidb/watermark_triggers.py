"""Statement-level maintenance of the Flaw change projection.

Only these trigger entry points are privileged: there is deliberately no callable
function accepting arbitrary Flaw IDs. SQL is compiled into pgtrigger migrations.
"""

# SQL is composed from fixed templates and Django metadata, never request values.

import pgtrigger
from pgtrigger import compiler
from psycopg import sql


class WatermarkTriggerSqlV1(compiler.UpsertTriggerSql):
    """Versioned migration SQL: keep this template stable for historical replay."""

    def get_template(self):
        template = super().get_template()
        marker = "$$ LANGUAGE plpgsql;\n\n            DROP TRIGGER"
        if template.count(marker) != 1:
            raise RuntimeError(
                "Unsupported pgtrigger template: cannot apply watermark security hardening"
            )
        return template.replace(
            marker,
            """$$ LANGUAGE plpgsql SECURITY DEFINER
                SET search_path = pg_catalog, osidb_admin, public, pg_temp;
            ALTER FUNCTION {pgid}() OWNER TO CURRENT_USER;
            REVOKE ALL ON FUNCTION {pgid}() FROM PUBLIC;

            DROP TRIGGER""",
        )


class WatermarkTrigger(pgtrigger.Trigger):
    def __init__(self, *, parent="flaw", exclude=(), **kwargs):
        self.parent = parent
        self.exclude = tuple(exclude)
        super().__init__(**kwargs)

    def get_func(self, model):
        # Decorators run before reverse relations (and sometimes their target
        # models) exist. pgtrigger compiles only after the app registry is ready.
        function = sql.SQL("""
            WITH changed AS ({changed_rows}),
            parents AS (SELECT DISTINCT flaw_id FROM ({parent_query}) candidates)
            INSERT INTO osidb_flawchangeevent (flaw_id, cve_id, updated_dt)
            SELECT f.uuid, f.cve_id, statement_timestamp()
            FROM osidb_flaw f JOIN parents p ON p.flaw_id = f.uuid
            ORDER BY f.uuid;
            RETURN NULL;
        """).format(
            changed_rows=_changed_rows(
                model, self.operation, tracked_fields(model, exclude=self.exclude)
            ),
            parent_query=_parent_query(model, self.parent, "changed"),
        )
        # pgtrigger freezes a string body into migrations. psycopg 3 renders
        # these identifier-only fragments without a database connection.
        return function.as_string()

    def compile(self, model):
        compiled = super().compile(model)
        return compiler.Trigger(
            name=self.name,
            sql=WatermarkTriggerSqlV1(**compiled.sql.kwargs),
        )


def tracked_fields(model, *, exclude=()):
    """Columns physically present on this table, including subclass-only fields."""
    return sorted(
        (f for f in model._meta.local_concrete_fields if f.name not in exclude),
        key=lambda f: f.column,
    )


def _changed_rows(model, operation, fields):
    if operation == pgtrigger.Insert:
        return sql.SQL("SELECT n.* FROM watermark_new n")
    if operation == pgtrigger.Delete:
        return sql.SQL("SELECT o.* FROM watermark_old o")
    pk = model._meta.pk.column
    old_pk = sql.Identifier("o", pk)
    new_pk = sql.Identifier("n", pk)
    comparisons = [
        sql.SQL("{old} IS DISTINCT FROM {new}").format(
            old=sql.Identifier("o", field.column),
            new=sql.Identifier("n", field.column),
        )
        for field in sorted(fields, key=lambda field: field.column)
    ]
    changed = sql.SQL(" OR ").join(comparisons) if comparisons else sql.SQL("FALSE")
    # FULL JOIN also handles raw PK changes; normally IDs are immutable. Preserve
    # both sides of reassignment, not just the child's current parent.
    predicate = sql.SQL("{old_pk} IS NULL OR {new_pk} IS NULL OR ({changed})").format(
        old_pk=old_pk, new_pk=new_pk, changed=changed
    )
    return sql.SQL("""
        SELECT o.* FROM watermark_old o
        FULL JOIN watermark_new n ON {old_pk} = {new_pk}
        WHERE {old_pk} IS NOT NULL AND ({predicate})
        UNION ALL
        SELECT n.* FROM watermark_old o
        FULL JOIN watermark_new n ON {old_pk} = {new_pk}
        WHERE {new_pk} IS NOT NULL AND ({predicate})
    """).format(old_pk=old_pk, new_pk=new_pk, predicate=predicate)


def _parent_query(model, path, source):
    """Walk only the declared Django relation path, rooted in transition rows.

    PathInfo supplies oriented forward/reverse joins and inherited field owner
    joins. The final Flaw join is omitted: its FK value is sufficient, and the
    writer independently restricts candidates to live Flaws. Never re-query the
    source table: that would lose deleted rows and old FK assignments.
    """
    if path == "self":
        if model._meta.label_lower != "osidb.flaw":
            raise ValueError("parent='self' requires Flaw")
        return sql.SQL("SELECT {column} AS flaw_id FROM {source} c").format(
            column=sql.Identifier("c", model._meta.pk.column),
            source=sql.Identifier(source),
        )
    opts = model._meta
    steps = []
    for name in path.split("."):
        field = opts.get_field(name)
        steps.extend(opts.get_path_to_parent(field.model))
        if not field.is_relation:
            raise ValueError(f"Parent path {path!r} must contain model relations")
        steps.extend(field.path_infos)
        opts = field.path_infos[-1].to_opts
    if opts.label_lower != "osidb.flaw":
        raise ValueError(f"Parent path {path!r} must end at Flaw")
    joins = []
    alias = "c"
    for index, step in enumerate(steps):
        pairs = step.join_field.get_joining_fields()
        if index == len(steps) - 1:
            if len(pairs) != 1 or pairs[0][1] is not opts.pk:
                raise ValueError("Parent path must reference the Flaw primary key")
            column = sql.Identifier(alias, pairs[0][0].column)
            break
        target = f"p{index}"
        condition = sql.SQL(" AND ").join(
            sql.SQL("{local} = {remote}").format(
                local=sql.Identifier(alias, local.column),
                remote=sql.Identifier(target, remote.column),
            )
            for local, remote in pairs
        )
        joins.append(
            sql.SQL("JOIN {table} AS {alias} ON {condition}").format(
                table=sql.Identifier(step.to_opts.db_table),
                alias=sql.Identifier(target),
                condition=condition,
            )
        )
        alias = target
    return sql.SQL("SELECT {column} AS flaw_id FROM {source} c {joins}").format(
        column=column,
        source=sql.Identifier(source),
        joins=sql.SQL(" ").join(joins),
    )


def register_watermark_triggers(model, *, parent="flaw", exclude=()):
    """Register independent INSERT/UPDATE/DELETE transition-table triggers.

    Relation paths are stored here, not resolved until compilation.
    """
    for operation in (pgtrigger.Insert, pgtrigger.Update, pgtrigger.Delete):
        suffix = str(operation).lower()
        # Reapplying the decorator must not register a second object for the URI.
        if any(
            registered_model is model and trigger.name == f"watermark_{suffix}"
            for registered_model, trigger in pgtrigger.registered()
        ):
            continue
        WatermarkTrigger(
            parent=parent,
            exclude=exclude,
            name=f"watermark_{suffix}",
            when=pgtrigger.After,
            level=pgtrigger.Statement,
            operation=operation,
            referencing=pgtrigger.Referencing(
                old="watermark_old" if operation != pgtrigger.Insert else None,
                new="watermark_new" if operation != pgtrigger.Delete else None,
            ),
        ).register(model)


def track_flaw_changes(*, parent="flaw", exclude=()):
    """Opt a concrete source table into statement-level Flaw change tracking.

    New business fields participate by default, including generated visibility.
    Each multi-table child opts in separately because it owns a separate table.
    ``exclude`` explicitly lists bookkeeping fields beside each concrete model.
    ``parent`` is a dotted model relation path (default: direct/inherited flaw),
    or ``self`` on Flaw. All paths resolve lazily after Django's app registry
    is ready. Affect association changes notify only their own old/new Flaws;
    actual Tracker field changes notify all currently associated Flaws.
    """

    def decorate(model):
        register_watermark_triggers(model, parent=parent, exclude=exclude)
        return model

    return decorate
