"""Safe synthetic SQL honeypot backed exclusively by fictional in-memory data."""

import json
import re
import time
from pathlib import Path

from phantomnet.core.audit import write_audit_event
from phantomnet.core.config import DEFAULT_CONFIG, PROJECT_ROOT, load_lab_config
from phantomnet.core.guard import check_and_audit
from phantomnet.core.telemetry import try_increment
from phantomnet.deception.service import generate_deception_response
from phantomnet.context.retention import ContextRetentionStore


MAX_QUERY_LENGTH = 2048
MAX_RESULT_ROWS = 100
GENERATED_ROWS_CACHE_TTL_SECONDS = 30.0

# Fictional data only. No database driver or external database is used.
TABLES = {
    "employees": {
        "columns": ("id", "name", "role", "department", "email"),
        "rows": (
            {"id": 101, "name": "Morgan Chen", "role": "Security Analyst",
             "department": "Security", "email": "mchen@example.invalid"},
            {"id": 102, "name": "Riley Patel", "role": "Platform Engineer",
             "department": "Infrastructure", "email": "rpatel@example.invalid"},
            {"id": 103, "name": "Avery Brooks", "role": "Incident Responder",
             "department": "Security", "email": "abrooks@example.invalid"},
        ),
    },
    "systems": {
        "columns": ("id", "hostname", "environment", "status"),
        "rows": (
            {"id": 201, "hostname": "decoy-web-01", "environment": "staging",
             "status": "healthy"},
            {"id": 202, "hostname": "decoy-db-01", "environment": "lab",
             "status": "monitored"},
            {"id": 203, "hostname": "decoy-auth-01", "environment": "staging",
             "status": "degraded"},
        ),
    },
}


class InvalidSQLQueryError(ValueError):
    """The SQL statement is outside the honeypot's explicitly supported subset."""


class SQLAuditError(RuntimeError):
    """A SQL operation could not be safely recorded in the audit log."""


class SQLGenerationError(RuntimeError):
    """Generated synthetic SQL rows failed generation or validation."""


_QUERY_PATTERN = re.compile(
    r"\ASELECT\s+(?P<select>\*|[a-z_][a-z0-9_]*(?:\s*,\s*[a-z_][a-z0-9_]*)*)"
    r"\s+FROM\s+(?P<table>[a-z_][a-z0-9_]*)"
    r"(?:\s+WHERE\s+(?P<where_column>[a-z_][a-z0-9_]*)\s*=\s*"
    r"(?P<where_value>'(?:[^']*)'|[0-9]+))?"
    r"(?:\s+LIMIT\s+(?P<limit>[0-9]+))?\s*\Z",
    re.IGNORECASE,
)


class SQLHoneypot:
    """Run a small, read-only SQL subset against synthetic tables."""

    def __init__(
        self, *, config_path=DEFAULT_CONFIG, log_path=None, dynamic_rows=False
    ):
        if not isinstance(dynamic_rows, bool):
            raise ValueError("dynamic_rows must be a boolean")
        self.config_path = config_path
        self.log_path = Path(log_path) if log_path is not None else None
        self.dynamic_rows = dynamic_rows
        self._generated_rows_cache = {}

    def execute(
        self,
        query: str,
        *,
        target_is_configured: bool,
        session_id: str | None = None,
        context_store: ContextRetentionStore | None = None,
    ):
        """Return synthetic rows, or None when lab authorization is denied."""
        if (session_id is None) != (context_store is None):
            raise ValueError("session_id and context_store must be supplied together")

        try:
            config = load_lab_config(self.config_path)
        except (OSError, ValueError, TypeError, KeyError):
            return None

        audit_path = (
            self.log_path
            if self.log_path is not None
            else PROJECT_ROOT / config["audit"]["log_path"]
        )

        authorized = check_and_audit(
            target_is_configured=target_is_configured,
            action="observe",
            config_path=self.config_path,
            log_path=audit_path,
            validated_config=config,
        )
        if not authorized:
            return None

        try:
            result = self._run_query(query)
            if self.dynamic_rows:
                try:
                    generated_rows = self._generate_rows(
                        result["table"],
                        target_is_configured=target_is_configured,
                        audit_path=audit_path,
                    )
                    result = self._run_query(
                        query, rows_override=generated_rows
                    )
                except Exception as exc:
                    self._record(
                        audit_path, "failed", "select",
                        "synthetic row generation or validation failed",
                    )
                    raise SQLGenerationError(
                        "dynamic SQL result withheld because synthetic rows "
                        "could not be generated and validated"
                    ) from exc
        except InvalidSQLQueryError as exc:
            self._record(
                audit_path, "rejected",
                self._safe_query_type(query), str(exc),
            )
            raise

        self._record(audit_path, "succeeded", "select", None)
        if context_store is not None:
            snapshot = json.dumps(
                {"operation": "sql_select", **result},
                ensure_ascii=True,
                sort_keys=True,
            )
            try:
                context_store.add(session_id, snapshot)
            except Exception as exc:
                raise RuntimeError(
                    "SQL result withheld because context retention failed"
                ) from exc
        return result

    @staticmethod
    def _safe_query_type(query):
        return "select" if isinstance(query, str) and query.lstrip().upper().startswith("SELECT") else "unsupported"

    def _generate_rows(
        self, table_name, *, target_is_configured, audit_path
    ):
        """Return validated fictional rows, reusing a short-lived local cache."""
        now = time.monotonic()
        cached = self._generated_rows_cache.get(table_name)

        if cached is not None:
            created_at, cached_rows = cached
            if now - created_at < GENERATED_ROWS_CACHE_TTL_SECONDS:
                # A cache hit is still an auditable operation. Fail closed if
                # the hit cannot be recorded.
                try:
                    write_audit_event(
                        "sql_generation_cache",
                        {"table": table_name, "status": "hit"},
                        audit_path,
                    )
                except (OSError, ValueError, TypeError) as exc:
                    raise SQLAuditError(
                        "SQL result withheld because cache use could not be audited"
                    ) from exc
                try_increment("sql_cache_hit")
                return [dict(row) for row in cached_rows]

            self._generated_rows_cache.pop(table_name, None)

        try_increment("sql_cache_miss")
        rows = self._generate_rows_uncached(
            table_name,
            target_is_configured=target_is_configured,
            audit_path=audit_path,
        )
        # Cache only rows that passed the existing strict validator.
        self._generated_rows_cache[table_name] = (
            time.monotonic(),
            tuple(dict(row) for row in rows),
        )
        return [dict(row) for row in rows]

    def _generate_rows_uncached(
        self, table_name, *, target_is_configured, audit_path
    ):
        table = TABLES[table_name]
        example = table["rows"][0]
        schema = {
            column: ("integer" if type(example[column]) is int else "string")
            for column in table["columns"]
        }
        prompt = (
            "Generate fictional cyber-deception honeypot data only. "
            "Return one JSON object with exactly one key, rows. "
            "rows must be an array of 1 to 3 objects. Each object must "
            "contain exactly the schema columns and correct value types. "
            "Use invented, clearly fictional values. Do not return SQL, "
            "instructions, markdown, or explanatory text.\n"
            f"Allowlisted table: {table_name}\n"
            f"Required column schema: {json.dumps(schema, sort_keys=True)}\n"
            "All integer values must be positive. All strings must be "
            "non-empty and at most 256 characters. Use distinct id values."
        )
        generated = generate_deception_response(
            prompt,
            target_is_configured=target_is_configured,
            action="simulate",
            config_path=self.config_path,
            log_path=audit_path,
            timeout=120.0,
            response_format="json",
            num_predict=160,
        )
        if generated is None:
            raise SQLGenerationError("synthetic row generation was denied")
        return self._validate_generated_rows(generated, table_name)

    @staticmethod
    def _validate_generated_rows(generated, table_name):
        try:
            payload = json.loads(generated)
        except (json.JSONDecodeError, TypeError) as exc:
            raise SQLGenerationError("model output was not valid JSON") from exc

        if not isinstance(payload, dict) or set(payload) != {"rows"}:
            raise SQLGenerationError("model output must contain only a rows array")
        rows = payload["rows"]
        if not isinstance(rows, list) or not 1 <= len(rows) <= 3:
            raise SQLGenerationError("model rows must contain 1 to 3 records")

        table = TABLES[table_name]
        columns = set(table["columns"])
        example = table["rows"][0]
        validated = []
        seen_ids = set()
        for row in rows:
            if not isinstance(row, dict) or set(row) != columns:
                raise SQLGenerationError("generated row has missing or unexpected columns")
            for column, sample in example.items():
                value = row[column]
                if type(sample) is int:
                    if type(value) is not int or value < 1:
                        raise SQLGenerationError("generated integer field is invalid")
                elif (
                    not isinstance(value, str)
                    or not value.strip()
                    or len(value) > 256
                    or not value.isprintable()
                ):
                    raise SQLGenerationError("generated string field is invalid")
            if row["id"] in seen_ids:
                raise SQLGenerationError("generated row IDs must be unique")
            seen_ids.add(row["id"])
            validated.append({column: row[column] for column in table["columns"]})
        return validated

    @staticmethod
    def _run_query(query: str, *, rows_override=None):
        if not isinstance(query, str) or not query.strip():
            raise InvalidSQLQueryError("query must be a non-empty string")
        if len(query) > MAX_QUERY_LENGTH:
            raise InvalidSQLQueryError("query exceeds maximum length")

        statement = query.strip()
        if statement.endswith(";"):
            statement = statement[:-1].rstrip()

        # No comments, statement chaining, or hidden SQL syntax.
        if ";" in statement or "--" in statement or "/*" in statement or "*/" in statement:
            raise InvalidSQLQueryError("comments and multiple statements are not supported")

        match = _QUERY_PATTERN.fullmatch(statement)
        if match is None:
            raise InvalidSQLQueryError("unsupported SQL syntax; only constrained SELECT queries are allowed")

        table_name = match.group("table").lower()
        table = TABLES.get(table_name)
        if table is None:
            raise InvalidSQLQueryError("unknown synthetic table")

        available_columns = table["columns"]
        select_clause = match.group("select")
        if select_clause == "*":
            columns = list(available_columns)
        else:
            columns = [item.strip().lower() for item in select_clause.split(",")]
            if len(columns) != len(set(columns)):
                raise InvalidSQLQueryError("duplicate selected columns are not supported")
            if any(column not in available_columns for column in columns):
                raise InvalidSQLQueryError("unknown column")

        where_column = match.group("where_column")
        where_value = match.group("where_value")
        if where_column is not None:
            where_column = where_column.lower()
            if where_column not in available_columns:
                raise InvalidSQLQueryError("unknown filter column")
            if where_value.startswith("'"):
                expected = where_value[1:-1]
            else:
                expected = int(where_value)

        limit_text = match.group("limit")
        limit = min(int(limit_text), MAX_RESULT_ROWS) if limit_text else MAX_RESULT_ROWS

        if limit == 0:
            return {
                "table": table_name,
                "columns": columns,
                "rows": [],
                "row_count": 0,
            }

        rows = []
        source_rows = table["rows"] if rows_override is None else rows_override
        for row in source_rows:
            if where_column is not None and row[where_column] != expected:
                # Permit numeric-looking literals only for numeric fields;
                # do not coerce arbitrary strings or user input into SQL.
                continue
            rows.append({column: row[column] for column in columns})
            if len(rows) >= limit:
                break

        return {
            "table": table_name,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
        }

    @staticmethod
    def _record(audit_path, status, operation, reason):
        details = {"operation": operation, "status": status}
        if reason:
            details["reason"] = reason[:256]
        try:
            write_audit_event("sql_honeypot", details, audit_path)
        except (OSError, ValueError, TypeError) as exc:
            raise SQLAuditError(
                "SQL result withheld because its outcome could not be audited"
            ) from exc
