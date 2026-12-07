from config.audit_config import *

from src.services.errors import ServiceError
from src.utils.system_utils import is_valid_uuid

from datetime import date, datetime, timedelta, timezone
from zoneinfo import ZoneInfo
import csv
import io

VIEW_ACTIONS = list(AUDIT_ACTION_GROUPS["view"])
COPY_ACTIONS = list(AUDIT_ACTION_GROUPS["copy"])
DELETE_ACTIONS = list(AUDIT_ACTION_GROUPS["delete"])
CHANGE_ACTIONS = list(AUDIT_ACTION_GROUPS["change"])
LOGIN_ACTIONS = ["auth.login"]
FAILED_LOGIN_ACTIONS = list(AUDIT_ACTION_GROUPS["login_failed"])
ACCESS_ACTIONS = VIEW_ACTIONS + COPY_ACTIONS
CREDENTIAL_ACTIONS = [action for group in AUDIT_CREDENTIAL_GROUPS.values() for action in group]
ALL_ACTIONS = [action for group in AUDIT_ACTION_GROUPS.values() for action in group]

COUNTERS = """
    count(*) FILTER (WHERE a.action = ANY(%(view)s)) AS views,
    count(*) FILTER (WHERE a.action = ANY(%(copy)s)) AS copies,
    count(*) FILTER (WHERE a.action = ANY(%(delete)s)) AS deletes,
    count(*) FILTER (WHERE a.action = ANY(%(change)s)) AS changes
"""

ACCOUNT_COUNTERS = """
    count(*) FILTER (WHERE a.action = ANY(%(login)s)) AS logins,
    count(*) FILTER (WHERE a.action = ANY(%(failed_login)s)) AS failed_logins
"""

SCOPE = """
    a.organization_id = %(organization_id)s
    AND a.created_at >= %(since)s
    AND a.created_at < %(until)s
    AND a.action = ANY(%(tracked)s)
"""

EVENT_COLUMNS = """
    a.id, a.action, a.created_at, a.ip_address, a.user_agent, a.changed_fields,
    a.metadata - %(hidden_metadata)s::text[] AS metadata,
    u.id AS user_id, u.name AS user_name, u.email AS user_email, u.picture_url AS user_picture_url,
    target.id AS target_user_id, target.name AS target_user_name,
    c.id AS credential_id, c.company, c.service, c.deleted_at IS NOT NULL AS credential_deleted,
    e.id AS env_file_id, e.project, e.environment, e.deleted_at IS NOT NULL AS env_file_deleted
"""

EVENT_FROM = """
    FROM audit_logs a
    LEFT JOIN users u ON u.id = a.user_id
    LEFT JOIN users target ON target.id = a.target_user_id
    LEFT JOIN credentials c ON c.id = a.credential_id
    LEFT JOIN env_files e ON e.id = a.env_file_id
"""

class MetricsService:
    def __init__(self, database, audit_service=None) -> None:
        self.database = database
        self.audit_service = audit_service
        self.zone = ZoneInfo(AUDIT_TIMEZONE)

    @staticmethod
    def parse_days(value) -> int:
        if value in (None, ""):
            return AUDIT_DEFAULT_DAYS

        try:
            days = int(value)

        except (TypeError, ValueError):
            raise ServiceError("Days must be a number", 400)

        if days < 1 or days > AUDIT_MAX_DAYS:
            raise ServiceError(f"Days must be between 1 and {AUDIT_MAX_DAYS}", 400)

        return days

    @staticmethod
    def _parse_date(value, label: str) -> date | None:
        if not value:
            return None

        try:
            return date.fromisoformat(value)

        except ValueError:
            raise ServiceError(f"{label} must be a date in the YYYY-MM-DD format", 400)

    def period(self, days=None, start=None, end=None) -> dict:
        today = datetime.now(self.zone).date()
        oldest = today - timedelta(days=AUDIT_MAX_DAYS - 1)
        last_day = self._parse_date(end, "End date") or today
        first_day = self._parse_date(start, "Start date") or last_day - timedelta(days=self.parse_days(days) - 1)

        if first_day > last_day:
            raise ServiceError("Start date must be before end date", 400)

        if first_day < oldest or last_day > today:
            raise ServiceError(f"Dates must be within the last {AUDIT_MAX_DAYS} days", 400)

        return {
            "from": first_day,
            "to": last_day,
            "days": (last_day - first_day).days + 1,
            "since": datetime.combine(first_day, datetime.min.time(), self.zone).astimezone(timezone.utc),
            "until": datetime.combine(last_day + timedelta(days=1), datetime.min.time(), self.zone).astimezone(timezone.utc)
        }

    @staticmethod
    def _public_period(period: dict) -> dict:
        return {"days": period["days"], "from": period["from"], "to": period["to"], "timezone": AUDIT_TIMEZONE}

    def _params(self, organization_id, period: dict, tracked=None) -> dict:
        return {
            "organization_id": organization_id,
            "since": period["since"],
            "until": period["until"],
            "tracked": tracked or CREDENTIAL_ACTIONS,
            "access": ACCESS_ACTIONS,
            "view": VIEW_ACTIONS,
            "copy": COPY_ACTIONS,
            "delete": DELETE_ACTIONS,
            "change": CHANGE_ACTIONS,
            "login": LOGIN_ACTIONS,
            "failed_login": FAILED_LOGIN_ACTIONS,
            "zone": AUDIT_TIMEZONE,
            "limit": AUDIT_RANKING_LIMIT,
            "device_limit": AUDIT_DEVICE_LIMIT,
            "hidden_metadata": list(AUDIT_HIDDEN_METADATA)
        }

    @staticmethod
    def _fill_hours(rows: list[dict], fields: tuple) -> list[dict]:
        index = {row["hour"]: row for row in rows}
        return [{"hour": hour, **{field: index[hour][field] if hour in index else 0 for field in fields}} for hour in range(24)]

    def summary(self, organization_id, period: dict) -> dict:
        params = self._params(organization_id, period)

        totals = self.database.fetch_one(
            f"""
            SELECT {COUNTERS},
                   count(DISTINCT a.user_id) FILTER (WHERE a.action = ANY(%(access)s)) AS active_users,
                   count(DISTINCT a.credential_id) FILTER (WHERE a.action = ANY(%(access)s)) AS accessed_credentials
            FROM audit_logs a
            WHERE {SCOPE}
            """,
            params
        )

        by_user = self.database.fetch_all(
            f"""
            SELECT u.id AS user_id, u.name, u.email, u.picture_url, u.status, {COUNTERS},
                   count(DISTINCT a.credential_id) FILTER (WHERE a.action = ANY(%(access)s)) AS credentials,
                   max(a.created_at) AS last_at
            FROM audit_logs a
            JOIN users u ON u.id = a.user_id
            WHERE {SCOPE}
            GROUP BY u.id
            ORDER BY count(*) FILTER (WHERE a.action = ANY(%(access)s)) DESC, max(a.created_at) DESC
            """,
            params
        )

        by_credential = self.database.fetch_all(
            f"""
            SELECT c.id AS credential_id, c.company, c.service, c.deleted_at IS NOT NULL AS deleted, {COUNTERS},
                   count(DISTINCT a.user_id) AS users,
                   max(a.created_at) AS last_at
            FROM audit_logs a
            JOIN credentials c ON c.id = a.credential_id
            WHERE {SCOPE} AND a.action = ANY(%(access)s)
            GROUP BY c.id
            ORDER BY count(*) DESC, max(a.created_at) DESC
            LIMIT %(limit)s
            """,
            params
        )

        hours = self.database.fetch_all(
            f"""
            SELECT extract(hour FROM a.created_at AT TIME ZONE %(zone)s)::int AS hour,
                   count(*) FILTER (WHERE a.action = ANY(%(view)s)) AS views,
                   count(*) FILTER (WHERE a.action = ANY(%(copy)s)) AS copies
            FROM audit_logs a
            WHERE {SCOPE} AND a.action = ANY(%(access)s)
            GROUP BY 1
            """,
            params
        )

        daily = self.database.fetch_all(
            f"""
            SELECT (a.created_at AT TIME ZONE %(zone)s)::date AS day, {COUNTERS}
            FROM audit_logs a
            WHERE {SCOPE}
            GROUP BY 1
            """,
            params
        )

        empty = {"views": 0, "copies": 0, "deletes": 0, "changes": 0}
        day_index = {row["day"]: row for row in daily}
        days = [period["from"] + timedelta(days=offset) for offset in range(period["days"])]

        return {
            "period": self._public_period(period),
            "totals": totals,
            "by_user": by_user,
            "by_credential": by_credential,
            "by_hour": self._fill_hours(hours, ("views", "copies")),
            "by_day": [{"day": day, **{key: day_index.get(day, empty)[key] for key in empty}} for day in days]
        }

    def users(self, organization_id, period: dict) -> dict:
        params = self._params(organization_id, period, ALL_ACTIONS)

        rows = self.database.fetch_all(
            f"""
            SELECT u.id AS user_id, u.name, u.email, u.picture_url, u.role, u.status, u.last_login_at,
                   coalesce(stats.logins, 0) AS logins, coalesce(stats.failed_logins, 0) AS failed_logins,
                   coalesce(stats.views, 0) AS views, coalesce(stats.copies, 0) AS copies,
                   coalesce(stats.deletes, 0) AS deletes, coalesce(stats.changes, 0) AS changes,
                   stats.last_at
            FROM users u
            LEFT JOIN LATERAL (
                SELECT {ACCOUNT_COUNTERS}, {COUNTERS}, max(a.created_at) AS last_at
                FROM audit_logs a
                WHERE {SCOPE} AND a.user_id = u.id
            ) stats ON TRUE
            WHERE u.organization_id = %(organization_id)s
            ORDER BY stats.last_at DESC NULLS LAST, u.name
            """,
            params
        )

        return {"period": self._public_period(period), "data": rows}

    def user(self, organization_id, user_id, period: dict) -> dict:
        if not is_valid_uuid(user_id):
            raise ServiceError("User not found", 404)

        params = {**self._params(organization_id, period, ALL_ACTIONS), "user_id": user_id}

        profile = self.database.fetch_one(
            """
            SELECT id AS user_id, name, email, picture_url, role, status, created_at, last_login_at
            FROM users WHERE id = %(user_id)s AND organization_id = %(organization_id)s
            """,
            params
        )

        if not profile:
            raise ServiceError("User not found", 404)

        totals = self.database.fetch_one(
            f"""
            SELECT {ACCOUNT_COUNTERS}, {COUNTERS},
                   count(DISTINCT a.credential_id) FILTER (WHERE a.action = ANY(%(access)s)) AS credentials,
                   count(DISTINCT a.ip_address) FILTER (WHERE a.action = ANY(%(login)s)) AS ips,
                   min(a.created_at) FILTER (WHERE a.action = ANY(%(login)s)) AS first_login_at,
                   max(a.created_at) FILTER (WHERE a.action = ANY(%(login)s)) AS last_login_at,
                   max(a.created_at) AS last_at
            FROM audit_logs a
            WHERE {SCOPE} AND a.user_id = %(user_id)s
            """,
            params
        )

        devices = self.database.fetch_all(
            f"""
            SELECT a.ip_address, a.user_agent, count(*) AS events,
                   count(*) FILTER (WHERE a.action = ANY(%(login)s)) AS logins,
                   min(a.created_at) AS first_at, max(a.created_at) AS last_at
            FROM audit_logs a
            WHERE {SCOPE} AND a.user_id = %(user_id)s AND a.ip_address IS NOT NULL
            GROUP BY a.ip_address, a.user_agent
            ORDER BY max(a.created_at) DESC
            LIMIT %(device_limit)s
            """,
            params
        )

        hours = self.database.fetch_all(
            f"""
            SELECT extract(hour FROM a.created_at AT TIME ZONE %(zone)s)::int AS hour,
                   count(*) FILTER (WHERE a.action = ANY(%(login)s)) AS logins,
                   count(*) FILTER (WHERE a.action = ANY(%(access)s)) AS accesses
            FROM audit_logs a
            WHERE {SCOPE} AND a.user_id = %(user_id)s
            GROUP BY 1
            """,
            params
        )

        credentials = self.database.fetch_all(
            f"""
            SELECT c.id AS credential_id, c.company, c.service, c.deleted_at IS NOT NULL AS deleted,
                   count(*) FILTER (WHERE a.action = ANY(%(view)s)) AS views,
                   count(*) FILTER (WHERE a.action = ANY(%(copy)s)) AS copies,
                   max(a.created_at) AS last_at
            FROM audit_logs a
            JOIN credentials c ON c.id = a.credential_id
            WHERE {SCOPE} AND a.user_id = %(user_id)s AND a.action = ANY(%(access)s)
            GROUP BY c.id
            ORDER BY count(*) DESC, max(a.created_at) DESC
            LIMIT %(limit)s
            """,
            params
        )

        return {
            "period": self._public_period(period),
            "profile": profile,
            "totals": totals,
            "devices": devices,
            "by_hour": self._fill_hours(hours, ("logins", "accesses")),
            "credentials": credentials
        }

    def _event_query(self, organization_id, period: dict, scope: str | None, action: str | None,
                     user_id: str | None, credential_id: str | None) -> tuple[list[str], dict]:
        if scope not in (None, "credentials", "all"):
            raise ServiceError("Invalid scope", 400)

        params = self._params(organization_id, period, ALL_ACTIONS if scope == "all" else CREDENTIAL_ACTIONS)
        conditions = [SCOPE]

        if action:
            if action not in AUDIT_ACTION_GROUPS or (scope != "all" and action not in AUDIT_CREDENTIAL_GROUPS):
                raise ServiceError("Invalid action filter", 400)

            conditions.append("a.action = ANY(%(actions)s)")
            params["actions"] = list(AUDIT_ACTION_GROUPS[action])

        for field, value in (("user_id", user_id), ("credential_id", credential_id)):
            if value and not is_valid_uuid(value):
                raise ServiceError(f"Invalid {field}", 400)

        if user_id:
            conditions.append("(a.user_id = %(user_id)s OR a.target_user_id = %(user_id)s)" if scope == "all" else "a.user_id = %(user_id)s")
            params["user_id"] = user_id

        if credential_id:
            conditions.append("a.credential_id = %(credential_id)s")
            params["credential_id"] = credential_id

        return conditions, params

    def events(self, organization_id, period: dict, scope: str | None, action: str | None, user_id: str | None,
               credential_id: str | None, before: str | None, limit: str | None) -> dict:
        conditions, params = self._event_query(organization_id, period, scope, action, user_id, credential_id)

        if before:
            if not before.isdigit():
                raise ServiceError("Invalid cursor", 400)

            conditions.append("a.id < %(before)s")
            params["before"] = int(before)

        try:
            page_size = int(limit) if limit else AUDIT_EVENTS_PAGE_SIZE

        except ValueError:
            raise ServiceError("Limit must be a number", 400)

        params["page_size"] = max(1, min(page_size, AUDIT_EVENTS_MAX_PAGE_SIZE)) + 1

        rows = self.database.fetch_all(
            f"SELECT {EVENT_COLUMNS} {EVENT_FROM} WHERE {' AND '.join(conditions)} ORDER BY a.id DESC LIMIT %(page_size)s",
            params
        )

        has_more = len(rows) == params["page_size"]
        rows = rows[:params["page_size"] - 1]

        return {
            "period": self._public_period(period),
            "data": rows,
            "next_before": rows[-1]["id"] if has_more and rows else None
        }

    def export_events(self, actor: dict, period: dict, scope: str | None, action: str | None,
                      user_id: str | None, credential_id: str | None) -> str:
        conditions, params = self._event_query(actor["organization_id"], period, scope, action, user_id, credential_id)
        params["export_limit"] = AUDIT_EXPORT_LIMIT

        rows = self.database.fetch_all(
            f"SELECT {EVENT_COLUMNS} {EVENT_FROM} WHERE {' AND '.join(conditions)} ORDER BY a.id DESC LIMIT %(export_limit)s",
            params
        )

        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(["data_hora", "acao", "usuario", "email", "alvo", "empresa", "servico", "projeto", "ambiente", "campos", "ip", "dispositivo"])

        for row in rows:
            writer.writerow([
                row["created_at"].astimezone(self.zone).strftime("%Y-%m-%d %H:%M:%S"),
                row["action"],
                row["user_name"] or "",
                row["user_email"] or "",
                row["target_user_name"] or "",
                row["company"] or "",
                row["service"] or "",
                row["project"] or "",
                row["environment"] or "",
                " ".join(row["changed_fields"] or []),
                row["ip_address"] or "",
                row["user_agent"] or ""
            ])

        if self.audit_service:
            self.audit_service.log(
                "audit.export",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                target_user_id=user_id,
                metadata={"rows": len(rows), "scope": scope or "credentials", "action": action, "credential_id": credential_id, "from": str(period["from"]), "to": str(period["to"])}
            )

        return "﻿" + buffer.getvalue()
