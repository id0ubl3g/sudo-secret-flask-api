from config.input_config import ENV_FILE_SUGGESTED_ENVIRONMENTS

from src.services.errors import ServiceError
from src.utils.system_utils import is_valid_uuid

from cryptography.fernet import InvalidToken
from psycopg import errors, sql
import logging
import re

logger = logging.getLogger("sudo_secret.envs")

ENV_LINE_PATTERN = re.compile(r'^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$')

ENV_COLUMNS = """
    e.id, e.project, e.environment, e.variables, e.created_at, e.updated_at,
    e.created_by, creator.name AS created_by_name,
    e.updated_by, updater.name AS updated_by_name,
    e.content_updated_at, e.content_updated_by, content_updater.name AS content_updated_by_name
"""

ENV_FROM = """
    FROM env_files e
    LEFT JOIN users creator ON creator.id = e.created_by
    LEFT JOIN users updater ON updater.id = e.updated_by
    LEFT JOIN users content_updater ON content_updater.id = e.content_updated_by
"""

CHANGE_ACTIONS = ["env.create", "env.update", "env.delete"]

READ_ACTIONS = {"env.view", "env.copy", "env.download"}

PREVIOUS_READ_ACTIONS = {"env.view_previous", "env.copy_previous"}

TEXT_FIELDS = ("project", "environment")

def parse_env(content: str) -> dict:
    variables = {}
    lines = content.split("\n")
    index = 0

    while index < len(lines):
        match = ENV_LINE_PATTERN.match(lines[index])
        index += 1

        if not match:
            continue

        key, value = match.group(1), match.group(2).strip()

        if value[:1] in ('"', "'") and (len(value) == 1 or not value.endswith(value[0])):
            quote = value[0]
            parts = [value]

            while index < len(lines):
                parts.append(lines[index])
                index += 1

                if lines[index - 1].rstrip().endswith(quote):
                    break

            value = "\n".join(parts)

        variables[key] = value

    return variables

class EnvService:
    def __init__(self, database, cipher, audit_service) -> None:
        self.database = database
        self.cipher = cipher
        self.audit_service = audit_service

    def _encrypt(self, content: str) -> str:
        return self.cipher.encrypt(content.encode()).decode()

    def _decrypt(self, ciphertext: str) -> str:
        try:
            return self.cipher.decrypt(ciphertext.encode()).decode()

        except InvalidToken:
            logger.error("env_decryption_failed")
            raise ServiceError("Env file could not be decrypted", 500)

    @staticmethod
    def _normalize_content(content: str) -> str:
        content = content.replace("\r\n", "\n").replace("\r", "\n")
        return content if content.endswith("\n") else f"{content}\n"

    @staticmethod
    def _variables(content: str) -> dict:
        variables = parse_env(content)

        if not variables:
            raise ServiceError("The .env must define at least one variable in the KEY=value format", 400)

        return variables

    @staticmethod
    def _clean(field: str, value):
        if value is None:
            return None

        value = value.strip()
        return value.lower() if field == "environment" else value

    @staticmethod
    def _canonical_project(connection, organization_id, value: str) -> str:
        existing = connection.execute(
            """
            SELECT project FROM env_files
            WHERE organization_id = %s AND deleted_at IS NULL AND lower(project) = lower(%s)
            ORDER BY created_at
            LIMIT 1
            """,
            (organization_id, value)
        ).fetchone()

        return existing["project"] if existing else value

    @staticmethod
    def _ensure_unique(connection, organization_id, project: str, environment: str, exclude_id=None) -> None:
        duplicate = connection.execute(
            """
            SELECT id FROM env_files
            WHERE organization_id = %s AND deleted_at IS NULL AND lower(project) = lower(%s) AND lower(environment) = lower(%s)
            AND (%s::uuid IS NULL OR id <> %s::uuid)
            """,
            (organization_id, project, environment, exclude_id, exclude_id)
        ).fetchone()

        if duplicate:
            raise ServiceError(f"{project} already has a .env for {environment}", 409)

    @staticmethod
    def _diff(previous: dict, current: dict) -> dict:
        return {
            "added": [key for key in current if key not in previous],
            "removed": [key for key in previous if key not in current],
            "changed": [key for key in current if key in previous and previous[key] != current[key]]
        }

    def options(self, organization_id) -> dict:
        projects = self.database.fetch_all(
            """
            SELECT min(project) AS value, count(*) AS count FROM env_files
            WHERE organization_id = %s AND deleted_at IS NULL
            GROUP BY lower(project)
            ORDER BY lower(min(project))
            """,
            (organization_id,)
        )

        environments = self.database.fetch_all(
            """
            SELECT environment AS value, count(*) AS count FROM env_files
            WHERE organization_id = %s AND deleted_at IS NULL
            GROUP BY environment
            """,
            (organization_id,)
        )

        known = {row["value"]: row for row in environments}

        for environment in ENV_FILE_SUGGESTED_ENVIRONMENTS:
            known.setdefault(environment, {"value": environment, "count": 0})

        return {
            "project": projects,
            "environment": sorted(known.values(), key=lambda row: (-row["count"], row["value"]))
        }

    def list(self, organization_id, search: str | None = None) -> list[dict]:
        conditions = ["e.organization_id = %s", "e.deleted_at IS NULL"]
        params = [organization_id]

        if search:
            conditions.append("(e.project ILIKE %s OR e.environment ILIKE %s OR array_to_string(e.variables, ' ') ILIKE %s)")
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern])

        return self.database.fetch_all(
            f"SELECT {ENV_COLUMNS} {ENV_FROM} WHERE {' AND '.join(conditions)} ORDER BY lower(e.project), e.environment",
            params
        )

    def get(self, organization_id, env_file_id) -> dict:
        if not is_valid_uuid(env_file_id):
            raise ServiceError("Env file not found", 404)

        env_file = self.database.fetch_one(
            f"SELECT {ENV_COLUMNS} {ENV_FROM} WHERE e.id = %s AND e.organization_id = %s AND e.deleted_at IS NULL",
            (env_file_id, organization_id)
        )

        if not env_file:
            raise ServiceError("Env file not found", 404)

        return env_file

    def create(self, actor: dict, data: dict) -> dict:
        content = self._normalize_content(data["content"])
        variables = self._variables(content)

        try:
            with self.database.transaction() as connection:
                project = self._canonical_project(connection, actor["organization_id"], self._clean("project", data["project"]))
                environment = self._clean("environment", data["environment"])

                self._ensure_unique(connection, actor["organization_id"], project, environment)

                created = connection.execute(
                    """
                    INSERT INTO env_files (organization_id, project, environment, variables, content_ciphertext, content_updated_by, created_by, updated_by)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (
                        actor["organization_id"],
                        project,
                        environment,
                        list(variables),
                        self._encrypt(content),
                        actor["id"],
                        actor["id"],
                        actor["id"]
                    )
                ).fetchone()

                self.audit_service.log(
                    "env.create",
                    organization_id=actor["organization_id"],
                    user_id=actor["id"],
                    env_file_id=created["id"],
                    changed_fields=["project", "environment", "content"],
                    metadata={"values": {"project": project, "environment": environment}, "variables": {"added": list(variables)}},
                    connection=connection
                )

        except errors.UniqueViolation:
            raise ServiceError("This project already has a .env for this environment", 409)

        return self.get(actor["organization_id"], created["id"])

    def update(self, actor: dict, env_file_id, data: dict) -> dict:
        if not is_valid_uuid(env_file_id):
            raise ServiceError("Env file not found", 404)

        try:
            with self.database.transaction() as connection:
                current = connection.execute(
                    """
                    SELECT id, project, environment, variables, content_ciphertext, content_updated_by, content_updated_at FROM env_files
                    WHERE id = %s AND organization_id = %s AND deleted_at IS NULL
                    FOR UPDATE
                    """,
                    (env_file_id, actor["organization_id"])
                ).fetchone()

                if not current:
                    raise ServiceError("Env file not found", 404)

                changes = {}
                changed_fields = []
                metadata = {}

                for field in TEXT_FIELDS:
                    if field in data:
                        value = self._clean(field, data[field])

                        if field == "project":
                            value = self._canonical_project(connection, actor["organization_id"], value)

                        if value != current[field]:
                            changes[field] = value
                            changed_fields.append(field)
                            metadata.setdefault("changes", {})[field] = {"from": current[field], "to": value}

                if "project" in changes or "environment" in changes:
                    self._ensure_unique(
                        connection,
                        actor["organization_id"],
                        changes.get("project", current["project"]),
                        changes.get("environment", current["environment"]),
                        current["id"]
                    )

                if "content" in data:
                    content = self._normalize_content(data["content"])
                    previous_content = self._decrypt(current["content_ciphertext"])

                    if content != previous_content:
                        variables = self._variables(content)
                        changes["variables"] = list(variables)
                        changes["content_ciphertext"] = self._encrypt(content)
                        changes["content_updated_by"] = actor["id"]
                        changed_fields.append("content")
                        metadata["variables"] = self._diff(parse_env(previous_content), variables)

                        version = connection.execute(
                            """
                            INSERT INTO env_file_versions (env_file_id, organization_id, content_ciphertext, variables, set_by, set_at, replaced_by)
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            RETURNING id
                            """,
                            (current["id"], actor["organization_id"], current["content_ciphertext"], current["variables"], current["content_updated_by"], current["content_updated_at"], actor["id"])
                        ).fetchone()

                        metadata["previous_version_id"] = str(version["id"])

                if changes:
                    assignments = sql.SQL(", ").join(
                        sql.SQL("{} = {}").format(sql.Identifier(field), sql.Placeholder(field)) for field in changes
                    )

                    content_timestamp = sql.SQL(", content_updated_at = now()") if "content_ciphertext" in changes else sql.SQL("")

                    connection.execute(
                        sql.SQL("UPDATE env_files SET {}{}, updated_by = %(actor_id)s, updated_at = now() WHERE id = %(env_file_id)s").format(assignments, content_timestamp),
                        {**changes, "actor_id": actor["id"], "env_file_id": current["id"]}
                    )

                    self.audit_service.log(
                        "env.update",
                        organization_id=actor["organization_id"],
                        user_id=actor["id"],
                        env_file_id=current["id"],
                        changed_fields=changed_fields,
                        metadata=metadata,
                        connection=connection
                    )

        except errors.UniqueViolation:
            raise ServiceError("This project already has a .env for this environment", 409)

        return self.get(actor["organization_id"], env_file_id)

    def delete(self, actor: dict, env_file_id) -> None:
        if not is_valid_uuid(env_file_id):
            raise ServiceError("Env file not found", 404)

        with self.database.transaction() as connection:
            deleted = connection.execute(
                """
                UPDATE env_files
                SET deleted_at = now(), deleted_by = %s, updated_by = %s, updated_at = now()
                WHERE id = %s AND organization_id = %s AND deleted_at IS NULL
                RETURNING id
                """,
                (actor["id"], actor["id"], env_file_id, actor["organization_id"])
            ).fetchone()

            if not deleted:
                raise ServiceError("Env file not found", 404)

            self.audit_service.log(
                "env.delete",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                env_file_id=deleted["id"],
                changed_fields=["deleted_at"],
                connection=connection
            )

    def read_content(self, actor: dict, env_file_id, action: str) -> str:
        if action not in READ_ACTIONS or not is_valid_uuid(env_file_id):
            raise ServiceError("Env file not found", 404)

        with self.database.transaction() as connection:
            env_file = connection.execute(
                "SELECT id, content_ciphertext FROM env_files WHERE id = %s AND organization_id = %s AND deleted_at IS NULL",
                (env_file_id, actor["organization_id"])
            ).fetchone()

            if not env_file:
                raise ServiceError("Env file not found", 404)

            content = self._decrypt(env_file["content_ciphertext"])

            self.audit_service.log(
                action,
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                env_file_id=env_file["id"],
                connection=connection
            )

        return content

    def activity(self, organization_id, env_file_id, limit: int) -> "list[dict]":
        self.get(organization_id, env_file_id)

        return self.database.fetch_all(
            """
            SELECT a.action, a.changed_fields, a.created_at, u.name AS user_name, u.email AS user_email,
                   v.id AS previous_version_id, v.set_at AS previous_set_at, setter.name AS previous_set_by_name,
                   initial.id AS initial_version_id,
                   a.metadata->'changes' AS field_changes,
                   a.metadata->'values' AS initial_values,
                   a.metadata->'variables' AS variables
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.user_id
            LEFT JOIN env_file_versions v
                ON v.id::text = a.metadata->>'previous_version_id' AND v.env_file_id = a.env_file_id
            LEFT JOIN users setter ON setter.id = v.set_by
            LEFT JOIN LATERAL (
                SELECT first_version.id FROM env_file_versions first_version
                WHERE first_version.env_file_id = a.env_file_id AND a.action = 'env.create'
                ORDER BY first_version.set_at ASC, first_version.replaced_at ASC
                LIMIT 1
            ) initial ON TRUE
            WHERE a.organization_id = %s AND a.env_file_id = %s AND a.action = ANY(%s)
            ORDER BY a.id DESC
            LIMIT %s
            """,
            (organization_id, env_file_id, CHANGE_ACTIONS, limit)
        )

    def read_previous_content(self, actor: dict, env_file_id, version_id, action: str) -> str:
        if action not in PREVIOUS_READ_ACTIONS or not is_valid_uuid(env_file_id) or not is_valid_uuid(version_id):
            raise ServiceError("Previous version not found", 404)

        with self.database.transaction() as connection:
            version = connection.execute(
                """
                SELECT v.id, v.content_ciphertext FROM env_file_versions v
                JOIN env_files e ON e.id = v.env_file_id
                WHERE v.id = %s AND v.env_file_id = %s AND v.organization_id = %s AND e.deleted_at IS NULL
                """,
                (version_id, env_file_id, actor["organization_id"])
            ).fetchone()

            if not version:
                raise ServiceError("Previous version not found", 404)

            content = self._decrypt(version["content_ciphertext"])

            self.audit_service.log(
                action,
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                env_file_id=env_file_id,
                metadata={"version_id": str(version["id"])},
                connection=connection
            )

        return content
