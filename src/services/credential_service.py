from config.input_config import CREDENTIAL_TEXT_FIELDS

from src.services.errors import ServiceError
from src.utils.system_utils import is_valid_uuid

from cryptography.fernet import InvalidToken
from psycopg import sql
import logging

logger = logging.getLogger("sudo_secret.credentials")

CREDENTIAL_COLUMNS = """
    c.id, c.company, c.service, c.email, c.created_at, c.updated_at,
    c.created_by, creator.name AS created_by_name,
    c.updated_by, updater.name AS updated_by_name,
    c.secret_updated_at, c.secret_updated_by, secret_updater.name AS secret_updated_by_name
"""

CREDENTIAL_FROM = """
    FROM credentials c
    LEFT JOIN users creator ON creator.id = c.created_by
    LEFT JOIN users updater ON updater.id = c.updated_by
    LEFT JOIN users secret_updater ON secret_updater.id = c.secret_updated_by
"""

CHANGE_ACTIONS = ["credential.create", "credential.update", "credential.delete"]

READ_ACTIONS = {"credential.view", "credential.copy"}

PREVIOUS_READ_ACTIONS = {"credential.view_previous", "credential.copy_previous"}

CANONICAL_FIELDS = ("company", "service")

class CredentialService:
    def __init__(self, database, cipher, audit_service) -> None:
        self.database = database
        self.cipher = cipher
        self.audit_service = audit_service

    def _encrypt(self, secret: str) -> str:
        return self.cipher.encrypt(secret.encode()).decode()

    def _decrypt(self, ciphertext: str) -> str:
        try:
            return self.cipher.decrypt(ciphertext.encode()).decode()

        except InvalidToken:
            logger.error("credential_decryption_failed")
            raise ServiceError("Credential could not be decrypted", 500)

    @staticmethod
    def _clean(value):
        if value is None:
            return None

        value = value.strip()
        return value or None

    @staticmethod
    def _normalize(field: str, value):
        if field == "email" and value is not None:
            return value.lower()

        return value

    @staticmethod
    def _canonical(connection, organization_id, field: str, value):
        if value is None or field not in CANONICAL_FIELDS:
            return value

        existing = connection.execute(
            sql.SQL(
                """
                SELECT {field} AS value FROM credentials
                WHERE organization_id = %s AND deleted_at IS NULL AND lower({field}) = lower(%s)
                ORDER BY created_at
                LIMIT 1
                """
            ).format(field=sql.Identifier(field)),
            (organization_id, value)
        ).fetchone()

        return existing["value"] if existing else value

    def options(self, organization_id) -> dict:
        return {
            field: self.database.fetch_all(
                sql.SQL(
                    """
                    SELECT min({field}) AS value, count(*) AS count FROM credentials
                    WHERE organization_id = %s AND deleted_at IS NULL AND {field} IS NOT NULL
                    GROUP BY lower({field})
                    ORDER BY lower(min({field}))
                    """
                ).format(field=sql.Identifier(field)),
                (organization_id,)
            )
            for field in CANONICAL_FIELDS
        }

    def list(self, organization_id, search: str | None = None) -> list[dict]:
        conditions = ["c.organization_id = %s", "c.deleted_at IS NULL"]
        params = [organization_id]

        if search:
            conditions.append("(c.company ILIKE %s OR c.service ILIKE %s OR c.email ILIKE %s)")
            pattern = f"%{search}%"
            params.extend([pattern, pattern, pattern])

        return self.database.fetch_all(
            f"SELECT {CREDENTIAL_COLUMNS} {CREDENTIAL_FROM} WHERE {' AND '.join(conditions)} ORDER BY c.company, c.service",
            params
        )

    def get(self, organization_id, credential_id) -> dict:
        if not is_valid_uuid(credential_id):
            raise ServiceError("Credential not found", 404)

        credential = self.database.fetch_one(
            f"SELECT {CREDENTIAL_COLUMNS} {CREDENTIAL_FROM} WHERE c.id = %s AND c.organization_id = %s AND c.deleted_at IS NULL",
            (credential_id, organization_id)
        )

        if not credential:
            raise ServiceError("Credential not found", 404)

        return credential

    def create(self, actor: dict, data: dict) -> dict:
        values = {field: self._normalize(field, self._clean(data.get(field))) for field in CREDENTIAL_TEXT_FIELDS}

        with self.database.transaction() as connection:
            values = {field: self._canonical(connection, actor["organization_id"], field, value) for field, value in values.items()}

            created = connection.execute(
                """
                INSERT INTO credentials (organization_id, company, service, email, secret_ciphertext, secret_updated_by, created_by, updated_by)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id
                """,
                (
                    actor["organization_id"],
                    values["company"],
                    values["service"],
                    values["email"],
                    self._encrypt(data["secret"]),
                    actor["id"],
                    actor["id"],
                    actor["id"]
                )
            ).fetchone()

            self.audit_service.log(
                "credential.create",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                credential_id=created["id"],
                changed_fields=[field for field, value in values.items() if value is not None] + ["secret"],
                metadata={"values": values},
                connection=connection
            )

        return self.get(actor["organization_id"], created["id"])

    def update(self, actor: dict, credential_id, data: dict) -> dict:
        if not is_valid_uuid(credential_id):
            raise ServiceError("Credential not found", 404)

        with self.database.transaction() as connection:
            current = connection.execute(
                """
                SELECT id, company, service, email, secret_ciphertext, secret_updated_by, secret_updated_at FROM credentials
                WHERE id = %s AND organization_id = %s AND deleted_at IS NULL
                FOR UPDATE
                """,
                (credential_id, actor["organization_id"])
            ).fetchone()

            if not current:
                raise ServiceError("Credential not found", 404)

            changes = {}
            changed_fields = []
            metadata = {}

            for field in CREDENTIAL_TEXT_FIELDS:
                if field in data:
                    value = self._canonical(connection, actor["organization_id"], field, self._normalize(field, self._clean(data[field])))

                    if value != current[field]:
                        changes[field] = value
                        changed_fields.append(field)
                        metadata.setdefault("changes", {})[field] = {"from": current[field], "to": value}

            if "secret" in data and data["secret"] != self._decrypt(current["secret_ciphertext"]):
                changes["secret_ciphertext"] = self._encrypt(data["secret"])
                changes["secret_updated_by"] = actor["id"]
                changed_fields.append("secret")

                version = connection.execute(
                    """
                    INSERT INTO credential_secret_versions (credential_id, organization_id, secret_ciphertext, set_by, set_at, replaced_by)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING id
                    """,
                    (current["id"], actor["organization_id"], current["secret_ciphertext"], current["secret_updated_by"], current["secret_updated_at"], actor["id"])
                ).fetchone()

                metadata["previous_version_id"] = str(version["id"])

            if changes:
                assignments = sql.SQL(", ").join(
                    sql.SQL("{} = {}").format(sql.Identifier(field), sql.Placeholder(field)) for field in changes
                )

                secret_timestamp = sql.SQL(", secret_updated_at = now()") if "secret_ciphertext" in changes else sql.SQL("")

                connection.execute(
                    sql.SQL("UPDATE credentials SET {}{}, updated_by = %(actor_id)s, updated_at = now() WHERE id = %(credential_id)s").format(assignments, secret_timestamp),
                    {**changes, "actor_id": actor["id"], "credential_id": current["id"]}
                )

                self.audit_service.log(
                    "credential.update",
                    organization_id=actor["organization_id"],
                    user_id=actor["id"],
                    credential_id=current["id"],
                    changed_fields=changed_fields,
                    metadata=metadata,
                    connection=connection
                )

        return self.get(actor["organization_id"], credential_id)

    def delete(self, actor: dict, credential_id) -> None:
        if not is_valid_uuid(credential_id):
            raise ServiceError("Credential not found", 404)

        with self.database.transaction() as connection:
            deleted = connection.execute(
                """
                UPDATE credentials
                SET deleted_at = now(), deleted_by = %s, updated_by = %s, updated_at = now()
                WHERE id = %s AND organization_id = %s AND deleted_at IS NULL
                RETURNING id
                """,
                (actor["id"], actor["id"], credential_id, actor["organization_id"])
            ).fetchone()

            if not deleted:
                raise ServiceError("Credential not found", 404)

            self.audit_service.log(
                "credential.delete",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                credential_id=deleted["id"],
                changed_fields=["deleted_at"],
                connection=connection
            )

    def read_secret(self, actor: dict, credential_id, action: str) -> str:
        if action not in READ_ACTIONS or not is_valid_uuid(credential_id):
            raise ServiceError("Credential not found", 404)

        with self.database.transaction() as connection:
            credential = connection.execute(
                "SELECT id, secret_ciphertext FROM credentials WHERE id = %s AND organization_id = %s AND deleted_at IS NULL",
                (credential_id, actor["organization_id"])
            ).fetchone()

            if not credential:
                raise ServiceError("Credential not found", 404)

            secret = self._decrypt(credential["secret_ciphertext"])

            self.audit_service.log(
                action,
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                credential_id=credential["id"],
                connection=connection
            )

        return secret

    def activity(self, organization_id, credential_id, limit: int) -> "list[dict]":
        self.get(organization_id, credential_id)

        return self.database.fetch_all(
            """
            SELECT a.action, a.changed_fields, a.created_at, u.name AS user_name, u.email AS user_email,
                   v.id AS previous_version_id, v.set_at AS previous_set_at, setter.name AS previous_set_by_name,
                   initial.id AS initial_version_id,
                   a.metadata->'changes' AS field_changes,
                   a.metadata->'values' AS initial_values
            FROM audit_logs a
            LEFT JOIN users u ON u.id = a.user_id
            LEFT JOIN credential_secret_versions v
                ON v.id::text = a.metadata->>'previous_version_id' AND v.credential_id = a.credential_id
            LEFT JOIN users setter ON setter.id = v.set_by
            LEFT JOIN LATERAL (
                SELECT first_version.id FROM credential_secret_versions first_version
                WHERE first_version.credential_id = a.credential_id AND a.action = 'credential.create'
                ORDER BY first_version.set_at ASC, first_version.replaced_at ASC
                LIMIT 1
            ) initial ON TRUE
            WHERE a.organization_id = %s AND a.credential_id = %s AND a.action = ANY(%s)
            ORDER BY a.id DESC
            LIMIT %s
            """,
            (organization_id, credential_id, CHANGE_ACTIONS, limit)
        )

    def read_previous_secret(self, actor: dict, credential_id, version_id, action: str) -> str:
        if action not in PREVIOUS_READ_ACTIONS or not is_valid_uuid(credential_id) or not is_valid_uuid(version_id):
            raise ServiceError("Previous password not found", 404)

        with self.database.transaction() as connection:
            version = connection.execute(
                """
                SELECT v.id, v.secret_ciphertext FROM credential_secret_versions v
                JOIN credentials c ON c.id = v.credential_id
                WHERE v.id = %s AND v.credential_id = %s AND v.organization_id = %s AND c.deleted_at IS NULL
                """,
                (version_id, credential_id, actor["organization_id"])
            ).fetchone()

            if not version:
                raise ServiceError("Previous password not found", 404)

            secret = self._decrypt(version["secret_ciphertext"])

            self.audit_service.log(
                action,
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                credential_id=credential_id,
                metadata={"version_id": str(version["id"])},
                connection=connection
            )

        return secret
