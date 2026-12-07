from config.permissions_config import ACCESS_AREAS, ROLE_LEVELS, ROLE_PERMISSIONS, SCOPED_AREAS

from src.services.errors import AccessDenied, ServiceError
from src.utils.system_utils import email_domain, is_valid_uuid, normalize_picture_url

from psycopg.errors import UniqueViolation
from psycopg import sql
import logging

logger = logging.getLogger("sudo_secret.accounts")

USER_COLUMNS = """
    u.id, u.organization_id, o.name AS organization_name, o.slug AS organization_slug,
    u.name, u.email, u.picture_url, u.role, u.access, u.status, u.created_at, u.updated_at, u.last_login_at,
    (u.google_sub IS NOT NULL) AS google_linked,
    (
        SELECT count(*) FROM audit_logs a
        WHERE a.target_user_id = u.id AND a.action IN ('account.access_requested', 'account.access_attempt')
    ) AS access_attempts
"""

USER_FROM = "FROM users u JOIN organizations o ON o.id = u.organization_id"

class AccountService:
    def __init__(self, database, audit_service, session_service, allowed_domains: frozenset) -> None:
        self.allowed_domains = allowed_domains
        self.database = database
        self.audit_service = audit_service
        self.session_service = session_service

    @staticmethod
    def effective_access(role: str, access: str | None) -> str:
        return "all" if role == "admin" else access if access in ACCESS_AREAS else "all"

    @classmethod
    def permissions_for(cls, role: str, access: str | None = "all") -> set:
        areas = ACCESS_AREAS[cls.effective_access(role, access)]

        return {
            permission for permission in ROLE_PERMISSIONS.get(role, set())
            if permission.split(":", 1)[0] not in SCOPED_AREAS or permission.split(":", 1)[0] in areas
        }

    def has_permission(self, user: dict, permission: str) -> bool:
        return permission in self.permissions_for(user.get("role"), user.get("access"))

    def can_manage(self, actor: dict, target: dict) -> bool:
        return self.has_permission(actor, "users:manage") and str(actor["id"]) != str(target["id"])

    def can_assign(self, actor: dict, role: str) -> bool:
        return self.has_permission(actor, "users:manage") and role in ROLE_LEVELS

    def authorize_google_identity(self, claims: dict) -> dict:
        subject = claims["sub"]
        email = claims["email"].strip().lower()
        domain = email_domain(email)
        hosted_domain = str(claims.get("hd") or "").lower()
        picture_url = normalize_picture_url(claims.get("picture"))

        if domain not in self.allowed_domains:
            raise AccessDenied("domain_not_authorized")

        if hosted_domain != domain:
            raise AccessDenied("hosted_domain_mismatch")

        with self.database.transaction() as connection:
            user = connection.execute(
                """
                SELECT u.id, u.organization_id, u.email, u.status, o.status AS organization_status
                FROM users u JOIN organizations o ON o.id = u.organization_id
                WHERE u.google_sub = %s
                FOR UPDATE OF u
                """,
                (subject,)
            ).fetchone()

            linking = False

            if user is None:
                user = connection.execute(
                    """
                    SELECT u.id, u.organization_id, u.email, u.status, o.status AS organization_status
                    FROM users u JOIN organizations o ON o.id = u.organization_id
                    WHERE u.email = %s AND u.google_sub IS NULL
                    FOR UPDATE OF u
                    """,
                    (email,)
                ).fetchone()

                if user is None:
                    self._create_access_request(connection, subject, email, claims, picture_url)

                linking = True

            organization_id = user["organization_id"]

            if user["organization_status"] != "active":
                raise AccessDenied("organization_disabled", organization_id=organization_id, user_id=user["id"])

            if user["status"] == "pending":
                connection.execute(
                    "UPDATE users SET last_login_at = now(), picture_url = COALESCE(%s, picture_url) WHERE id = %s",
                    (picture_url, user["id"])
                )

                self.audit_service.log(
                    "account.access_attempt",
                    organization_id=organization_id,
                    user_id=user["id"],
                    target_user_id=user["id"],
                    connection=connection
                )

                connection.commit()
                raise AccessDenied("approval_pending", organization_id=organization_id, user_id=user["id"])

            if user["status"] != "active":
                raise AccessDenied("account_disabled", organization_id=organization_id, user_id=user["id"])

            try:
                connection.execute(
                    """
                    UPDATE users
                    SET google_sub = %s, email = %s, picture_url = %s, last_login_at = now(),
                        updated_at = CASE WHEN google_sub IS DISTINCT FROM %s OR email <> %s THEN now() ELSE updated_at END
                    WHERE id = %s
                    """,
                    (subject, email, picture_url, subject, email, user["id"])
                )

            except UniqueViolation:
                raise AccessDenied("email_conflict", organization_id=organization_id, user_id=user["id"])

            if linking:
                self.audit_service.log(
                    "account.google_linked",
                    organization_id=organization_id,
                    user_id=user["id"],
                    target_user_id=user["id"],
                    connection=connection
                )

            if not linking and user["email"].lower() != email:
                self.audit_service.log(
                    "account.email_changed",
                    organization_id=organization_id,
                    user_id=user["id"],
                    target_user_id=user["id"],
                    changed_fields=["email"],
                    connection=connection
                )

            return connection.execute(f"SELECT {USER_COLUMNS} {USER_FROM} WHERE u.id = %s", (user["id"],)).fetchone()

    def _create_access_request(self, connection, subject: str, email: str, claims: dict, picture_url: str | None) -> None:
        organizations = connection.execute("SELECT id FROM organizations WHERE status = 'active' LIMIT 2").fetchall()

        if len(organizations) != 1:
            raise AccessDenied("account_not_registered")

        organization_id = organizations[0]["id"]
        name = str(claims.get("name") or "").strip()[:100] or email.split("@", 1)[0]

        try:
            created = connection.execute(
                """
                INSERT INTO users (organization_id, name, email, google_sub, picture_url, role, status, last_login_at)
                VALUES (%s, %s, %s, %s, %s, 'viewer', 'pending', now())
                RETURNING id
                """,
                (organization_id, name, email, subject, picture_url)
            ).fetchone()

        except UniqueViolation:
            raise AccessDenied("email_conflict", organization_id=organization_id)

        self.audit_service.log(
            "account.access_requested",
            organization_id=organization_id,
            user_id=created["id"],
            target_user_id=created["id"],
            connection=connection
        )

        connection.commit()
        logger.info("access_requested user_id=%s organization_id=%s", created["id"], organization_id)

        raise AccessDenied("access_requested", organization_id=organization_id, user_id=created["id"])

    def get_active_user(self, user_id, organization_id=None) -> dict | None:
        if not is_valid_uuid(user_id):
            return None

        user = self.database.fetch_one(
            f"SELECT {USER_COLUMNS} {USER_FROM} WHERE u.id = %s AND u.status = 'active' AND o.status = 'active'",
            (user_id,)
        )

        if not user:
            return None

        if organization_id is not None and str(user["organization_id"]) != str(organization_id):
            return None

        return user

    def get_user(self, organization_id, user_id) -> dict:
        if not is_valid_uuid(user_id):
            raise ServiceError("User not found", 404)

        user = self.database.fetch_one(
            f"SELECT {USER_COLUMNS} {USER_FROM} WHERE u.id = %s AND u.organization_id = %s",
            (user_id, organization_id)
        )

        if not user:
            raise ServiceError("User not found", 404)

        return user

    def list_users(self, organization_id) -> list[dict]:
        return self.database.fetch_all(
            f"SELECT {USER_COLUMNS} {USER_FROM} WHERE u.organization_id = %s ORDER BY (u.status = 'pending') DESC, u.name",
            (organization_id,)
        )

    def update_user(self, actor: dict, user_id, data: dict) -> dict:
        target = self.get_user(actor["organization_id"], user_id)

        if not self.can_manage(actor, target):
            raise ServiceError("You are not allowed to manage this user", 403)

        changes = {}

        if "name" in data and data["name"].strip() != target["name"]:
            changes["name"] = data["name"].strip()

        if "role" in data and data["role"] != target["role"]:
            if not self.can_assign(actor, data["role"]):
                raise ServiceError("You are not allowed to assign this role", 403)

            changes["role"] = data["role"]

        if "access" in data and data["access"] != target["access"]:
            changes["access"] = data["access"]

        if not changes:
            return target

        field_changes = {field: {"from": target[field], "to": value} for field, value in changes.items() if field in ("role", "access")}

        assignments = sql.SQL(", ").join(
            sql.SQL("{} = {}").format(sql.Identifier(field), sql.Placeholder(field)) for field in changes
        )

        with self.database.transaction() as connection:
            connection.execute(
                sql.SQL("UPDATE users SET {}, updated_by = %(actor_id)s, updated_at = now() WHERE id = %(user_id)s AND organization_id = %(organization_id)s").format(assignments),
                {**changes, "actor_id": actor["id"], "user_id": target["id"], "organization_id": actor["organization_id"]}
            )

            self.audit_service.log(
                "user.update",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                target_user_id=target["id"],
                changed_fields=list(changes),
                metadata={"changes": field_changes} if field_changes else None,
                connection=connection
            )

        if "role" in changes or "access" in changes:
            self.session_service.revoke_all(target["id"])

        return self.get_user(actor["organization_id"], target["id"])

    def set_status(self, actor: dict, user_id, status: str) -> dict:
        target = self.get_user(actor["organization_id"], user_id)

        if not self.can_manage(actor, target):
            raise ServiceError("You are not allowed to manage this user", 403)

        if target["status"] == "pending":
            raise ServiceError("This user is awaiting approval", 409)

        if target["status"] != status:
            with self.database.transaction() as connection:
                connection.execute(
                    "UPDATE users SET status = %s, updated_by = %s, updated_at = now() WHERE id = %s AND organization_id = %s",
                    (status, actor["id"], target["id"], actor["organization_id"])
                )

                self.audit_service.log(
                    "user.disable" if status == "disabled" else "user.enable",
                    organization_id=actor["organization_id"],
                    user_id=actor["id"],
                    target_user_id=target["id"],
                    changed_fields=["status"],
                    connection=connection
                )

        if status == "disabled":
            revoked = self.session_service.revoke_all(target["id"])
            logger.info("user_disabled user_id=%s revoked_sessions=%s", target["id"], revoked)

        return self.get_user(actor["organization_id"], target["id"])

    def review_access_request(self, actor: dict, user_id, approve: bool, role: str | None = None, access: str = "all") -> dict:
        target = self.get_user(actor["organization_id"], user_id)

        if not self.can_manage(actor, target):
            raise ServiceError("You are not allowed to manage this user", 403)

        if target["status"] != "pending":
            raise ServiceError("This user is not awaiting approval", 409)

        if approve and not self.can_assign(actor, role):
            raise ServiceError("You are not allowed to assign this role", 403)

        with self.database.transaction() as connection:
            if approve:
                connection.execute(
                    "UPDATE users SET status = 'active', role = %s, access = %s, updated_by = %s, updated_at = now() WHERE id = %s AND organization_id = %s AND status = 'pending'",
                    (role, access, actor["id"], target["id"], actor["organization_id"])
                )
            else:
                connection.execute(
                    "UPDATE users SET status = 'disabled', updated_by = %s, updated_at = now() WHERE id = %s AND organization_id = %s AND status = 'pending'",
                    (actor["id"], target["id"], actor["organization_id"])
                )

            self.audit_service.log(
                "user.approve" if approve else "user.reject",
                organization_id=actor["organization_id"],
                user_id=actor["id"],
                target_user_id=target["id"],
                changed_fields=["role", "access", "status"] if approve else ["status"],
                metadata={"role": role, "access": access} if approve else None,
                connection=connection
            )

        return self.get_user(actor["organization_id"], target["id"])

    def revoke_user_sessions(self, actor: dict, user_id) -> int:
        target = self.get_user(actor["organization_id"], user_id)

        if not self.can_manage(actor, target):
            raise ServiceError("You are not allowed to manage this user", 403)

        revoked = self.session_service.revoke_all(target["id"])

        self.audit_service.log(
            "user.sessions_revoked",
            organization_id=actor["organization_id"],
            user_id=actor["id"],
            target_user_id=target["id"],
            metadata={"revoked_sessions": revoked}
        )

        return revoked
