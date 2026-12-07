AUDIT_TIMEZONE = "America/Sao_Paulo"

AUDIT_MAX_DAYS = 180
AUDIT_DEFAULT_DAYS = 180

AUDIT_RANKING_LIMIT = 10
AUDIT_DEVICE_LIMIT = 10
AUDIT_EVENTS_PAGE_SIZE = 50
AUDIT_EVENTS_MAX_PAGE_SIZE = 100
AUDIT_EXPORT_LIMIT = 10000

AUDIT_CREDENTIAL_GROUPS = {
    "view": ("credential.view", "credential.view_previous"),
    "copy": ("credential.copy", "credential.copy_previous"),
    "delete": ("credential.delete",),
    "change": ("credential.create", "credential.update")
}

AUDIT_ENV_GROUPS = {
    "env": (
        "env.create",
        "env.update",
        "env.delete",
        "env.view",
        "env.copy",
        "env.download",
        "env.view_previous",
        "env.copy_previous"
    )
}

AUDIT_ACCOUNT_GROUPS = {
    "login": ("auth.login", "auth.logout"),
    "login_failed": ("auth.login_denied", "account.access_attempt"),
    "admin": (
        "user.approve",
        "user.reject",
        "user.update",
        "user.disable",
        "user.enable",
        "user.sessions_revoked",
        "account.access_requested",
        "account.google_linked",
        "account.email_changed",
        "organization.bootstrap",
        "audit.export"
    )
}

AUDIT_ACTION_GROUPS = {**AUDIT_CREDENTIAL_GROUPS, **AUDIT_ENV_GROUPS, **AUDIT_ACCOUNT_GROUPS}

AUDIT_HIDDEN_METADATA = ("session_id",)
