ROLE_LEVELS = {
    "viewer": 1,
    "editor": 2,
    "admin": 3
}

VIEWER_PERMISSIONS = {
    "credentials:read",
    "credentials:reveal"
}

EDITOR_PERMISSIONS = VIEWER_PERMISSIONS | {
    "credentials:write"
}

ADMIN_PERMISSIONS = EDITOR_PERMISSIONS | {
    "credentials:delete",
    "credentials:history",
    "users:read",
    "users:manage",
    "audit:read"
}

ROLE_PERMISSIONS = {
    "viewer": VIEWER_PERMISSIONS,
    "editor": EDITOR_PERMISSIONS,
    "admin": ADMIN_PERMISSIONS
}
