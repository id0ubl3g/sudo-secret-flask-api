ROLE_LEVELS = {
    "viewer": 1,
    "editor": 2,
    "admin": 3
}

VIEWER_PERMISSIONS = {
    "credentials:read",
    "credentials:reveal",
    "envs:read",
    "envs:reveal"
}

EDITOR_PERMISSIONS = VIEWER_PERMISSIONS | {
    "credentials:write",
    "envs:write"
}

ADMIN_PERMISSIONS = EDITOR_PERMISSIONS | {
    "credentials:delete",
    "credentials:history",
    "envs:delete",
    "envs:history",
    "users:read",
    "users:manage",
    "audit:read"
}

ACCESS_AREAS = {
    "all": ("credentials", "envs"),
    "credentials": ("credentials",),
    "envs": ("envs",)
}

SCOPED_AREAS = ("credentials", "envs")

ROLE_PERMISSIONS = {
    "viewer": VIEWER_PERMISSIONS,
    "editor": EDITOR_PERMISSIONS,
    "admin": ADMIN_PERMISSIONS
}
