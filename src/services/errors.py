class ServiceError(Exception):
    def __init__(self, message: str, code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.code = code

class AccessDenied(Exception):
    def __init__(self, reason: str, organization_id=None, user_id=None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.organization_id = organization_id
        self.user_id = user_id

class InvalidGoogleToken(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason

class GoogleUnavailable(Exception):
    pass
