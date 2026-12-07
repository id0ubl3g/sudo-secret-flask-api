from email_validator import validate_email, EmailNotValidError

from urllib.parse import urlparse
from uuid import UUID
import re

DOMAIN_PATTERN = r'^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$'
NAME_PATTERN = r"^[\w À-ÿ.,&'()/+-]{2,100}$"
SLUG_PATTERN = r'^[a-z0-9][a-z0-9-]{1,62}$'
ENVIRONMENT_PATTERN = r'^[a-z0-9][a-z0-9._-]{0,99}$'

def is_valid_email(email: str) -> bool:
    try:
        validate_email(email, check_deliverability=False)
        return True

    except EmailNotValidError:
        return False

def is_valid_uuid(value) -> bool:
    try:
        UUID(str(value))
        return True

    except (ValueError, TypeError):
        return False

def normalize_domain(value) -> str | None:
    if not isinstance(value, str):
        return None

    domain = value.strip().lower()

    if not re.match(DOMAIN_PATTERN, domain):
        return None

    return domain

def normalize_picture_url(value) -> str | None:
    if not isinstance(value, str) or len(value) > 2048:
        return None

    parsed = urlparse(value)
    host = (parsed.hostname or "").lower()

    if parsed.scheme != "https" or not (host == "googleusercontent.com" or host.endswith(".googleusercontent.com")):
        return None

    return value

def email_domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower()

def validate_json_object(data, allowed_fields: set) -> str | None:
    if not isinstance(data, dict):
        return "Request body must be a JSON object"

    if not data:
        return "No data provided"

    unknown_fields = set(data.keys()) - allowed_fields

    if unknown_fields:
        return f"Disallowed fields found: {', '.join(sorted(unknown_fields))}"

    return None

def validate_user_data(data: dict) -> str | None:
    name = data.get("name")

    if name is not None and (not isinstance(name, str) or not re.match(NAME_PATTERN, name.strip())):
        return "Name must be between 2 and 100 characters and contain only letters, numbers and basic punctuation."

    email = data.get("email")

    if email is not None and (not isinstance(email, str) or not is_valid_email(email.strip())):
        return "Invalid email format"

    return None

def validate_credential_data(data: dict, partial: bool) -> str | None:
    labels = {
        "company": "Company",
        "service": "Service",
        "email": "Email",
        "secret": "Password"
    }
    rules = {
        "company": (1, 120),
        "service": (1, 120),
        "email": (3, 254),
        "secret": (1, 4096)
    }

    for field, (min_length, max_length) in rules.items():
        value = data.get(field)
        label = labels[field]

        if value is None:
            if not partial or field in data:
                return f"{label} is required"

            continue

        if not isinstance(value, str):
            return f"{label} must be a string"

        length = len(value if field == "secret" else value.strip())

        if length < min_length or length > max_length:
            return f"{label} must be between {min_length} and {max_length} characters"

        if field != "secret" and re.search(r'[\x00-\x1f\x7f]', value):
            return f"{label} cannot contain control characters"

    email = data.get("email")

    if isinstance(email, str) and not is_valid_email(email.strip()):
        return "Invalid email format"

    return None

def validate_env_file_data(data: dict, partial: bool, max_content_length: int) -> str | None:
    rules = {
        "project": ("Project", 1, 120),
        "environment": ("Environment", 1, 100),
        "content": ("Content", 1, max_content_length)
    }

    for field, (label, min_length, max_length) in rules.items():
        value = data.get(field)

        if value is None:
            if not partial or field in data:
                return f"{label} is required"

            continue

        if not isinstance(value, str):
            return f"{label} must be a string"

        length = len(value if field == "content" else value.strip())

        if length < min_length or length > max_length:
            return f"{label} must be between {min_length} and {max_length} characters"

        if field == "content":
            if re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', value):
                return "Content cannot contain control characters"

            continue

        if re.search(r'[\x00-\x1f\x7f]', value):
            return f"{label} cannot contain control characters"

    environment = data.get("environment")

    if isinstance(environment, str) and not re.match(ENVIRONMENT_PATTERN, environment.strip().lower()):
        return "Environment must start with a letter or number and contain only letters, numbers, dots, hyphens and underscores"

    return None
