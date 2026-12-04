from config.path_config import add_project_root_to_path

add_project_root_to_path()

from config.providers.initialize_google_identity import initialize_google_identity
from config.providers.initialize_postgres import initialize_postgres

from src.utils.system_utils import is_valid_email, email_domain, validate_user_data, SLUG_PATTERN
from src.services.audit_service import AuditService

from dotenv import load_dotenv
import argparse
import sys
import re

load_dotenv()

def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Create an organization and its first admin.")
    parser.add_argument("--organization", required=True)
    parser.add_argument("--slug", required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--email", required=True)
    return parser.parse_args()

def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    sys.exit(1)

def main() -> None:
    arguments = parse_arguments()

    slug = arguments.slug.strip().lower()
    allowed_domains = initialize_google_identity()["allowed_domains"]
    email = arguments.email.strip().lower()

    if not re.match(SLUG_PATTERN, slug):
        fail("Slug must contain only lowercase letters, numbers and hyphens")

    if not is_valid_email(email) or email_domain(email) not in allowed_domains:
        fail(f"Admin email must be valid and belong to ALLOWED_DOMAINS ({', '.join(sorted(allowed_domains))})")

    validation_error = validate_user_data({"name": arguments.name})

    if validation_error:
        fail(validation_error)

    database = initialize_postgres()["database"]
    audit_service = AuditService(database)

    with database.transaction() as connection:
        organization = connection.execute(
            """
            INSERT INTO organizations (name, slug) VALUES (%s, %s)
            ON CONFLICT (slug) DO UPDATE SET updated_at = now()
            RETURNING id
            """,
            (arguments.organization.strip(), slug)
        ).fetchone()

        existing = connection.execute("SELECT organization_id FROM users WHERE email = %s", (email,)).fetchone()

        if existing and existing["organization_id"] != organization["id"]:
            fail("This email already belongs to another organization")

        admin = connection.execute(
            """
            INSERT INTO users (organization_id, name, email, role, status)
            VALUES (%s, %s, %s, 'admin', 'active')
            ON CONFLICT (email) DO UPDATE SET role = 'admin', status = 'active', updated_at = now()
            RETURNING id
            """,
            (organization["id"], arguments.name.strip(), email)
        ).fetchone()

        audit_service.log(
            "organization.bootstrap",
            organization_id=organization["id"],
            target_user_id=admin["id"],
            connection=connection
        )

    print(f"Organization {slug} ready. Admin {email} can now sign in with Google.")

if __name__ == "__main__":
    main()
