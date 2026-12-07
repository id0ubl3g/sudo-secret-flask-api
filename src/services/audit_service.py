from psycopg.types.json import Jsonb
from flask import has_request_context, request

class AuditService:
    def __init__(self, database) -> None:
        self.database = database

    def log(self, action: str, organization_id=None, user_id=None, credential_id=None,
            target_user_id=None, env_file_id=None, changed_fields=None, metadata=None, connection=None) -> None:
        ip_address = request.remote_addr if has_request_context() else None
        user_agent = request.user_agent.string[:512] if has_request_context() else None

        query = """
            INSERT INTO audit_logs (organization_id, user_id, credential_id, target_user_id, env_file_id,
                                    action, changed_fields, metadata, ip_address, user_agent)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        params = (
            organization_id,
            user_id,
            credential_id,
            target_user_id,
            env_file_id,
            action,
            sorted(changed_fields or []),
            Jsonb(metadata or {}),
            ip_address,
            user_agent
        )

        if connection is not None:
            connection.execute(query, params)
            return

        with self.database.transaction() as transaction:
            transaction.execute(query, params)
