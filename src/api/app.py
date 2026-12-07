from config.permissions_config import ACCESS_AREAS, ROLE_LEVELS
from config.limits_config import *
from config.session_config import *
from config.input_config import *
from config.audit_config import *

from config.providers.initialize_google_identity import initialize_google_identity
from config.providers.initialize_encryption import initialize_encryption
from config.providers.initialize_postgres import initialize_postgres
from config.providers.initialize_redis import initialize_redis

from src.services.errors import ServiceError, AccessDenied, InvalidGoogleToken, GoogleUnavailable
from src.services.google_identity_service import GoogleIdentityService
from src.services.credential_service import CredentialService
from src.services.env_service import EnvService
from src.services.metrics_service import MetricsService
from src.services.account_service import AccountService
from src.services.session_service import SessionService
from src.services.presence_service import PresenceService
from src.services.audit_service import AuditService

from src.utils.system_utils import validate_json_object, validate_user_data, validate_credential_data, validate_env_file_data
from src.utils.json_provider import JSONProvider

from flask_jwt_extended import JWTManager, jwt_required, get_jwt, get_jwt_identity, current_user, verify_jwt_in_request, set_refresh_cookies, unset_jwt_cookies
from flask import Flask, request, jsonify, Response
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.exceptions import HTTPException
from dotenv import load_dotenv
from flask_cors import CORS
from functools import wraps
import logging
import math
import os

load_dotenv()

logger = logging.getLogger("sudo_secret.api")

class Server:
    def __init__(self) -> None:
        self.app: Flask = Flask(__name__)
        self.app.json = JSONProvider(self.app)

        if PROXY_COUNT > 0:
            self.app.wsgi_app = ProxyFix(self.app.wsgi_app, x_for=PROXY_COUNT, x_proto=PROXY_COUNT, x_host=PROXY_COUNT)

        jwt_secret_key = os.getenv("JWT_SECRET_KEY", "")

        if len(jwt_secret_key) < 32:
            raise RuntimeError("JWT_SECRET_KEY must be configured with at least 32 characters")

        self.app.config.update(
            JWT_SECRET_KEY=jwt_secret_key,
            JWT_ACCESS_TOKEN_EXPIRES=ACCESS_TOKEN_EXPIRES,
            JWT_REFRESH_TOKEN_EXPIRES=SESSION_ABSOLUTE_EXPIRES,
            JWT_ENCODE_ISSUER=JWT_ISSUER,
            JWT_DECODE_ISSUER=JWT_ISSUER,
            JWT_ENCODE_AUDIENCE=JWT_AUDIENCE,
            JWT_DECODE_AUDIENCE=JWT_AUDIENCE,
            JWT_TOKEN_LOCATION=["headers"],
            JWT_COOKIE_SECURE=COOKIE_SECURE,
            JWT_COOKIE_SAMESITE=COOKIE_SAMESITE,
            JWT_COOKIE_CSRF_PROTECT=True,
            JWT_CSRF_IN_COOKIES=True,
            JWT_SESSION_COOKIE=False,
            JWT_REFRESH_COOKIE_PATH=REFRESH_COOKIE_PATH,
            JWT_REFRESH_CSRF_COOKIE_PATH=REFRESH_CSRF_COOKIE_PATH,
            MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH
        )

        self.jwt: JWTManager = JWTManager(self.app)

        postgres = initialize_postgres()
        redis = initialize_redis(self.app, self.rate_limit_key)
        google_identity = initialize_google_identity()
        cipher = initialize_encryption()

        self.database = postgres["database"]
        self.redis_client = redis["redis_client"]
        self.limiter = redis["limiter"]

        self.audit_service = AuditService(self.database)
        self.session_service = SessionService(self.redis_client)
        self.presence_service = PresenceService(self.redis_client)
        self.account_service = AccountService(self.database, self.audit_service, self.session_service, google_identity["allowed_domains"])
        self.credential_service = CredentialService(self.database, cipher, self.audit_service)
        self.env_service = EnvService(self.database, cipher, self.audit_service)
        self.metrics_service = MetricsService(self.database, self.audit_service)
        self.google_identity_service = GoogleIdentityService(google_identity["client_id"], google_identity["request"], self.redis_client)

        cors_origins = [origin.strip() for origin in os.getenv("CORS_ORIGINS", "").split(",") if origin.strip()]

        if cors_origins:
            CORS(
                self.app,
                origins=cors_origins,
                supports_credentials=True,
                allow_headers=["Content-Type", "Authorization", "X-CSRF-TOKEN"],
                methods=["GET", "POST", "PATCH", "DELETE"]
            )

        self._register_jwt_handlers()
        self._register_routes()

    def create_error_response(self, message: str, code: int) -> Response:
        return jsonify({'error': message}), code

    def rate_limit_key(self) -> str:
        try:
            verify_jwt_in_request(optional=True)
            identity = get_jwt_identity()

            if identity:
                return f"user:{identity}"

        except Exception:
            pass

        return f"ip:{get_remote_address()}"

    def current_identity(self) -> str | None:
        try:
            verify_jwt_in_request(optional=True)
            identity = get_jwt_identity()
            return f"user:{identity}" if identity else None

        except Exception:
            return None

    def check_and_apply_block(self, subject: str | None, increment: bool = True) -> Response | None:
        if not subject:
            return None

        block_key = f"blocked:{subject}"
        count_key = f"count429:{subject}"

        ttl = self.redis_client.ttl(block_key)

        if ttl > 0:
            minutes = max(1, math.ceil(ttl / 60))
            return self.create_error_response(f"You have been temporarily blocked due to repeated rate limit violations. Please try again in {minutes} minute(s).", 403)

        if not increment:
            return None

        count = self.redis_client.incr(count_key)

        if count == 1:
            self.redis_client.expire(count_key, int(ABUSE_VIOLATION_WINDOW.total_seconds()))

        if count >= ABUSE_BLOCK_AT:
            self.redis_client.set(block_key, 1, ex=int(ABUSE_BLOCK_DURATION.total_seconds()))
            self.redis_client.delete(count_key)
            logger.warning("abuse_block_applied subject=%s", subject)

            return self.create_error_response("You have been temporarily blocked due to repeated rate limit violations.", 403)

        if count == ABUSE_WARNING_AT:
            return self.create_error_response("You are approaching the rate limit. One more violation will block you temporarily.", 429)

        return None

    def check_login_block(self, client_ip: str) -> Response | None:
        ttl = self.redis_client.ttl(f"login_blocked:{client_ip}")

        if ttl > 0:
            minutes = max(1, math.ceil(ttl / 60))
            return self.create_error_response(f"Too many failed login attempts. Please try again in {minutes} minute(s).", 429)

        return None

    def register_login_failure(self, client_ip: str) -> None:
        failures_key = f"login_failures:{client_ip}"
        failures = self.redis_client.incr(failures_key)

        if failures == 1:
            self.redis_client.expire(failures_key, int(LOGIN_FAILURE_WINDOW.total_seconds()))

        if failures >= LOGIN_MAX_FAILURES:
            self.redis_client.set(f"login_blocked:{client_ip}", 1, ex=int(LOGIN_BLOCK_DURATION.total_seconds()))
            self.redis_client.delete(failures_key)
            logger.warning("login_block_applied ip=%s", client_ip)

    def clear_login_failures(self, client_ip: str) -> None:
        self.redis_client.delete(f"login_failures:{client_ip}")

    def serialize_user(self, user: dict) -> dict:
        return {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
            "picture_url": user["picture_url"],
            "role": user["role"],
            "access": self.account_service.effective_access(user["role"], user["access"]),
            "status": user["status"],
            "google_linked": user["google_linked"],
            "created_at": user["created_at"],
            "updated_at": user["updated_at"],
            "last_login_at": user["last_login_at"],
            "access_attempts": user["access_attempts"],
            "organization": {
                "id": user["organization_id"],
                "name": user["organization_name"],
                "slug": user["organization_slug"]
            }
        }

    def serialize_profile(self, user: dict) -> dict:
        profile = self.serialize_user(user)
        profile["permissions"] = sorted(self.account_service.permissions_for(user["role"], user["access"]))
        return profile

    def session_response(self, tokens: dict, user: dict, message: str) -> Response:
        response = jsonify({
            "message": message,
            "access_token": tokens["access_token"],
            "expires_in": int(ACCESS_TOKEN_EXPIRES.total_seconds()),
            "user": self.serialize_profile(user)
        })

        set_refresh_cookies(response, tokens["refresh_token"], max_age=tokens["refresh_max_age"])

        return response

    def require_permission(self, permission: str):
        def decorator(view):
            @wraps(view)
            def wrapper(*args, **kwargs):
                if not self.account_service.has_permission(current_user, permission):
                    logger.info("permission_denied user_id=%s permission=%s", current_user["id"], permission)
                    return self.create_error_response("You are not authorized to perform this action", 403)

                return view(*args, **kwargs)

            return wrapper

        return decorator

    def audit_period(self) -> dict:
        return self.metrics_service.period(request.args.get("days"), request.args.get("from"), request.args.get("to"))

    def handle_errors(self, view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            try:
                return view(*args, **kwargs)

            except ServiceError as error:
                return self.create_error_response(error.message, error.code)

            except HTTPException:
                raise

            except Exception:
                logger.exception("unhandled_error endpoint=%s", request.endpoint)
                return self.create_error_response("An error occurred while processing the request", 500)

        return wrapper

    def _register_jwt_handlers(self) -> None:
        @self.jwt.token_in_blocklist_loader
        def is_token_revoked(jwt_header: dict, jwt_payload: dict) -> bool:
            return not self.session_service.is_active(jwt_payload)

        @self.jwt.user_lookup_loader
        def load_user(jwt_header: dict, jwt_payload: dict) -> dict | None:
            user = self.account_service.get_active_user(jwt_payload.get("sub"), jwt_payload.get("org"))

            if user:
                self.presence_service.touch(user["id"])

            return user

        @self.jwt.user_lookup_error_loader
        def user_lookup_error(jwt_header: dict, jwt_payload: dict) -> Response:
            return self.create_error_response("Account is not active", 401)

        @self.jwt.revoked_token_loader
        def revoked_token(jwt_header: dict, jwt_payload: dict) -> Response:
            return self.create_error_response("Session is no longer valid", 401)

        @self.jwt.expired_token_loader
        def expired_token(jwt_header: dict, jwt_payload: dict) -> Response:
            return self.create_error_response("Token has expired", 401)

        @self.jwt.invalid_token_loader
        def invalid_token(reason: str) -> Response:
            return self.create_error_response("Invalid token", 401)

        @self.jwt.unauthorized_loader
        def missing_token(reason: str) -> Response:
            return self.create_error_response("Authentication required", 401)

    def _register_routes(self) -> None:
        @self.app.after_request
        def security_headers(response: Response) -> Response:
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "no-referrer"

            if request.path.startswith("/api/"):
                response.headers["Cache-Control"] = "no-store"

            return response

        @self.app.errorhandler(429)
        def ratelimit_error(error) -> Response:
            subject = self.current_identity() or f"ip:{get_remote_address()}"
            response_check_and_apply_block = self.check_and_apply_block(subject)

            if response_check_and_apply_block:
                return response_check_and_apply_block

            return self.create_error_response("Too many requests. Please try again later.", 429)

        @self.app.errorhandler(404)
        def not_found(error) -> Response:
            return self.create_error_response("Resource not found", 404)

        @self.app.errorhandler(405)
        def method_not_allowed(error) -> Response:
            return self.create_error_response("Method not allowed", 405)

        @self.app.errorhandler(413)
        def payload_too_large(error) -> Response:
            return self.create_error_response("Request body is too large", 413)

        @self.app.route('/health', methods=['GET'])
        @self.limiter.limit(HEALTH_RATE_LIMIT)
        def health_check() -> Response:
            return jsonify({"status": "healthy"}), 200

        @self.app.route('/api/auth/google', methods=['POST'])
        @self.limiter.limit(LOGIN_RATE_LIMIT, key_func=get_remote_address)
        @self.handle_errors
        def auth_google() -> Response:
            client_ip = get_remote_address()

            response_check_login_block = self.check_login_block(client_ip)

            if response_check_login_block:
                return response_check_login_block

            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, LOGIN_FIELDS)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            credential = data.get("credential")

            if not isinstance(credential, str) or not credential or len(credential) > MAX_GOOGLE_CREDENTIAL_LENGTH:
                return self.create_error_response("Google credential is required", 400)

            try:
                claims = self.google_identity_service.verify(credential)
                user = self.account_service.authorize_google_identity(claims)

            except GoogleUnavailable:
                logger.error("google_identity_unavailable")
                return self.create_error_response("Identity provider is temporarily unavailable", 503)

            except InvalidGoogleToken as error:
                self.register_login_failure(client_ip)
                logger.warning("google_login_rejected reason=%s ip=%s", error.reason, client_ip)
                self.audit_service.log("auth.login_rejected", metadata={"reason": error.reason})
                return self.create_error_response("Invalid Google identity", 401)

            except AccessDenied as error:
                if error.reason in ("access_requested", "approval_pending"):
                    logger.info("google_login_pending reason=%s user_id=%s", error.reason, error.user_id)
                    return jsonify({"error": "Your access request is awaiting administrator approval", "code": error.reason}), 403

                self.register_login_failure(client_ip)
                logger.warning("google_login_denied reason=%s organization_id=%s user_id=%s ip=%s", error.reason, error.organization_id, error.user_id, client_ip)
                self.audit_service.log(
                    "auth.login_denied",
                    organization_id=error.organization_id,
                    user_id=error.user_id,
                    metadata={"reason": error.reason}
                )
                return self.create_error_response("Access not authorized for this account", 403)

            self.clear_login_failures(client_ip)

            tokens = self.session_service.create(user)

            self.audit_service.log(
                "auth.login",
                organization_id=user["organization_id"],
                user_id=user["id"],
                metadata={"session_id": tokens["session_id"]}
            )

            logger.info("google_login_success user_id=%s organization_id=%s", user["id"], user["organization_id"])

            return self.session_response(tokens, user, "Authentication completed successfully")

        @self.app.route('/api/auth/refresh', methods=['POST'])
        @self.limiter.limit(REFRESH_RATE_LIMIT)
        @jwt_required(refresh=True, locations=["cookies"])
        @self.handle_errors
        def auth_refresh() -> Response:
            tokens = self.session_service.rotate(get_jwt(), current_user)

            if not tokens:
                response = jsonify({"error": "Session is no longer valid"})
                unset_jwt_cookies(response)
                return response, 401

            return self.session_response(tokens, current_user, "Session refreshed successfully")

        @self.app.route('/api/auth/logout', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.handle_errors
        def auth_logout() -> Response:
            session_id = get_jwt()["sid"]
            self.session_service.revoke(session_id, current_user["id"])
            self.presence_service.clear(current_user["id"])

            self.audit_service.log(
                "auth.logout",
                organization_id=current_user["organization_id"],
                user_id=current_user["id"],
                metadata={"session_id": session_id}
            )

            response = jsonify({"message": "Logged out successfully"})
            unset_jwt_cookies(response)
            return response, 200

        @self.app.route('/api/auth/me', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.handle_errors
        def auth_me() -> Response:
            return jsonify({"data": self.serialize_profile(current_user)}), 200

        @self.app.route('/api/accounts/users', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:read")
        @self.handle_errors
        def accounts_list_users() -> Response:
            users = self.account_service.list_users(current_user["organization_id"])
            presence = self.presence_service.snapshot([user["id"] for user in users])
            serialized = []

            for user in users:
                item = self.serialize_user(user)
                state = presence.get(str(user["id"]), {})
                item["online"] = user["status"] == "active" and state.get("online", False)
                item["last_seen_at"] = state.get("last_seen_at")
                serialized.append(item)

            return jsonify({"data": serialized}), 200

        @self.app.route('/api/accounts/users/<string:user_id>', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:read")
        @self.handle_errors
        def accounts_get_user(user_id: str) -> Response:
            user = self.account_service.get_user(current_user["organization_id"], user_id)
            return jsonify({"data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>', methods=['PATCH'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_update_user(user_id: str) -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, UPDATE_USER_FIELDS)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            if "role" in data and data["role"] not in ROLE_LEVELS:
                return self.create_error_response("Invalid role", 400)

            if "access" in data and data["access"] not in ACCESS_AREAS:
                return self.create_error_response("Invalid access", 400)

            validation_error = validate_user_data(data)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            user = self.account_service.update_user(current_user, user_id, data)

            return jsonify({"message": "User updated successfully", "data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>/disable', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_disable_user(user_id: str) -> Response:
            user = self.account_service.set_status(current_user, user_id, "disabled")
            return jsonify({"message": "User disabled and sessions revoked", "data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>/enable', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_enable_user(user_id: str) -> Response:
            user = self.account_service.set_status(current_user, user_id, "active")
            return jsonify({"message": "User enabled successfully", "data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>/approve', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_approve_user(user_id: str) -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, APPROVE_USER_FIELDS)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            if data.get("role") not in ROLE_LEVELS:
                return self.create_error_response("Invalid role", 400)

            if data.get("access", "all") not in ACCESS_AREAS:
                return self.create_error_response("Invalid access", 400)

            user = self.account_service.review_access_request(current_user, user_id, True, data["role"], data.get("access", "all"))
            return jsonify({"message": "Access approved", "data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>/reject', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_reject_user(user_id: str) -> Response:
            user = self.account_service.review_access_request(current_user, user_id, False)
            return jsonify({"message": "Access request rejected", "data": self.serialize_user(user)}), 200

        @self.app.route('/api/accounts/users/<string:user_id>/sessions', methods=['DELETE'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("users:manage")
        @self.handle_errors
        def accounts_revoke_user_sessions(user_id: str) -> Response:
            revoked = self.account_service.revoke_user_sessions(current_user, user_id)
            return jsonify({"message": "User sessions revoked", "data": {"revoked_sessions": revoked}}), 200

        @self.app.route('/api/credentials', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:read")
        @self.handle_errors
        def credentials_list() -> Response:
            search = (request.args.get("search") or "").strip()[:100] or None
            credentials = self.credential_service.list(current_user["organization_id"], search)
            return jsonify({"data": credentials}), 200

        @self.app.route('/api/credentials/options', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:read")
        @self.handle_errors
        def credentials_options() -> Response:
            options = self.credential_service.options(current_user["organization_id"])
            return jsonify({"data": options}), 200

        @self.app.route('/api/credentials', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:write")
        @self.handle_errors
        def credentials_create() -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, CREDENTIAL_FIELDS) or validate_credential_data(data, partial=False)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            credential = self.credential_service.create(current_user, data)

            return jsonify({"message": "Credential created successfully", "data": credential}), 201

        @self.app.route('/api/credentials/<string:credential_id>', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:read")
        @self.handle_errors
        def credentials_get(credential_id: str) -> Response:
            credential = self.credential_service.get(current_user["organization_id"], credential_id)
            return jsonify({"data": credential}), 200

        @self.app.route('/api/credentials/<string:credential_id>', methods=['PATCH'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:write")
        @self.handle_errors
        def credentials_update(credential_id: str) -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, CREDENTIAL_FIELDS) or validate_credential_data(data, partial=True)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            credential = self.credential_service.update(current_user, credential_id, data)

            return jsonify({"message": "Credential updated successfully", "data": credential}), 200

        @self.app.route('/api/credentials/<string:credential_id>', methods=['DELETE'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:delete")
        @self.handle_errors
        def credentials_delete(credential_id: str) -> Response:
            self.credential_service.delete(current_user, credential_id)
            return jsonify({"message": "Credential deleted successfully"}), 200

        @self.app.route('/api/credentials/<string:credential_id>/reveal', methods=['POST'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:reveal")
        @self.handle_errors
        def credentials_reveal(credential_id: str) -> Response:
            secret = self.credential_service.read_secret(current_user, credential_id, "credential.view")
            return jsonify({"data": {"secret": secret}}), 200

        @self.app.route('/api/credentials/<string:credential_id>/copy', methods=['POST'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:reveal")
        @self.handle_errors
        def credentials_copy(credential_id: str) -> Response:
            secret = self.credential_service.read_secret(current_user, credential_id, "credential.copy")
            return jsonify({"data": {"secret": secret}}), 200

        @self.app.route('/api/credentials/<string:credential_id>/versions/<string:version_id>/<string:operation>', methods=['POST'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:history")
        @self.handle_errors
        def credentials_previous_secret(credential_id: str, version_id: str, operation: str) -> Response:
            if operation not in ("reveal", "copy"):
                return self.create_error_response("Resource not found", 404)

            action = "credential.view_previous" if operation == "reveal" else "credential.copy_previous"
            secret = self.credential_service.read_previous_secret(current_user, credential_id, version_id, action)
            return jsonify({"data": {"secret": secret}}), 200

        @self.app.route('/api/credentials/<string:credential_id>/activity', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("credentials:history")
        @self.handle_errors
        def credentials_activity(credential_id: str) -> Response:
            activity = self.credential_service.activity(current_user["organization_id"], credential_id, CREDENTIAL_ACTIVITY_LIMIT)
            return jsonify({"data": activity}), 200

        @self.app.route('/api/envs', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:read")
        @self.handle_errors
        def envs_list() -> Response:
            search = (request.args.get("search") or "").strip()[:100] or None
            env_files = self.env_service.list(current_user["organization_id"], search)
            return jsonify({"data": env_files}), 200

        @self.app.route('/api/envs/options', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:read")
        @self.handle_errors
        def envs_options() -> Response:
            options = self.env_service.options(current_user["organization_id"])
            return jsonify({"data": options}), 200

        @self.app.route('/api/envs', methods=['POST'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:write")
        @self.handle_errors
        def envs_create() -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, ENV_FILE_FIELDS) or validate_env_file_data(data, False, ENV_FILE_MAX_LENGTH)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            env_file = self.env_service.create(current_user, data)

            return jsonify({"message": "Env file created successfully", "data": env_file}), 201

        @self.app.route('/api/envs/<string:env_file_id>', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:read")
        @self.handle_errors
        def envs_get(env_file_id: str) -> Response:
            env_file = self.env_service.get(current_user["organization_id"], env_file_id)
            return jsonify({"data": env_file}), 200

        @self.app.route('/api/envs/<string:env_file_id>', methods=['PATCH'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:write")
        @self.handle_errors
        def envs_update(env_file_id: str) -> Response:
            data = request.get_json(silent=True)
            validation_error = validate_json_object(data, ENV_FILE_FIELDS) or validate_env_file_data(data, True, ENV_FILE_MAX_LENGTH)

            if validation_error:
                return self.create_error_response(validation_error, 400)

            env_file = self.env_service.update(current_user, env_file_id, data)

            return jsonify({"message": "Env file updated successfully", "data": env_file}), 200

        @self.app.route('/api/envs/<string:env_file_id>', methods=['DELETE'])
        @self.limiter.limit(WRITE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:delete")
        @self.handle_errors
        def envs_delete(env_file_id: str) -> Response:
            self.env_service.delete(current_user, env_file_id)
            return jsonify({"message": "Env file deleted successfully"}), 200

        @self.app.route('/api/envs/<string:env_file_id>/<string:operation>', methods=['POST'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:reveal")
        @self.handle_errors
        def envs_read(env_file_id: str, operation: str) -> Response:
            actions = {"reveal": "env.view", "copy": "env.copy", "download": "env.download"}

            if operation not in actions:
                return self.create_error_response("Resource not found", 404)

            content = self.env_service.read_content(current_user, env_file_id, actions[operation])
            return jsonify({"data": {"content": content}}), 200

        @self.app.route('/api/envs/<string:env_file_id>/versions/<string:version_id>/<string:operation>', methods=['POST'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:history")
        @self.handle_errors
        def envs_previous_content(env_file_id: str, version_id: str, operation: str) -> Response:
            if operation not in ("reveal", "copy"):
                return self.create_error_response("Resource not found", 404)

            action = "env.view_previous" if operation == "reveal" else "env.copy_previous"
            content = self.env_service.read_previous_content(current_user, env_file_id, version_id, action)
            return jsonify({"data": {"content": content}}), 200

        @self.app.route('/api/envs/<string:env_file_id>/activity', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("envs:history")
        @self.handle_errors
        def envs_activity(env_file_id: str) -> Response:
            activity = self.env_service.activity(current_user["organization_id"], env_file_id, ENV_FILE_ACTIVITY_LIMIT)
            return jsonify({"data": activity}), 200

        @self.app.route('/api/audit/summary', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("audit:read")
        @self.handle_errors
        def audit_summary() -> Response:
            summary = self.metrics_service.summary(current_user["organization_id"], self.audit_period())
            return jsonify({"data": summary}), 200

        @self.app.route('/api/audit/users', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("audit:read")
        @self.handle_errors
        def audit_users() -> Response:
            return jsonify(self.metrics_service.users(current_user["organization_id"], self.audit_period())), 200

        @self.app.route('/api/audit/users/<string:user_id>', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("audit:read")
        @self.handle_errors
        def audit_user(user_id: str) -> Response:
            detail = self.metrics_service.user(current_user["organization_id"], user_id, self.audit_period())
            return jsonify({"data": detail}), 200

        @self.app.route('/api/audit/events', methods=['GET'])
        @self.limiter.limit(READ_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("audit:read")
        @self.handle_errors
        def audit_events() -> Response:
            events = self.metrics_service.events(
                current_user["organization_id"],
                self.audit_period(),
                request.args.get("scope") or None,
                request.args.get("action") or None,
                request.args.get("user_id") or None,
                request.args.get("credential_id") or None,
                request.args.get("before") or None,
                request.args.get("limit") or None
            )
            return jsonify(events), 200

        @self.app.route('/api/audit/events/export', methods=['GET'])
        @self.limiter.limit(SENSITIVE_RATE_LIMIT)
        @jwt_required()
        @self.require_permission("audit:read")
        @self.handle_errors
        def audit_events_export() -> Response:
            period = self.audit_period()
            content = self.metrics_service.export_events(
                current_user,
                period,
                request.args.get("scope") or None,
                request.args.get("action") or None,
                request.args.get("user_id") or None,
                request.args.get("credential_id") or None
            )
            filename = f"sudo-secret-auditoria-{period['from']}-{period['to']}.csv"
            return Response(content, mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{filename}"'})
