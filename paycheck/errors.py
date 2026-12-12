"""Exception hierarchy.

Every exception that can cross the API boundary maps to a stable, non-sensitive error code. Messages
attached to these exceptions must never contain secrets, bank details or other personal data, because
the API layer is allowed to return ``public_message`` to the client.
"""

from __future__ import annotations


class PayCheckError(Exception):
    """Base class. ``code`` is a stable machine-readable identifier; ``http_status`` its API mapping."""

    code = "INTERNAL_ERROR"
    http_status = 500
    public_message = "An internal error occurred."

    def __init__(self, public_message: str | None = None, *, detail: str | None = None) -> None:
        # ``detail`` is for server-side logs only and is never sent to clients.
        self.public_message = public_message or type(self).public_message
        self.detail = detail
        super().__init__(self.public_message)


class ValidationFailed(PayCheckError):
    code = "VALIDATION_ERROR"
    http_status = 400
    public_message = "The request was not valid."


class Unauthenticated(PayCheckError):
    code = "UNAUTHENTICATED"
    http_status = 401
    public_message = "Authentication is required."


class InvalidCredentials(Unauthenticated):
    code = "INVALID_CREDENTIALS"
    public_message = "The credentials supplied were not accepted."


class MfaRequired(PayCheckError):
    code = "MFA_REQUIRED"
    http_status = 403
    public_message = "Multi-factor authentication must be completed first."


class Forbidden(PayCheckError):
    code = "FORBIDDEN"
    http_status = 403
    public_message = "You do not have permission to perform this action."


class SeparationOfDutiesViolation(Forbidden):
    code = "SEPARATION_OF_DUTIES"
    public_message = "This action would break separation of duties."


class CsrfFailed(Forbidden):
    code = "CSRF_FAILED"
    public_message = "The request failed cross-site request forgery validation."


class NotFound(PayCheckError):
    code = "NOT_FOUND"
    http_status = 404
    public_message = "The requested resource was not found."


class StateConflict(PayCheckError):
    """Raised when a workflow transition is attempted from the wrong state (including lost races)."""

    code = "STATE_CONFLICT"
    http_status = 409
    public_message = "The invoice is no longer in a state that allows this action."


class AccountLocked(PayCheckError):
    code = "ACCOUNT_LOCKED"
    http_status = 423
    public_message = "The account is temporarily locked. Try again later."


class RateLimited(PayCheckError):
    code = "RATE_LIMITED"
    http_status = 429
    public_message = "Too many requests. Slow down and try again shortly."


class PayloadTooLarge(PayCheckError):
    code = "PAYLOAD_TOO_LARGE"
    http_status = 413
    public_message = "The uploaded file is too large."


class UnsupportedMediaType(PayCheckError):
    code = "UNSUPPORTED_MEDIA_TYPE"
    http_status = 415
    public_message = "The uploaded file type is not supported."


class IntegrityFailure(PayCheckError):
    """Cryptographic verification failed (signature, MAC, hash chain, model bundle)."""

    code = "INTEGRITY_FAILURE"
    http_status = 500
    public_message = "An integrity check failed. The operation was stopped."


class SandboxFailure(PayCheckError):
    """The document sandbox crashed, timed out or returned output that failed validation."""

    code = "DOCUMENT_ANALYSIS_FAILED"
    http_status = 422
    public_message = "The document could not be analysed safely."


class ConfigurationError(PayCheckError):
    code = "CONFIGURATION_ERROR"
    http_status = 500
    public_message = "The service is misconfigured."


class OptionalDependencyUnavailable(PayCheckError):
    """A feature needs an optional package that this deployment does not ship (e.g. scikit-learn for the cluster
    explorer, which the serving image leaves out). The rest of the API is unaffected."""

    code = "FEATURE_UNAVAILABLE"
    http_status = 503
    public_message = "This feature is not available on this server: an optional dependency is not installed."
