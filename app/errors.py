from flask import jsonify
from werkzeug.exceptions import HTTPException


class BankError(Exception):
    status = 400
    code = "bad_request"

    def __init__(self, message, code=None, status=None):
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        if status:
            self.status = status


class ValidationError(BankError):
    status, code = 400, "validation_error"


class AuthError(BankError):
    status, code = 401, "unauthorized"


class Forbidden(BankError):
    status, code = 403, "forbidden"


class NotFound(BankError):
    status, code = 404, "not_found"


class Conflict(BankError):
    status, code = 409, "conflict"


class InsufficientFunds(BankError):
    status, code = 422, "insufficient_funds"


class AccountHeld(BankError):
    status, code = 423, "account_held"


class RateLimited(BankError):
    status, code = 429, "rate_limited"


class ModelUnavailable(BankError):
    status, code = 503, "model_unavailable"


def _resp(code, message, status):
    return jsonify({"error": {"code": code, "message": message}}), status


def register_errors(app):
    @app.errorhandler(BankError)
    def bank_error(e):
        return _resp(e.code, e.message, e.status)

    @app.errorhandler(HTTPException)
    def http_error(e):
        return _resp(e.name.lower().replace(" ", "_"), e.description, e.code)

    @app.errorhandler(Exception)
    def unexpected(e):
        app.logger.exception("unhandled error")  # details go to the server log only
        return _resp("internal_error", "internal server error", 500)
