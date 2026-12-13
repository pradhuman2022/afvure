import hashlib
import hmac
import os

from flask import abort, request

PUBLIC = ("/health", "/convert")  # paths served without a session


def install(app):
    @app.before_request
    def require_session():
        if request.path in PUBLIC:
            return None
        if not valid(request.headers.get("X-Session", "")):
            abort(401)


def valid(token):
    body, _, mark = token.partition(".")  # a session token is its body and a mark made with the server's own key
    want = hmac.new(os.environ["SESSION_KEY"].encode(), body.encode(), hashlib.sha256).hexdigest()
    return bool(body) and hmac.compare_digest(mark, want)
