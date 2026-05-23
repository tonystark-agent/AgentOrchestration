import base64
import importlib.util
import json
from pathlib import Path
import time

MODULE_PATH = (
    Path(__file__).resolve().parents[1] /
    "src" / "api" / "middleware.py"
)
spec = importlib.util.spec_from_file_location("api_middleware", MODULE_PATH)
api_middleware = importlib.util.module_from_spec(spec)
spec.loader.exec_module(api_middleware)

_decode_jwt_payload = api_middleware._decode_jwt_payload
_validate_jwt_claims = api_middleware._validate_jwt_claims


def _token(payload):
    encoded = (
        base64.urlsafe_b64encode(json.dumps(payload).encode())
        .decode()
        .rstrip("=")
    )
    return f"header.{encoded}.signature"


def _valid_payload(**overrides):
    payload = {
        "aud": "agent-workers",
        "exp": int(time.time()) + 60,
        "scope": "agents:write",
        "role": "agent-worker",
        "jti": "active-token",
    }
    payload.update(overrides)
    return payload


class TestApiAuthMiddleware:
    def test_decode_jwt_payload(self):
        payload = _valid_payload()
        assert _decode_jwt_payload(_token(payload)) == payload

    def test_rejects_non_jwt_bearer_token_as_malformed(self):
        payload = _decode_jwt_payload("opaque-token")
        assert payload == {}
        assert (
            _validate_jwt_claims(payload, "POST", "agent-workers", []) ==
            "malformed token"
        )

    def test_allows_authorized_agent_worker_token(self):
        reason = _validate_jwt_claims(
            _valid_payload(),
            "POST",
            "agent-workers",
            [],
        )
        assert reason is None

    def test_rejects_missing_or_wrong_audience(self):
        payload = _valid_payload(aud="browser-client")
        reason = _validate_jwt_claims(payload, "POST", "agent-workers", [])
        assert reason == "invalid audience"

    def test_rejects_expired_and_revoked_tokens(self):
        expired = _valid_payload(exp=int(time.time()) - 1)
        revoked = _valid_payload(jti="revoked-token")

        assert (
            _validate_jwt_claims(expired, "POST", "agent-workers", []) ==
            "expired token"
        )
        assert (
            _validate_jwt_claims(
                revoked,
                "POST",
                "agent-workers",
                ["revoked-token"],
            ) == "revoked token"
        )

    def test_rejects_anonymous_or_insufficiently_scoped_principals(self):
        anonymous = _valid_payload(role=[])
        read_only = _valid_payload(scope="agents:read")

        assert (
            _validate_jwt_claims(anonymous, "POST", "agent-workers", []) ==
            "insufficient role"
        )
        assert (
            _validate_jwt_claims(read_only, "POST", "agent-workers", []) ==
            "insufficient scope"
        )

    def test_allows_read_scope_for_read_request(self):
        payload = _valid_payload(scope="agents:read", role=["workspace-admin"])
        reason = _validate_jwt_claims(payload, "GET", "agent-workers", [])
        assert reason is None
