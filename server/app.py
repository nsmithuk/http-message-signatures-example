import os
from itertools import count
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from flask import Blueprint, Flask, g, jsonify, request
from httpsign import (
    ContentDigestError,
    HeaderField,
    HTTPRequest,
    InMemoryReplayCache,
    InvalidSignatureError,
    PolicyViolationError,
    ReplayCacheFullError,
    ReplayDetectedError,
    SignatureAlgorithm,
    SignatureFormatError,
    VerificationError,
    VerificationInputError,
    VerificationPolicy,
    get_unverified_parameters,
    verify,
)
from httpsign.backends.crypto import CryptoVerifier
from waitress import serve

KEY_ID = "example-client"
MAX_BODY_SIZE = 1024 * 1024

# Describe rejection categories without printing untrusted exception messages,
# request header values, URLs or bodies.
REJECTION_REASONS = {
    ContentDigestError: "Content digest is invalid or does not match the received body",
    InvalidSignatureError: "Cryptographic signature does not match the received request",
    PolicyViolationError: "Signature does not satisfy the verification policy",
    ReplayDetectedError: "Nonce has already been claimed (replayed signature)",
    SignatureFormatError: "Malformed signature fields or covered components",
    VerificationInputError: "Signature input cannot be processed by the verifier",
}


def log(stage, message):
    print(f"  {stage:<10} {message}", flush=True)


def create_app(public_key_path: Path) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_SIZE

    public_key = load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(public_key, mldsa.MLDSA65PublicKey):
        raise ValueError("Expected an ML-DSA-65 public key")

    # The server's trusted key registry, not keys supplied by callers.
    verifiers = {
        KEY_ID: CryptoVerifier(
            public_key,
            algorithm=SignatureAlgorithm.ML_DSA_65,
            key_id=KEY_ID,
        )
    }

    policy = VerificationPolicy.default_request_v1()
    replay_cache = InMemoryReplayCache()
    log("READY", f"Loaded trusted ML-DSA-65 public key (keyid={KEY_ID}); no private key")
    log("POLICY", "Default request policy v1: required coverage, freshness, content digest and nonce")
    log("REPLAY", "In-memory replay cache ready")
    api = Blueprint("api", __name__, url_prefix="/api")
    request_numbers = count(1)

    def log_request(stage, message):
        log(stage, f"[request {g.request_number:02d}] {message}")

    @api.before_request
    def authenticate():
        g.request_number = next(request_numbers)

        # Waitress preserves the original, percent-encoded request target.
        # Flask's request.url can decode parts of it.
        target = request.environ["REQUEST_URI"]
        if not target.startswith("/"):
            log_request("REJECT", "Request target is not in origin form")
            return jsonify(error="Expected an origin-form request target"), 400

        body = request.get_data(cache=True)
        message = HTTPRequest(
            method=request.method,
            url=f"{request.scheme}://{request.host}{target}",
            headers=tuple(HeaderField(name, value) for name, value in request.headers.items()),
            body=body,
        )

        log_request(
            "RECEIVE",
            f"{request.method} {request.url_rule.rule} | {len(body)} body bytes"
            f" | query {'present' if request.query_string else 'absent'}",
        )
        log_request("LOOKUP", "Extracting the unverified key ID from Signature-Input")
        try:
            # The key ID is untrusted until verification succeeds.
            key_id = get_unverified_parameters(message).key_id
        except ValueError:
            # The metadata parser also raises ValueError for absent or malformed fields.
            reason = "Malformed Signature-Input" if "Signature-Input" in request.headers else "Missing Signature-Input"
            log_request("REJECT", reason)
            return jsonify(error="Invalid request signature"), 401

        verifier = verifiers.get(key_id)
        if verifier is None:
            log_request("REJECT", "No trusted public key registered for the supplied key ID")
            return jsonify(error="Invalid request signature"), 401

        log_request("KEY", f"Found trusted ML-DSA-65 public key (keyid={verifier.key_id})")
        log_request("VERIFY", "Checking signature, required coverage, freshness, body digest and replay protection")
        try:
            verify(message, verifier, policy=policy, replay_cache=replay_cache)
        except VerificationError as exc:
            log_request("REJECT", REJECTION_REASONS.get(type(exc), "Signature verification failed"))
            return jsonify(error="Invalid request signature"), 401
        except ReplayCacheFullError:
            log_request("ERROR", "Replay cache unavailable")
            return jsonify(error="Replay cache unavailable"), 503

        log_request("ACCEPT", "All verification checks passed; nonce claimed. Calling API handler")

    @api.after_request
    def log_response(response):
        log_request("RESPOND", f"HTTP {response.status_code}")
        return response

    @api.get("/hello")
    def hello():
        return jsonify(message=f"Hello, {request.args.get('name', 'world')}!")

    @api.post("/echo")
    def echo():
        return jsonify(received=request.get_json())

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    app.register_blueprint(api)
    return app


if __name__ == "__main__":
    print("=== HTTP Message Signatures server ===", flush=True)
    key_path = Path(os.environ.get("PUBLIC_KEY_PATH", "/keys/public/client.pem"))
    app = create_app(key_path)
    log("LISTEN", "Starting Waitress on port 8080")
    serve(app, host="0.0.0.0", port=8080, max_request_body_size=MAX_BODY_SIZE)
    log("STOP", "Server stopped")
