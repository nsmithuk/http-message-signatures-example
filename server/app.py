import os
from dataclasses import replace
from itertools import count
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from flask import Blueprint, Flask, g, jsonify, request
from httpsign import (
    Component,
    ContentDigestError,
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    InvalidSignatureError,
    PolicyViolationError,
    ReplayCacheFullError,
    ReplayDetectedError,
    SignatureAlgorithm,
    SignatureFormatError,
    SigningPolicy,
    VerificationError,
    VerificationInputError,
    VerificationPolicy,
    get_unverified_parameters,
    sign,
    verify,
)
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier
from waitress import serve

CLIENT_KEY_ID = "example-client"
SERVER_KEY_ID = "example-server"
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


def create_app(public_key_path: Path, private_key_path: Path) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_SIZE

    public_key = load_pem_public_key(public_key_path.read_bytes())
    if not isinstance(public_key, mldsa.MLDSA65PublicKey):
        raise ValueError("Expected an ML-DSA-65 public key")

    # The server's trusted key registry, not keys supplied by callers.
    verifiers = {
        CLIENT_KEY_ID: CryptoVerifier(
            public_key,
            algorithm=SignatureAlgorithm.ML_DSA_65,
            key_id=CLIENT_KEY_ID,
        )
    }

    private_key = load_pem_private_key(private_key_path.read_bytes(), password=None)
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise ValueError("Expected Bob's ML-DSA-65 private key")
    signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id=SERVER_KEY_ID)

    request_policy = VerificationPolicy.default_request_v1()
    receipt_request_policy = replace(
        request_policy, required_components=(*request_policy.required_components, Component("x-request-id")),
    )
    response_policy = SigningPolicy.default_response_v1()
    req = (("req", True),)
    receipt_response_policy = replace(
        response_policy,
        required_components=(
            *response_policy.required_components,
            Component("@method", req),
            Component("@target-uri", req),
            Component("content-digest", req),
            Component("x-request-id", req),
        ),
    )

    replay_cache = InMemoryReplayCache()
    log("READY", f"Loaded Alice's trusted ML-DSA-65 public key (keyid={CLIENT_KEY_ID})")
    log("READY", f"Loaded Bob's ML-DSA-65 private key (keyid={SERVER_KEY_ID})")
    log("POLICY", "Default request policy v1: required coverage, freshness, content digest and nonce")
    log("REPLAY", "Server's request replay cache ready")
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
        # The announcement is public by design (Chapter B). All other
        # API routes require a verified request, regardless of supplied headers.
        if request.endpoint == "api.announcement":
            log_request("PUBLIC", "No request signature required for this endpoint")
            return

        policy = receipt_request_policy if request.endpoint == "api.receipt" else request_policy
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
        # Retain the exact verified request for a request-bound receipt.
        g.original_request = message

    def sign_response(response, *, bind_request=False):
        # Sign the final JSON bytes and status before sending the response.
        message = HTTPResponse(
            status_code=response.status_code,
            headers=tuple(HeaderField(name, value) for name, value in response.headers),
            body=response.get_data(),
            request=g.original_request if bind_request else None,
        )
        policy = receipt_response_policy if bind_request else response_policy
        log_request("SIGN", f"Bob signs the response using {signer.algorithm} (keyid={signer.key_id})")
        if bind_request:
            log_request("BIND", "Covering the verified originating request's method, URI, digest and request ID")
        # sign() returns the full header sequence; preserve its order and
        # repeated headers rather than collapsing them into a dictionary.
        headers = sign(message, signer, policy=policy)
        response.headers.clear()
        response.headers.extend(headers)
        for field in headers:
            if field.matches("Content-Digest") or field.matches("Signature-Input"):
                log_request("HEADER", f"{field.name}: {field.value}")
        return response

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

    @api.get("/announcement")
    def announcement():
        return sign_response(jsonify({"from": "Bob", "message": "Meet Alice at 10:00"}))

    @api.post("/message")
    def message():
        # A valid signed request may still fail application-level validation.
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or not isinstance(data.get("message"), str) or not data["message"].strip():
            response = jsonify(error="Alice's message to Bob is empty")
            response.status_code = 422
            log_request("HANDLER", "Message rejected by application validation; signing the error response")
        else:
            response = jsonify({"from": "Bob", "message": "Thank you, Alice!"})
            log_request("HANDLER", "Alice's message accepted; signing the acknowledgement")
        return sign_response(response)

    @api.post("/receipt")
    def receipt():
        return sign_response(
            jsonify({"from": "Bob", "message": "Alice's meeting request received"}), bind_request=True,
        )

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    app.register_blueprint(api)
    return app


if __name__ == "__main__":
    print("=== HTTP Message Signatures server (Bob) ===", flush=True)
    public_key_path = Path(os.environ.get("PUBLIC_KEY_PATH", "/keys/public/client.pem"))
    private_key_path = Path(os.environ.get("SERVER_PRIVATE_KEY_PATH", "/keys/server-private/server.pem"))
    app = create_app(public_key_path, private_key_path)
    log("LISTEN", "Starting Waitress on port 8080")
    serve(app, host="0.0.0.0", port=8080, max_request_body_size=MAX_BODY_SIZE)
    log("STOP", "Server stopped")
