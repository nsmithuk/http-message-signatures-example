import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from flask import Blueprint, Flask, jsonify, request
from httpsign import (
    HeaderField,
    HTTPRequest,
    InMemoryReplayCache,
    ReplayCacheFullError,
    SignatureAlgorithm,
    VerificationError,
    VerificationPolicy,
    get_unverified_parameters,
    verify,
)
from httpsign.backends.crypto import CryptoVerifier
from waitress import serve

KEY_ID = "example-client"
MAX_BODY_SIZE = 1024 * 1024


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
    api = Blueprint("api", __name__, url_prefix="/api")

    @api.before_request
    def authenticate():
        # Waitress preserves the original, percent-encoded request target.
        # Flask's request.url can decode parts of it.
        target = request.environ["REQUEST_URI"]
        if not target.startswith("/"):
            return jsonify(error="Expected an origin-form request target"), 400

        message = HTTPRequest(
            method=request.method,
            url=f"{request.scheme}://{request.host}{target}",
            headers=tuple(HeaderField(name, value) for name, value in request.headers.items()),
            body=request.get_data(cache=True),
        )

        try:
            # The key ID is untrusted until verification succeeds.
            key_id = get_unverified_parameters(message).key_id
        except ValueError:
            # The metadata parser also raises ValueError for absent or malformed fields.
            return jsonify(error="Invalid request signature"), 401

        verifier = verifiers.get(key_id)
        if verifier is None:
            return jsonify(error="Invalid request signature"), 401

        try:
            verify(message, verifier, policy=policy, replay_cache=replay_cache)
        except VerificationError:
            return jsonify(error="Invalid request signature"), 401
        except ReplayCacheFullError:
            return jsonify(error="Replay cache unavailable"), 503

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
    key_path = Path(os.environ.get("PUBLIC_KEY_PATH", "/keys/public/client.pem"))
    serve(create_app(key_path), host="0.0.0.0", port=8080, max_request_body_size=MAX_BODY_SIZE)
