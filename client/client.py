import json
import os
from dataclasses import replace
from pathlib import Path
from time import sleep
from uuid import uuid4

import requests
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from httpsign import (
    Component,
    ContentDigestError,
    HeaderField,
    HTTPRequest,
    HTTPResponse,
    InMemoryReplayCache,
    InvalidSignatureError,
    ReplayDetectedError,
    SignatureAlgorithm,
    SignatureFormatError,
    SigningPolicy,
    VerificationError,
    VerificationPolicy,
    sign,
    verify,
)
from httpsign.backends.crypto import CryptoSigner, CryptoVerifier

CLIENT_KEY_ID = "example-client"
SERVER_KEY_ID = "example-server"
DEMO_PAUSE_SECONDS = 0.5

# Keep rejection logs readable instead of printing raw exception messages.
REJECTION_REASONS = {
    ContentDigestError: "Response content digest does not match the received body",
    SignatureFormatError: "Missing or malformed response signature fields",
    ReplayDetectedError: "Response nonce has already been claimed (replayed signature)",
    InvalidSignatureError: "Cryptographic signature does not match the covered components",
}


def log(stage, message):
    print(f"  {stage:<10} {message}", flush=True)


def start_chapter(letter, description):
    print(f"\n{'=' * 16} Chapter {letter}: {description} {'=' * 16}", flush=True)


def start_example(label, description, expected):
    print(f"\n=== [{label}] {description} | {expected} ===", flush=True)


def as_request_message(prepared):
    return HTTPRequest(
        method=prepared.method,
        url=prepared.url,
        headers=tuple(HeaderField(name, value) for name, value in prepared.headers.items()),
        body=prepared.body,
    )


def prepare_signed_request(session, request, signer, *, policy=None):
    # Prepare first so the URL, headers and body are exactly what requests sends.
    prepared = session.prepare_request(request)
    log("PREPARE", f"{prepared.method} {prepared.url}")
    log("BODY", f"{len(prepared.body or b'')} bytes")
    message = as_request_message(prepared)
    log("SIGN", f"Alice signs the request using {signer.algorithm} (keyid={signer.key_id})")
    signed_headers = sign(message, signer, policy=policy or SigningPolicy.default_request_v1())
    prepared.headers.update(dict(signed_headers))

    # Summarise the actual generated signature fields, not the private key or signature bytes.
    fields = {header.name.lower(): header for header in signed_headers}
    digests = fields["content-digest"].as_dictionary()
    components, parameters = fields["signature-input"].as_dictionary()["sig1"]
    signature, _ = fields["signature"].as_dictionary()["sig1"]

    digest_summary = ", ".join(f"{name} ({len(value)} bytes)" for name, (value, _) in digests.items())
    log("DIGEST", f"Content-Digest: {digest_summary}")
    log("COVER", "Signed components: " + ", ".join(name for name, _ in components))
    lifetime = parameters["expires"] - parameters["created"]
    log("VALIDITY", f"created={parameters['created']}, expires={parameters['expires']} ({lifetime}s)")
    log("SIGNATURE", f"Signature: sig1 ({len(signature)} bytes before base64 encoding)")
    return prepared


def receive_response(session, prepared, *, bind_request=False):
    log("HEADER", f"Content-Digest: {prepared.headers.get('Content-Digest', '(absent)')}")
    log("HEADER", f"Signature-Input: {prepared.headers.get('Signature-Input', '(absent)')}")
    if bind_request:
        log("REQUEST ID", prepared.headers["X-Request-ID"])
    # Retain the final, signed request, not values supplied by the response.
    original_request = as_request_message(prepared) if bind_request else None
    log("SEND", f"{prepared.method} {prepared.path_url}")
    sleep(DEMO_PAUSE_SECONDS)
    with session.send(prepared, timeout=10, allow_redirects=False, stream=True) as response:
        # Use actual content bytes before automatic decompression. The demo
        # requests identity encoding and the server returns uncompressed JSON.
        message = HTTPResponse(
            status_code=response.status_code,
            headers=tuple(HeaderField(name, value) for name, value in response.raw.headers.iteritems()),
            body=response.raw.read(decode_content=False),
            request=original_request,
        )
    sleep(DEMO_PAUSE_SECONDS)
    return message


def header_value(message, name):
    return next((field.value for field in message.headers if field.matches(name)), "(absent)")


def check_response(response, description, expected_status, expected_json):
    log("RECEIVE", f"HTTP {response.status_code} {response.body.decode('utf-8').strip()}")
    if response.status_code != expected_status or json.loads(response.body) != expected_json:
        log("FAIL", f"Expected HTTP {expected_status} {expected_json}")
        raise RuntimeError(f"Unexpected response to {description}")
    log("PASS", "Expected response received")
    sleep(DEMO_PAUSE_SECONDS)


def send(session, prepared, description, expected_status, expected_json):
    # Chapter A deliberately expects an unsigned response.
    response = receive_response(session, prepared)
    if any(field.name.lower() in ("signature", "signature-input") for field in response.headers):
        raise RuntimeError("Chapter A expected an unsigned response")
    check_response(response, description, expected_status, expected_json)


def verify_response(response, verifier, replay_cache, *, policy=None, expected_error=None):
    # The endpoint's contract determines whether verification is required.
    # Never trust an unsigned response merely because its signature is missing.
    log("RECEIVE", f"Received {len(response.body)} body bytes (not yet trusted)")
    log("HEADER", f"Content-Digest: {header_value(response, 'Content-Digest')}")
    log("HEADER", f"Signature-Input: {header_value(response, 'Signature-Input')}")
    log("VERIFY", f"Alice verifies Bob's response using trusted public key (keyid={verifier.key_id})")
    try:
        result = verify(
            response, verifier, policy=policy or VerificationPolicy.default_response_v1(),
            replay_cache=replay_cache,
        )
    except VerificationError as exc:
        if expected_error is None or not isinstance(exc, expected_error):
            raise
        reason = REJECTION_REASONS.get(type(exc), "Response signature verification failed")
        log("REJECT", f"{type(exc).__name__}: {reason}")
        log("PASS", "Response rejected by Alice as expected; contents not used")
        sleep(DEMO_PAUSE_SECONDS)
        return
    if expected_error is not None:
        raise RuntimeError(f"Response was unexpectedly accepted; expected {expected_error.__name__}")
    log("ACCEPT", "Response signature, required coverage, freshness, digest and nonce verified")
    request_id = result.components.get(Component("x-request-id", (("req", True),)))
    if request_id is not None:
        log("BOUND", f"Verified original request ID: {request_id}")


def run_request_examples(session, base_url, signer, private_key):
    start_chapter("A", "Request signing only")
    rejected = {"error": "Invalid request signature"}
    names = {"name": "Alice & Bob"}
    alice_to_bob = {"from": "Alice", "to": "Bob", "message": "Meet at 10:00"}

    # Sign and send a GET request with a percent-encoded query parameter.
    start_example("A1", "Signed GET", "expect HTTP 200")
    get = prepare_signed_request(
        session, requests.Request("GET", f"{base_url}/api/hello", params=names), signer
    )
    send(session, get, "Signed GET", 200, {"message": "Hello, Alice & Bob!"})

    # Sign and send a POST request with a JSON body.
    start_example("A2", "Signed POST", "expect HTTP 200")
    post = prepare_signed_request(
        session, requests.Request("POST", f"{base_url}/api/echo", json=alice_to_bob), signer
    )
    send(session, post, "Signed POST", 200, {"received": alice_to_bob})

    # Reuse the exact same signed GET, including its nonce.
    start_example("A3", "Replay a previously accepted GET", "expect HTTP 401")
    log("REPLAY", "Resending example A1 unchanged, including its signature and nonce")
    send(session, get, "Replayed GET", 401, rejected)

    # Alter the body after signing (same byte length).
    start_example("A4", "Tamper with the POST body", "expect HTTP 401")
    tampered = prepare_signed_request(
        session, requests.Request("POST", f"{base_url}/api/echo", json=alice_to_bob), signer
    )
    tampered.body = tampered.body.replace(b"Meet at 10:00", b"Meet at 11:00")
    log("TAMPER", "Changed Alice's message to Bob: meeting time from 10:00 to 11:00 after signing")
    log("TAMPER", "Retained original digest and signature")
    send(session, tampered, "Tampered POST body", 401, rejected)

    # Change a signed query parameter without changing the signature.
    start_example("A5", "Tamper with the GET query", "expect HTTP 401")
    tampered_query = prepare_signed_request(
        session, requests.Request("GET", f"{base_url}/api/hello", params={"name": "Alice"}), signer
    )
    tampered_query.url = tampered_query.url.replace("name=Alice", "name=Bob")
    log("TAMPER", "Changed name=Alice to name=Bob after signing; retained original signature")
    send(session, tampered_query, "Tampered GET query", 401, rejected)

    start_example("A6", "Unsigned GET", "expect HTTP 401")
    log("UNSIGNED", "Sending without Content-Digest, Signature-Input or Signature")
    unsigned = session.prepare_request(requests.Request("GET", f"{base_url}/api/hello", params=names))
    send(session, unsigned, "Unsigned GET", 401, rejected)

    start_example("A7", "Malformed Signature-Input", "expect HTTP 401")
    log("MALFORMED", "Sending an invalid Signature-Input field")
    malformed = session.prepare_request(
        requests.Request(
            "GET", f"{base_url}/api/hello", params=names, headers={"Signature-Input": "not a valid dictionary"}
        )
    )
    send(session, malformed, "Malformed Signature-Input", 401, rejected)

    start_example("A8", "Unknown key ID", "expect HTTP 401")
    log("KEY ID", "Signing with the same private key but an unregistered key ID")
    unknown_signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id="unknown-client")
    unknown = prepare_signed_request(
        session, requests.Request("GET", f"{base_url}/api/hello", params=names), unknown_signer
    )
    send(session, unknown, "Unknown key ID", 401, rejected)


def run_response_examples(session, base_url, verifier, replay_cache):
    start_chapter("B", "Response signing only")
    announcement = {"from": "Bob", "message": "Meet Alice at 10:00"}
    url = f"{base_url}/api/announcement"

    def get_announcement():
        log("UNSIGNED", "Alice sends a public GET without signing")
        return receive_response(session, session.prepare_request(requests.Request("GET", url)))

    start_example("B1", "Public API returns a signed announcement", "expect verified HTTP 200")
    original = get_announcement()
    verify_response(original, verifier, replay_cache)
    check_response(original, "Signed announcement", 200, announcement)

    start_example("B2", "Tamper with the response body", "expect client rejection")
    response = get_announcement()
    changed_body = response.body.replace(b"10:00", b"11:00")
    if changed_body == response.body:
        raise RuntimeError("Demo could not modify the response")
    log("TAMPER", "Simulating modification after receipt: meeting time 10:00 -> 11:00")
    log("TAMPER", "Retained original response digest and signature")
    verify_response(replace(response, body=changed_body), verifier, replay_cache, expected_error=ContentDigestError)

    start_example("B3", "Remove the response signature", "expect client rejection")
    response = get_announcement()
    log("TAMPER", "Simulating removal of Signature and Signature-Input after receipt")
    unsigned = replace(
        response, headers=tuple(
            field for field in response.headers
            if field.name.lower() not in ("signature", "signature-input")
        ),
    )
    verify_response(unsigned, verifier, replay_cache, expected_error=SignatureFormatError)

    start_example("B4", "Replay a previously verified response", "expect client rejection")
    log("REPLAY", "Presenting response B1 again locally, unchanged including its signature and nonce")
    verify_response(original, verifier, replay_cache, expected_error=ReplayDetectedError)


def run_bidirectional_examples(session, base_url, signer, verifier, replay_cache):
    start_chapter("C", "Signing in both directions")
    url = f"{base_url}/api/message"

    start_example("C1", "Signed message and signed acknowledgement", "expect verified HTTP 200")
    prepared = prepare_signed_request(
        session, requests.Request("POST", url, json={"from": "Alice", "to": "Bob", "message": "Meet at 10:00"}),
        signer,
    )
    response = receive_response(session, prepared)
    verify_response(response, verifier, replay_cache)
    check_response(response, "Signed acknowledgement", 200, {"message": "Thank you, Alice!", "from": "Bob"})

    start_example("C2", "Signed business error", "expect verified HTTP 422")
    prepared = prepare_signed_request(
        session, requests.Request("POST", url, json={"from": "Alice", "to": "Bob", "message": ""}),
        signer,
    )
    response = receive_response(session, prepared)
    verify_response(response, verifier, replay_cache)
    check_response(response, "Signed business error", 422, {"error": "Alice's message to Bob is empty"})


def run_bound_examples(session, base_url, signer, verifier, replay_cache):
    start_chapter("D", "Signed response bound to the original request")
    # Alice signs a unique request identifier along with the default components.
    request_policy = SigningPolicy.default_request_v1()
    request_policy = replace(
        request_policy, required_components=(*request_policy.required_components, Component("x-request-id")),
    )
    # Require Bob to sign the method, URI, body digest and unique ID of
    # Alice's actual request, in addition to the default response components.
    req = (("req", True),)
    response_policy = VerificationPolicy.default_response_v1()
    response_policy = replace(
        response_policy,
        required_components=(
            *response_policy.required_components,
            Component("@method", req),
            Component("@target-uri", req),
            Component("content-digest", req),
            Component("x-request-id", req),
        ),
    )
    receipt = {"from": "Bob", "message": "Alice's meeting request received"}

    def request_receipt():
        prepared = prepare_signed_request(
            session,
            requests.Request(
                "POST", f"{base_url}/api/receipt",
                headers={"X-Request-ID": str(uuid4())},
                json={"from": "Alice", "to": "Bob", "message": "Meet at 10:00"},
            ),
            signer, policy=request_policy,
        )
        return receive_response(session, prepared, bind_request=True)

    start_example("D1", "Signed receipt bound to the request", "expect verified HTTP 200")
    response = request_receipt()
    verify_response(response, verifier, replay_cache, policy=response_policy)
    check_response(response, "Bound receipt", 200, receipt)

    start_example("D2", "Substitute a receipt from a different request", "expect client rejection")
    log("PREPARE", "Sending two otherwise identical requests with different signed request IDs")
    first = request_receipt()
    second = request_receipt()
    if header_value(first.request, "X-Request-ID") == header_value(second.request, "X-Request-ID"):
        raise RuntimeError("Demo requires distinct request IDs")
    log("SWAP", "Presenting the first, not yet verified receipt against the second request")
    verify_response(
        replace(first, request=second.request), verifier, replay_cache,
        policy=response_policy, expected_error=InvalidSignatureError,
    )
    log("CONTROL", "Both original request/response pairs should still verify")
    for response in (first, second):
        verify_response(response, verifier, replay_cache, policy=response_policy)
        check_response(response, "Original bound receipt", 200, receipt)


def main():
    base_url = os.environ.get("SERVER_URL", "http://server:8080").rstrip("/")
    chapter = os.environ.get("DEMO_CHAPTER", "all").upper()
    counts = {"A": 8, "B": 4, "C": 2, "D": 2}
    if chapter not in ("ALL", *counts):
        raise SystemExit("DEMO_CHAPTER must be all, A, B, C or D")
    selected = tuple(counts) if chapter == "ALL" else (chapter,)

    print("=== HTTP Message Signatures client (Alice) ===", flush=True)
    log("TARGET", base_url)
    if any(letter in selected for letter in ("A", "C", "D")):
        key_path = Path(os.environ.get("PRIVATE_KEY_PATH", "/keys/private/client.pem"))
        private_key = load_pem_private_key(key_path.read_bytes(), password=None)
        if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
            raise ValueError("Expected Alice's ML-DSA-65 private key")
        signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id=CLIENT_KEY_ID)
        log("READY", f"Loaded Alice's ML-DSA-65 private key (keyid={CLIENT_KEY_ID})")
    if any(letter in selected for letter in ("B", "C", "D")):
        key_path = Path(os.environ.get("SERVER_PUBLIC_KEY_PATH", "/keys/server-public/server.pem"))
        public_key = load_pem_public_key(key_path.read_bytes())
        if not isinstance(public_key, mldsa.MLDSA65PublicKey):
            raise ValueError("Expected Bob's ML-DSA-65 public key")
        verifier = CryptoVerifier(public_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id=SERVER_KEY_ID)
        replay_cache = InMemoryReplayCache()
        log("READY", f"Loaded Bob's trusted ML-DSA-65 public key (keyid={SERVER_KEY_ID})")
        log("REPLAY", "Client's response replay cache ready")

    with requests.Session() as session:
        session.trust_env = False
        session.headers["Accept-Encoding"] = "identity"
        if "A" in selected:
            run_request_examples(session, base_url, signer, private_key)
        if "B" in selected:
            run_response_examples(session, base_url, verifier, replay_cache)
        if "C" in selected:
            run_bidirectional_examples(session, base_url, signer, verifier, replay_cache)
        if "D" in selected:
            run_bound_examples(session, base_url, signer, verifier, replay_cache)

    total = sum(counts[letter] for letter in selected)
    print(f"\n=== PASS: All {total} examples behaved as expected ===", flush=True)


if __name__ == "__main__":
    main()
