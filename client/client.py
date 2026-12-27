import os
from pathlib import Path
from time import sleep

import requests
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from httpsign import HeaderField, HTTPRequest, SignatureAlgorithm, SigningPolicy, sign
from httpsign.backends.crypto import CryptoSigner

KEY_ID = "example-client"
DEMO_PAUSE_SECONDS = 0.5


def log(stage, message):
    print(f"  {stage:<10} {message}", flush=True)


def start_example(number, description, expected_status):
    print(f"\n=== [{number}/8] {description} | expect HTTP {expected_status} ===", flush=True)


def prepare_signed_request(session, request, signer):
    # Prepare first so the URL, headers and body are exactly what requests sends.
    prepared = session.prepare_request(request)
    log("PREPARE", f"{prepared.method} {prepared.url}")
    log("BODY", f"{len(prepared.body or b'')} bytes")
    message = HTTPRequest(
        method=prepared.method,
        url=prepared.url,
        headers=tuple(HeaderField(name, value) for name, value in prepared.headers.items()),
        body=prepared.body,
    )
    log("SIGN", f"Using {signer.algorithm} private key (keyid={signer.key_id})")
    signed_headers = sign(message, signer, policy=SigningPolicy.default_request_v1())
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


def send(session, prepared, description, expected_status, expected_json):
    log("HEADER", f"Content-Digest: {prepared.headers.get('Content-Digest', '(absent)')}")
    log("HEADER", f"Signature-Input: {prepared.headers.get('Signature-Input', '(absent)')}")
    log("SEND", f"{prepared.method} {prepared.path_url}")
    # Let Docker display the client logs before the server starts responding.
    sleep(DEMO_PAUSE_SECONDS)
    response = session.send(prepared, timeout=10, allow_redirects=False)
    # Give the server logs time to reach the combined output before continuing.
    sleep(DEMO_PAUSE_SECONDS)
    log("RECEIVE", f"HTTP {response.status_code} {response.text.strip()}")
    if response.status_code != expected_status or response.json() != expected_json:
        log("FAIL", f"Expected HTTP {expected_status} {expected_json}")
        raise RuntimeError(f"Unexpected response to {description}")
    log("PASS", "Expected response received")
    sleep(DEMO_PAUSE_SECONDS)


def main():
    base_url = os.environ.get("SERVER_URL", "http://server:8080").rstrip("/")
    key_path = Path(os.environ.get("PRIVATE_KEY_PATH", "/keys/private/client.pem"))

    private_key = load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise ValueError("Expected an ML-DSA-65 private key")

    signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id=KEY_ID)
    print("=== HTTP Message Signatures client ===", flush=True)
    log("READY", f"Loaded ML-DSA-65 private key (keyid={KEY_ID})")
    log("TARGET", base_url)
    rejected = {"error": "Invalid request signature"}
    names = {"name": "Alice & Bob"}
    alice_to_bob = {"from": "Alice", "to": "Bob", "message": "Meet at 10:00"}

    with requests.Session() as session:
        session.trust_env = False

        # Sign and send a GET request with a percent-encoded query parameter.
        start_example(1, "Signed GET", 200)
        get = prepare_signed_request(
            session, requests.Request("GET", f"{base_url}/api/hello", params=names), signer
        )
        send(session, get, "Signed GET", 200, {"message": "Hello, Alice & Bob!"})

        # Sign and send a POST request with a JSON body.
        start_example(2, "Signed POST", 200)
        post = prepare_signed_request(
            session, requests.Request("POST", f"{base_url}/api/echo", json=alice_to_bob), signer
        )
        send(session, post, "Signed POST", 200, {"received": alice_to_bob})

        # Reuse the exact same signed GET, including its nonce.
        start_example(3, "Replay a previously accepted GET", 401)
        log("REPLAY", "Resending example 1 unchanged, including its signature and nonce")
        send(session, get, "Replayed GET", 401, rejected)

        # Alter the body after signing (same byte length).
        start_example(4, "Tamper with the POST body", 401)
        tampered = prepare_signed_request(
            session, requests.Request("POST", f"{base_url}/api/echo", json=alice_to_bob), signer
        )
        tampered.body = tampered.body.replace(b"Meet at 10:00", b"Meet at 11:00")
        log("TAMPER", "Changed Alice's message to Bob: meeting time from 10:00 to 11:00 after signing")
        log("TAMPER", "Retained original digest and signature")
        send(session, tampered, "Tampered POST body", 401, rejected)

        # Change a signed query parameter without changing the signature.
        start_example(5, "Tamper with the GET query", 401)
        tampered_query = prepare_signed_request(
            session, requests.Request("GET", f"{base_url}/api/hello", params={"name": "Alice"}), signer
        )
        tampered_query.url = tampered_query.url.replace("name=Alice", "name=Bob")
        log("TAMPER", "Changed name=Alice to name=Bob after signing; retained original signature")
        send(session, tampered_query, "Tampered GET query", 401, rejected)

        start_example(6, "Unsigned GET", 401)
        log("UNSIGNED", "Sending without Content-Digest, Signature-Input or Signature")
        unsigned = session.prepare_request(requests.Request("GET", f"{base_url}/api/hello", params=names))
        send(session, unsigned, "Unsigned GET", 401, rejected)

        start_example(7, "Malformed Signature-Input", 401)
        log("MALFORMED", "Sending an invalid Signature-Input field")
        malformed = session.prepare_request(
            requests.Request(
                "GET", f"{base_url}/api/hello", params=names, headers={"Signature-Input": "not a valid dictionary"}
            )
        )
        send(session, malformed, "Malformed Signature-Input", 401, rejected)

        start_example(8, "Unknown key ID", 401)
        log("KEY ID", "Signing with the same private key but an unregistered key ID")
        unknown_signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id="unknown-client")
        unknown = prepare_signed_request(
            session, requests.Request("GET", f"{base_url}/api/hello", params=names), unknown_signer
        )
        send(session, unknown, "Unknown key ID", 401, rejected)

    print("\n=== PASS: All 8 examples behaved as expected ===", flush=True)


if __name__ == "__main__":
    main()
