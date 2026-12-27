import os
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from httpsign import HeaderField, HTTPRequest, SignatureAlgorithm, SigningPolicy, sign
from httpsign.backends.crypto import CryptoSigner

KEY_ID = "example-client"


def prepare_signed_request(session, request, signer):
    # Prepare first so the URL, headers and body are exactly what requests sends.
    prepared = session.prepare_request(request)
    message = HTTPRequest(
        method=prepared.method,
        url=prepared.url,
        headers=tuple(HeaderField(name, value) for name, value in prepared.headers.items()),
        body=prepared.body,
    )
    signed_headers = sign(message, signer, policy=SigningPolicy.default_request_v1())
    prepared.headers.update(dict(signed_headers))
    return prepared


def send(session, prepared, description, expected_status, expected_json):
    response = session.send(prepared, timeout=10, allow_redirects=False)
    print(f"{description}: HTTP {response.status_code} {response.text.strip()}", flush=True)
    if response.status_code != expected_status or response.json() != expected_json:
        raise RuntimeError(f"Unexpected response to {description}")


def main():
    base_url = os.environ.get("SERVER_URL", "http://server:8080").rstrip("/")
    key_path = Path(os.environ.get("PRIVATE_KEY_PATH", "/keys/private/client.pem"))

    private_key = load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(private_key, mldsa.MLDSA65PrivateKey):
        raise ValueError("Expected an ML-DSA-65 private key")

    signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id=KEY_ID)
    rejected = {"error": "Invalid request signature"}

    with requests.Session() as session:
        session.trust_env = False

        # Sign and send a GET request with a percent-encoded query parameter.
        get = prepare_signed_request(
            session, requests.Request("GET", f"{base_url}/api/hello", params={"name": "Neil & friends"}), signer
        )
        send(session, get, "Signed GET", 200, {"message": "Hello, Neil & friends!"})

        # Sign and send a POST request with a JSON body.
        post = prepare_signed_request(
            session, requests.Request("POST", f"{base_url}/api/echo", json={"message": "Hello!"}), signer
        )
        send(session, post, "Signed POST", 200, {"received": {"message": "Hello!"}})

        # Reuse the exact same signed GET, including its nonce.
        send(session, get, "Replayed GET", 401, rejected)

        # Alter the body after signing (same byte length).
        tampered = prepare_signed_request(
            session, requests.Request("POST", f"{base_url}/api/echo", json={"message": "Hello!"}), signer
        )
        tampered.body = tampered.body.replace(b"Hello!", b"World!")
        send(session, tampered, "Tampered POST body", 401, rejected)

        # Change a signed query parameter without changing the signature.
        tampered_query = prepare_signed_request(
            session, requests.Request("GET", f"{base_url}/api/hello", params={"name": "Neil"}), signer
        )
        tampered_query.url = tampered_query.url.replace("name=Neil", "name=Alex")
        send(session, tampered_query, "Tampered GET query", 401, rejected)

        unsigned = session.prepare_request(requests.Request("GET", f"{base_url}/api/hello"))
        send(session, unsigned, "Unsigned GET", 401, rejected)

        malformed = session.prepare_request(
            requests.Request("GET", f"{base_url}/api/hello", headers={"Signature-Input": "not a valid dictionary"})
        )
        send(session, malformed, "Malformed Signature-Input", 401, rejected)

        unknown_signer = CryptoSigner(private_key, algorithm=SignatureAlgorithm.ML_DSA_65, key_id="unknown-client")
        unknown = prepare_signed_request(session, requests.Request("GET", f"{base_url}/api/hello"), unknown_signer)
        send(session, unknown, "Unknown key ID", 401, rejected)


if __name__ == "__main__":
    main()
