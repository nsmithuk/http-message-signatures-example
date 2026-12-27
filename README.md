# HTTP Message Signatures example

A working example of [HTTP Message Signatures (RFC 9421)](https://www.rfc-editor.org/rfc/rfc9421)
using [httpsign](https://github.com/bitdull/httpsign), Python and ML-DSA-65
post-quantum signatures.

- [Server](server/): a Flask API served by Waitress. Verifies incoming HTTP
  requests with the client's trusted public key.
- [Client](client/): signs and sends requests with its private key using
  Requests.

The applications are independently built and run in separate Docker
containers. They share no Python code or private key material.

## Run the example

With Docker and Docker Compose installed:

```sh
git clone https://github.com/nsmithuk/http-message-signatures-example.git
cd http-message-signatures-example
docker compose run --rm --build keygen
docker compose up --build --abort-on-container-exit --exit-code-from client
```

The first Compose command generates an ML-DSA-65 key pair. Docker stores the
private and public keys in separate named volumes. Only the public-key
volume is mounted into the server, and only the private-key volume is
mounted into the client. Both mounts are read-only during the demonstration.

The second command starts the server, waits for it to become healthy, then
runs the client. It stops the containers once the examples conclude. The
client checks the status and response of each request and exits with a
non-zero status if an example fails.

| Request | Expected status |
| --- | --- |
| Signed GET with a query parameter | 200 |
| Signed POST with a JSON body | 200 |
| Replay of the signed GET | 401 |
| POST body modified after signing | 401 |
| GET query modified after signing | 401 |
| Unsigned GET | 401 |
| Malformed Signature-Input | 401 |
| Signature with an unknown key ID | 401 |

To run the examples again, reuse the existing keys:

```sh
docker compose up --build --abort-on-container-exit --exit-code-from client
```

To stop and remove containers **and delete the generated demo keys**:

```sh
docker compose down --volumes
```

## What is being signed?

Both applications use the version 1 default request policies provided by
httpsign. The signature covers the method, scheme, authority, path, query
and Content-Digest (SHA-512), as well as applicable content type, content
encoding and authorisation headers.

The server independently enforces the expected coverage, signature
freshness and nonce-based replay protection. It resolves the key ID from
its locally trusted registry rather than trusting a public key or an
algorithm supplied by the caller.

## Limitations

This is an educational demonstration, not a production API. The generated
private key is unencrypted, the replay cache is in-memory and local to one
server process, and traffic uses HTTP on an isolated Docker network.
Signatures provide authenticity and integrity, not confidentiality. Use
HTTPS for real deployments, trusted key provisioning, suitable key storage
and a shared replay cache if running multiple workers or instances.

ML-DSA-65 support uses httpsign's local cryptography backend and the
`ml-dsa-65` identifier defined by
[C2SP's post-quantum HTTP message signatures specification](https://c2sp.org/httpsig-pq).
RFC 9421 itself does not define the ML-DSA algorithms.

## Licence

MIT.
