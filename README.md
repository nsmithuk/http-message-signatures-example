# HTTP Message Signatures example

A working example of [HTTP Message Signatures (RFC 9421)](https://www.rfc-editor.org/rfc/rfc9421)
using [httpsign](https://github.com/bitdull/httpsign), Python and ML-DSA-65
post-quantum signatures.

- [Server](server/): Bob, a Flask API served by Waitress.
- [Client](client/): Alice, a Python application using Requests.

Both applications can sign outgoing HTTP messages and verify incoming ones.
They are independently built and run in separate Docker containers, with no
shared Python code or exchanged private key material.

## Four signing patterns

![Four signing patterns: request only, response only, both directions and a response bound to its originating request](docs/signing-patterns.svg)

- **A — Request signing only:** authenticate the caller, without signing the
  response.
- **B — Response signing only:** verify that public information came from its
  expected publisher, without authenticating the caller.
- **C — Signing both directions:** independently authenticate both messages.
- **D — Request-bound response:** authenticate both messages and establish
  that the response belongs to a particular request.

The default response policies protect the status, body and applicable
content metadata, but do not bind the response to a particular request.
Chapter D explicitly demonstrates how to require that additional protection.

## Prerequisites

- Git.
- A running Docker environment with the Docker CLI and Docker Compose v2
  (the `docker compose` command).

Start [Docker Desktop](https://www.docker.com/products/docker-desktop/),
[Colima](https://github.com/abiosoft/colima) (`colima start`), or a similar
Docker environment before running the example. On Linux, a running Docker
Engine with the CLI and Compose installed is sufficient.

Check that Docker is running and Compose is available:

```sh
docker info
docker compose version
```

## Run the example

### 1. Clone the repository (once)

```sh
git clone https://github.com/nsmithuk/http-message-signatures-example.git
cd http-message-signatures-example
```

### 2. Generate the keys (once)

From the repository directory:

```sh
docker compose run --rm --build keygen
```

This generates independent ML-DSA-65 key pairs for Alice and Bob and stores
them in four separate Docker volumes.

![Alice and Bob each hold their own private key and the other party's trusted public key](docs/key-management.svg)

Only the appropriate private and trusted public keys are mounted into each
application, read-only. The one-off key generation tool has access to all
four volumes; neither running application receives the other party's
private key.

Keys are retained between runs. The generator skips existing complete pairs
and refuses to overwrite an incomplete pair. If you previously ran the
request-only example, rerun the same command to generate Bob's keys without
replacing Alice's original keys.

### 3. Run the demonstration (repeat as often as you like)

```sh
docker compose up --build --abort-on-container-exit --exit-code-from client
```

This builds the images as needed, starts the server, waits for it to become
healthy, and runs all four chapters. Both containers stop automatically when
the demonstration finishes. The client checks every expected outcome and
exits with a non-zero status if any example fails.

Repeat this command to run the demonstration again using the existing keys.

To run just one chapter, set `DEMO_CHAPTER` to A, B, C or D. For example, to
run only the response-signing examples (in a POSIX shell):

```sh
DEMO_CHAPTER=B docker compose up --build --abort-on-container-exit --exit-code-from client
```

With no chapter specified, all 16 examples run.

## What to expect

For a visual walkthrough of all 16 examples, see
[HTTP Message Signatures in Action](https://nsmith.net/http-message-signatures-in-action).
It includes the full colour-coded output, a sequence diagram for each example,
and an explanation of why verification succeeds or fails.

The interleaved Docker Compose logs tell the story of each labelled example.
Alice describes what she prepares, signs, modifies, sends and verifies. Bob
reports key lookup, request verification, application handling, response
signing and rejection reasons. Alice prints the actual `Content-Digest` and
`Signature-Input` headers for outgoing requests and responses requiring
verification; Bob prints those headers for the responses he signs. They show
the covered components, timestamps, key ID, algorithm and nonce.

A `PASS` means the outcome matched the scenario's expectation, whether this
was acceptance or rejection. Alice pauses between sending, receiving and
moving on to the next scenario, giving the two log streams time to arrive in
sequence. Bob numbers API requests (health checks excluded); these count
actual HTTP requests, not examples, since some response tests happen locally.

For example, a signed request and signed response look like this (some
header values and request numbers are shortened for readability):

```text
client-1  | === [C1] Signed message and signed acknowledgement | expect verified HTTP 200 ===
client-1  |   SIGN       Alice signs the request using ml-dsa-65 (keyid=example-client)
client-1  |   HEADER     Content-Digest: sha-512=:...:
client-1  |   HEADER     Signature-Input: sig1=(...);created=...;keyid="example-client";...
client-1  |   SEND       POST /api/message
server-1  |   RECEIVE    [request 12] POST /api/message | ...
server-1  |   VERIFY     [request 12] Checking signature, required coverage, freshness, body digest and replay protection
server-1  |   ACCEPT     [request 12] All verification checks passed; nonce claimed. Calling API handler
server-1  |   HANDLER    [request 12] Alice's message accepted; signing the acknowledgement
server-1  |   SIGN       [request 12] Bob signs the response using ml-dsa-65 (keyid=example-server)
server-1  |   HEADER     [request 12] Content-Digest: sha-512=:...:
server-1  |   HEADER     [request 12] Signature-Input: sig1=("@status" "content-digest" "content-type");...
server-1  |   RESPOND    [request 12] HTTP 200
client-1  |   RECEIVE    Received ... body bytes (not yet trusted)
client-1  |   HEADER     Content-Digest: sha-512=:...:
client-1  |   HEADER     Signature-Input: sig1=("@status" "content-digest" "content-type");...
client-1  |   VERIFY     Alice verifies Bob's response using trusted public key (keyid=example-server)
client-1  |   ACCEPT     Response signature, required coverage, freshness, digest and nonce verified
client-1  |   RECEIVE    HTTP 200 {"from":"Bob","message":"Thank you, Alice!"}
client-1  |   PASS       Expected response received
```

Neither application prints private key material or raw signatures. Bob does
not log request bodies, query values or untrusted signature metadata. Alice's
detailed logging is intended for this demonstration, not sensitive production
traffic.

### A — Request signing only

| Example | Scenario | Expected outcome |
| --- | --- | --- |
| A1 | Signed GET with Alice & Bob in a query parameter | HTTP 200 |
| A2 | Signed POST with a message from Alice to Bob | HTTP 200 |
| A3 | Replay of the signed GET | HTTP 401 |
| A4 | Meeting time in Alice's message modified after signing | HTTP 401 |
| A5 | GET query changed from Alice to Bob after signing | HTTP 401 |
| A6 | Unsigned GET | HTTP 401 |
| A7 | Malformed Signature-Input | HTTP 401 |
| A8 | Signature with an unknown key ID | HTTP 401 |

### B — Response signing only

| Example | Scenario | Expected outcome |
| --- | --- | --- |
| B1 | Unsigned GET returning Bob's signed announcement | Verified HTTP 200 |
| B2 | Meeting time in the response modified after receipt | Rejected by Alice: content digest mismatch |
| B3 | Signature and Signature-Input removed after receipt | Rejected by Alice: missing signature |
| B4 | Previously verified response B1 presented again | Rejected by Alice: replay |

B2–B4 simulate tampering or replay locally, before handing the message to
the verifier. No additional proxy or attacker container is required.
Rejection happens on the client; it is not an HTTP 401 from the server.

### C — Signing in both directions

| Example | Scenario | Expected outcome |
| --- | --- | --- |
| C1 | Alice's signed message and Bob's signed acknowledgement | Verified HTTP 200 |
| C2 | Authenticated request with an empty message; Bob signs the business error | Verified HTTP 422 |

A verified response is authentic, not necessarily successful. Alice only
interprets the status and JSON content after verification succeeds.

### D — Signed response bound to the originating request

| Example | Scenario | Expected outcome |
| --- | --- | --- |
| D1 | Bob's signed receipt for Alice's particular request | Verified HTTP 200 |
| D2 | Valid receipt for one request presented against a different request | Rejected by Alice: invalid signature |

D2 sends two otherwise identical requests with different signed
`X-Request-ID` values. It attempts verification of the first receipt with
the second original request, before either receipt has been verified.
The failure is therefore caused by the request binding, not replay protection.
Both receipts are then verified against their own original requests as
positive controls.

## API endpoints

| Endpoint | Request | Response |
| --- | --- | --- |
| `GET /api/hello` | Signed | Unsigned |
| `POST /api/echo` | Signed | Unsigned |
| `GET /api/announcement` | Unsigned | Signed |
| `POST /api/message` | Signed | Signed |
| `POST /api/receipt` | Signed with request ID | Signed and bound to request |
| `GET /health` | Unsigned | Unsigned |

The client knows the security contract of each endpoint in advance; it
never accepts a missing signature on an endpoint that requires one.
The example signs responses produced by the relevant API handlers (including
the application-level error in C2). Request authentication failures and
framework/transport errors may be unsigned; clients requiring a signed
response fail verification rather than trusting them.

## What is being signed?

Both applications use the version 1 default policies provided by httpsign.
Request signatures cover the method, scheme, authority, path, query and
Content-Digest (SHA-512), as well as applicable content type, content
encoding and authorisation headers. Response signatures cover
`@status`, Content-Digest (SHA-512) and applicable content type and encoding.

Chapter D extends the default request signing and verification policies to
require `x-request-id`. It also extends the default response policies to
require the following originating request components:

```text
"@method";req
"@target-uri";req
"content-digest";req
"x-request-id";req
```

Bob signs those components using the actual verified request received by
the API. Alice retains the final request she sent locally, and supplies it
in `HTTPResponse.request` during response verification rather than accepting
request context from Bob's response.

Each application independently enforces required coverage, freshness and
nonce-based replay protection, using separate in-memory replay caches and
locally trusted keys.

See the [httpsign documentation](https://docs.bitdull.org/httpsign/) for the
library's signing and verification APIs and policy options.

## Clean up

Remove the containers and network, keeping the generated keys for future runs:

```sh
docker compose down
```

To also **delete the generated demo keys**:

```sh
docker compose down --volumes
```

If you delete the volumes, repeat step 2 to generate new keys before running
the example again.

## Limitations

This is an educational demonstration, not a production API. Generated
private keys are unencrypted, replay caches are in-memory and local to each
application process, and traffic uses HTTP on an isolated Docker network.
The server returns uncompressed JSON; the client requests identity encoding
and reads the response content bytes before automatic decoding. Signatures
provide authenticity and integrity, not confidentiality. Use HTTPS for real
deployments, trusted key provisioning, suitable key storage and shared replay
protection across the relevant workers or instances.

ML-DSA-65 support uses httpsign's local cryptography backend and the
`ml-dsa-65` identifier defined by
[C2SP's post-quantum HTTP message signatures specification](https://c2sp.org/httpsig-pq).
RFC 9421 itself does not define the ML-DSA algorithms.

## Licence

MIT.
