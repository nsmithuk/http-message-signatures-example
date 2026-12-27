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

This generates an ML-DSA-65 key pair and stores the private and public keys
in separate Docker volumes. Only the public-key volume is mounted into the
server, and only the private-key volume is mounted into the client. Both
mounts are read-only during the demonstration.

The keys are retained between runs. The key generator refuses to overwrite
existing keys, so there is no need to run this command again unless you have
removed the key volumes.

### 3. Run the demonstration (repeat as often as you like)

```sh
docker compose up --build --abort-on-container-exit --exit-code-from client
```

This command builds the images as needed, starts the server, waits for it
to become healthy, and runs the client. Both containers stop automatically
when the demonstration finishes. The client checks every response and exits
with a non-zero status if an example fails.

Repeat this command to run the demonstration again using the existing keys.

## What to expect

The interleaved Docker Compose output tells the story of each numbered example.
The client describes what it prepares, signs, modifies and sends. The server
reports key lookup, verification, the reason for any rejection and the HTTP
response. A `PASS` means the outcome matched the scenario's expectation, whether
that was acceptance or rejection. The server numbers its API requests locally
(health checks excluded), matching the scenario numbers during a fresh demo
run. The client pauses for half a second before sending each request, after
receiving its response and after completing the scenario. These pauses give
Docker Compose time to display the two log streams in sequence without
changing signature policy or server behaviour. Request numbers still help if
logs arrive out of order.

For example, a replay looks like this (with illustrative signature metadata):

```text
client-1  | === [3/8] Replay a previously accepted GET | expect HTTP 401 ===
client-1  |   REPLAY     Resending example 1 unchanged, including its signature and nonce
client-1  |   HEADER     Content-Digest: sha-512=:z4PhNX7vuL3xVChQ1m2AB9Yg5AULVxXcg/SpIdNs6c5H0NE8XYXysP+DGNKHfuwvY7kxvUdBeoGlODJ6+SfaPg==:
client-1  |   HEADER     Signature-Input: sig1=("@method" "@scheme" "@authority" "@path" "@query" "content-digest");created=1798398475;keyid="example-client";alg="ml-dsa-65";expires=1798398495;nonce="example-nonce-for-documentation"
client-1  |   SEND       GET /api/hello?name=Alice+%26+Bob
server-1  |   RECEIVE    [request 03] GET /api/hello | 0 body bytes | query present
server-1  |   LOOKUP     [request 03] Extracting the unverified key ID from Signature-Input
server-1  |   KEY        [request 03] Found trusted ML-DSA-65 public key (keyid=example-client)
server-1  |   VERIFY     [request 03] Checking signature, required coverage, freshness, body digest and replay protection
server-1  |   REJECT     [request 03] Nonce has already been claimed (replayed signature)
server-1  |   RESPOND    [request 03] HTTP 401
client-1  |   RECEIVE    HTTP 401 {"error":"Invalid request signature"}
client-1  |   PASS       Expected response received
```

The client summarises the generated digest and signature headers, including
the signed components, validity window and signature size. Before sending each
request, it prints the exact `Content-Digest` and `Signature-Input` headers
(or marks them as absent). This exposes the actual digest value alongside the
key ID, algorithm, timestamps and nonce. It makes it possible to compare the
original and replayed signature metadata directly, and to see the unchanged
digest sent with a tampered body.
Neither application prints private key material or raw signatures.
The server does not log request bodies, query values or untrusted signature
metadata, and its HTTP error response remains generic. The detailed client
logging is intended for the demonstration, not sensitive production traffic.

| Request | Expected status |
| --- | --- |
| Signed GET with Alice & Bob in a query parameter | 200 |
| Signed POST with a message from Alice to Bob | 200 |
| Replay of the signed GET | 401 |
| Meeting time in Alice's message modified after signing | 401 |
| GET query changed from Alice to Bob after signing | 401 |
| Unsigned GET | 401 |
| Malformed Signature-Input | 401 |
| Signature with an unknown key ID | 401 |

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
