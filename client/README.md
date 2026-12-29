# Example client (Alice)

A Python application using Requests and httpsign's local cryptography backend
to sign requests and verify responses with ML-DSA-65.

See [client.py](client.py) for the complete signing and verification examples:

- `run_request_examples`: signed requests, unsigned responses.
- `run_response_examples`: unsigned requests, signed responses and local
  response tampering/replay simulations.
- `run_bidirectional_examples`: signing in both directions, including a
  signed application error.
- `run_bound_examples`: binding a signed response to its original request.

The request is prepared before signing, so the signed URL, headers and body
match the request that will actually be sent. The client applies the headers
returned by `sign()` and disables redirects. For responses, it reads the
actual content bytes before automatic decoding, retains the individual
response fields, and verifies the signature before interpreting the status
or JSON body. Chapter D also retains the final outgoing request locally.

[generate_keys.py](generate_keys.py) creates independent ML-DSA-65 key pairs
for Alice (`example-client`) and Bob (`example-server`). The client only
needs the following keys at runtime:

| Key | Default path | Environment override |
| --- | --- | --- |
| Alice's private key | `/keys/private/client.pem` | `PRIVATE_KEY_PATH` |
| Bob's trusted public key | `/keys/server-public/server.pem` | `SERVER_PUBLIC_KEY_PATH` |

The client never receives Bob's private key. It keeps its own replay cache
for verified responses. In Chapter B alone it does not load Alice's private
key; in Chapter A alone it does not load Bob's public key.

The server URL defaults to `http://server:8080` (override with `SERVER_URL`).
Set `DEMO_CHAPTER` to A, B, C, D or all (the default) to select the examples.

Run using the repository's [Docker Compose instructions](../README.md),
or build the image independently from this directory:

```sh
docker build -t httpsign-example-client .
```

The client checks each expected outcome and returns a non-zero exit status
if any scenario fails.
