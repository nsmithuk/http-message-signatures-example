# Example client

A Python application using Requests and httpsign's local cryptography backend
to sign HTTP requests with ML-DSA-65.

See [client.py](client.py) for the complete signing and sending example.

The request is prepared before signing, so the signed URL, headers and body
match the request that will actually be sent. The client adds the headers
returned by `sign()` to the prepared request and sends it without following
redirects.

[generate_keys.py](generate_keys.py) creates an ML-DSA-65 key pair. The
private key is used by the client; the public key is provided to the server
as its trusted verification key. The key ID is `example-client`.

The client reads its PEM private key from `/keys/private/client.pem`
(override with `PRIVATE_KEY_PATH`) and sends requests to `http://server:8080`
(override with `SERVER_URL`).

Run using the repository's [Docker Compose instructions](../README.md),
or build the image independently from this directory:

```sh
docker build -t httpsign-example-client .
```

The demo sends a signed greeting for Alice & Bob and a signed JSON message
from Alice to Bob, followed by unsuccessful attempts
to replay a request, modify its signed content, omit a signature or use
an unknown key ID. It checks each response and returns a non-zero exit
status if any scenario fails.
