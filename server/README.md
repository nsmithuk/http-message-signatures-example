# Example server

A Flask API running behind Waitress on port 8080.

The application loads the client's ML-DSA-65 public key at startup and
associates it with the key ID `example-client`. It rejects untrusted,
invalid, expired and replayed requests before their API handlers execute.

See [app.py](app.py) for the complete verification example. The Flask
blueprint's `before_request` hook converts the incoming request to an
httpsign `HTTPRequest`, resolves the trusted verifier and calls `verify()`.
It uses Waitress's raw request target to avoid accidentally decoding parts
of the URL before verification.

| Endpoint | Behaviour |
| --- | --- |
| `GET /health` | Unsigned health check |
| `GET /api/hello?name=Alice+%26+Bob` | Requires a valid signature; returns a greeting |
| `POST /api/echo` | Requires a valid signature; returns the submitted JSON |

The only key required is a PEM-encoded ML-DSA-65 public key at
`/keys/public/client.pem` (override with `PUBLIC_KEY_PATH`).
The server never receives the private key.

Run using the repository's [Docker Compose instructions](../README.md),
or build the image independently from this directory:

```sh
docker build -t httpsign-example-server .
```

The example assumes a direct HTTP connection; if placing a reverse proxy in
front of the server, the verifier must reconstruct the actual target URI
as seen by the client, using only trusted proxy information.
