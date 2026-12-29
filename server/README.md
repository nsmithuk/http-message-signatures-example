# Example server (Bob)

A Flask API running behind Waitress on port 8080. It verifies signed
requests and, on selected endpoints, signs its responses using ML-DSA-65.

See [app.py](app.py) for the complete example. The Flask blueprint's
`before_request` hook converts incoming requests into httpsign
`HTTPRequest` instances, resolves a trusted verifier using the key ID,
and calls `verify()` before allowing authenticated API handlers to execute.
It uses Waitress's raw request target to avoid accidentally decoding parts
of the URL before verification. The public announcement and health endpoints
do not require request verification.

The `sign_response()` helper signs the final response status, headers and
body bytes. The receipt endpoint also supplies the actual verified request
and an explicit policy requiring related request components.

| Endpoint | Request | Response |
| --- | --- | --- |
| `GET /health` | Unsigned | Unsigned health check |
| `GET /api/hello?name=Alice+%26+Bob` | Signed | Unsigned greeting |
| `POST /api/echo` | Signed | Unsigned echoed JSON |
| `GET /api/announcement` | Unsigned | Signed announcement |
| `POST /api/message` | Signed | Signed acknowledgement or application error |
| `POST /api/receipt` | Signed with request ID | Signed receipt bound to the request |

The two keys required at startup are:

| Key | Default path | Environment override |
| --- | --- | --- |
| Alice's trusted public key (`example-client`) | `/keys/public/client.pem` | `PUBLIC_KEY_PATH` |
| Bob's private key (`example-server`) | `/keys/server-private/server.pem` | `SERVER_PRIVATE_KEY_PATH` |

Bob never receives Alice's private key. The server uses a separate
in-memory replay cache to reject duplicate request nonces. Its response
signing helper is called by the appropriate API handlers, not applied
indiscriminately to every response. Request authentication failures and
framework errors may therefore be unsigned.

Run using the repository's [Docker Compose instructions](../README.md),
or build the image independently from this directory:

```sh
docker build -t httpsign-example-server .
```

The example assumes a direct HTTP connection; if placing a reverse proxy in
front of the server, the verifier must reconstruct the actual target URI
as seen by the client, using only trusted proxy information.
