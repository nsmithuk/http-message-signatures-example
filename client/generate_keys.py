import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def generate_pair(name, private_path, public_path):
    if private_path.exists() and public_path.exists():
        print(f"{name}: Existing key pair retained.")
        return
    if private_path.exists() or public_path.exists():
        raise SystemExit(f"{name}: Incomplete key pair. Refusing to overwrite existing key material.")

    private_key = mldsa.MLDSA65PrivateKey.generate()

    # Create the private file with restrictive permissions from the outset.
    with os.fdopen(os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    with public_path.open("xb") as file:
        file.write(private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

    print(f"{name}: Generated an ML-DSA-65 key pair.")


def main():
    generate_pair(
        "Alice (client)",
        Path(os.environ.get("PRIVATE_KEY_PATH", "/keys/private/client.pem")),
        Path(os.environ.get("PUBLIC_KEY_PATH", "/keys/public/client.pem")),
    )
    generate_pair(
        "Bob (server)",
        Path(os.environ.get("SERVER_PRIVATE_KEY_PATH", "/keys/server-private/server.pem")),
        Path(os.environ.get("SERVER_PUBLIC_KEY_PATH", "/keys/server-public/server.pem")),
    )


if __name__ == "__main__":
    main()
