import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def main():
    private_path = Path(os.environ.get("PRIVATE_KEY_PATH", "/keys/private/client.pem"))
    public_path = Path(os.environ.get("PUBLIC_KEY_PATH", "/keys/public/client.pem"))

    if private_path.exists() or public_path.exists():
        raise SystemExit("Key files already exist. Refusing to overwrite them.")

    private_key = mldsa.MLDSA65PrivateKey.generate()

    # Create the private file with restrictive permissions from the outset.
    with os.fdopen(os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))

    with public_path.open("xb") as file:
        file.write(private_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))

    print("Generated an ML-DSA-65 key pair.")


if __name__ == "__main__":
    main()
