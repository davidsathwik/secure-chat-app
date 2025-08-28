# keygen.py
# Usage:
#   python keygen.py <username>
# Generates an Ed25519 identity keypair for <username>.
# - Saves private key to: keys/<username>_ed25519_private.pem
# - Writes/updates registry.json with the user's public key (PEM)
#
# NOTE: Share ONLY the public key (registry.json) with peers.

import sys, os, json
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

REGISTRY_PATH = "registry.json"
KEYS_DIR = "keys"

def ensure_dirs():
    os.makedirs(KEYS_DIR, exist_ok=True)

def load_registry():
    if not os.path.exists(REGISTRY_PATH):
        return {}
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return {}

def save_registry(reg):
    with open(REGISTRY_PATH, "w", encoding="utf-8") as f:
        json.dump(reg, f, indent=2)

def main():
    if len(sys.argv) != 2:
        print("Usage: python keygen.py <username>")
        sys.exit(1)
    username = sys.argv[1].strip()
    if not username:
        print("Username cannot be empty.")
        sys.exit(1)

    ensure_dirs()

    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    # Save private key (unencrypted PEM for demo; encrypt in real deployments).
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_path = os.path.join(KEYS_DIR, f"{username}_ed25519_private.pem")
    with open(priv_path, "wb") as f:
        f.write(priv_pem)

    # Public key PEM
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    reg = load_registry()
    reg[username] = {"ed25519_public_pem": pub_pem}
    save_registry(reg)

    print(f"Generated Ed25519 keys for '{username}'.")
    print(f"Private key: {priv_path}")
    print(f"Public key written to registry.json")

if __name__ == "__main__":
    main()
