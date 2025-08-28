# client.py
# Secure end-to-end chat client with mutual authentication (Ed25519) and
# ephemeral X25519 for forward secrecy. AES-GCM used for message AEAD.
#
# Usage:
#   python client.py <server_host> <server_port> <my_username> <peer_username>
#
# Requires:
#   - keys/<my_username>_ed25519_private.pem     (from keygen.py)
#   - registry.json containing both users' Ed25519 public keys
#
# Commands during chat:
#   /quit           -> exit
#   /rekey          -> perform a fresh ephemeral handshake (new session key)

import asyncio, sys, json, os, base64, secrets, time, traceback
from dataclasses import dataclass
from typing import Optional
from typing import Tuple

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os
from cryptography.hazmat.primitives import serialization

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

with open(os.path.join(BASE_DIR, "public.pem"), "rb") as f:
    public_key = serialization.load_pem_public_key(f.read())


REGISTRY_PATH = "registry.json"
KEYS_DIR = "keys"

# ---- Utilities ----

def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))

def load_registry():
    with open(REGISTRY_PATH, "r", encoding="utf-8") as f:
        return json.load(f)

def load_my_ed25519_private(username: str) -> ed25519.Ed25519PrivateKey:
    path = os.path.join(KEYS_DIR, f"{username}_ed25519_private.pem")
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def load_peer_ed25519_public(username: str, registry: dict) -> ed25519.Ed25519PublicKey:
    pem = registry[username]["ed25519_public_pem"].encode("utf-8")
    return serialization.load_pem_public_key(pem)

def hkdf_32(shared_secret: bytes, salt: bytes, info: bytes) -> bytes:
    hk = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
    return hk.derive(shared_secret)

@dataclass
class Session:
    aesgcm: AESGCM
    send_counter: int
    recv_seen: set  # track nonces to prevent replays

def derive_session_key(my_eph_priv: x25519.X25519PrivateKey,
                       peer_eph_pub: x25519.X25519PublicKey,
                       my_id: str, peer_id: str) -> bytes:
    shared = my_eph_priv.exchange(peer_eph_pub)  # 32 bytes
    # salt: both identities sorted -> stable across both parties
    pair = "||".join(sorted([my_id, peer_id])).encode("utf-8")
    salt = hashes.Hash(hashes.SHA256()); salt.update(pair); salt = salt.finalize()
    info = b"secure-chat-v1"
    return hkdf_32(shared, salt, info)  # 32-byte key

def sign_bytes(priv: ed25519.Ed25519PrivateKey, data: bytes) -> bytes:
    return priv.sign(data)

def verify_signature(pub: ed25519.Ed25519PublicKey, data: bytes, sig: bytes):
    pub.verify(sig, data)

# ---- Client ----

class SecureChatClient:
    def __init__(self, host: str, port: int, me: str, peer: str):
        self.host = host
        self.port = port
        self.me = me
        self.peer = peer
        self.reader: Optional[asyncio.StreamReader] = None
        self.writer: Optional[asyncio.StreamWriter] = None

        self.registry = load_registry()
        if self.me not in self.registry or self.peer not in self.registry:
            raise RuntimeError("Both users must exist in registry.json")

        self.my_priv = load_my_ed25519_private(self.me)
        self.peer_pub = load_peer_ed25519_public(self.peer, self.registry)

        self.session: Optional[Session] = None
        self.pending_handshake = False

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        await self.send_json({"type": "intro", "username": self.me})
        resp = await self.read_json()
        if not (resp and resp.get("type") == "intro_ok"):
            raise RuntimeError(f"Intro failed: {resp}")

    async def send_json(self, obj: dict):
        data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.writer.write(data)
        await self.writer.drain()

    async def read_json(self) -> Optional[dict]:
        line = await self.reader.readline()
        if not line:
            return None
        try:
            return json.loads(line.decode("utf-8").strip())
        except Exception:
            return None

    async def start_handshake(self):
        # generate ephemeral X25519
        eph_priv = x25519.X25519PrivateKey.generate()
        eph_pub = eph_priv.public_key()
        eph_pub_bytes = eph_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        # sign "me||peer||eph_pub"
        context = f"{self.me}||{self.peer}||".encode("utf-8") + eph_pub_bytes
        sig = sign_bytes(self.my_priv, context)

        payload = {
            "from": self.me,
            "to": self.peer,
            "type": "handshake_init",
            "payload": {
                "eph_pub": b64e(eph_pub_bytes),
                "sig": b64e(sig),
            },
        }
        self._my_eph_priv = eph_priv  # stash until completion
        self.pending_handshake = True
        await self.send_json(payload)
        print("[handshake] init sent")

    async def handle_handshake_init(self, msg: dict):
        # peer initiated a handshake with their eph key and signature
        data = msg["payload"]
        peer_eph_pub_bytes = b64d(data["eph_pub"])
        sig = b64d(data["sig"])

        # verify signature with known peer Ed25519 public key
        context = f"{msg['from']}||{msg['to']}||".encode("utf-8") + peer_eph_pub_bytes
        try:
            verify_signature(self.peer_pub, context, sig)
        except Exception:
            print("! [handshake] signature verification failed")
            return

        # generate my eph, sign, reply
        my_eph_priv = x25519.X25519PrivateKey.generate()
        my_eph_pub = my_eph_priv.public_key()
        my_eph_pub_b = my_eph_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        my_sig = sign_bytes(self.my_priv, f"{self.me}||{self.peer}||".encode("utf-8") + my_eph_pub_b)

        # derive session key
        peer_eph_pub = x25519.X25519PublicKey.from_public_bytes(peer_eph_pub_bytes)
        key = derive_session_key(my_eph_priv, peer_eph_pub, self.me, self.peer)
        self.session = Session(aesgcm=AESGCM(key), send_counter=0, recv_seen=set())
        print("[handshake] completed (responder)")

        # respond
        resp = {
            "from": self.me,
            "to": self.peer,
            "type": "handshake_resp",
            "payload": {
                "eph_pub": b64e(my_eph_pub_b),
                "sig": b64e(my_sig),
            },
        }
        await self.send_json(resp)

    async def handle_handshake_resp(self, msg: dict):
        if not getattr(self, "_my_eph_priv", None):
            print("! [handshake] unexpected resp")
            return
        data = msg["payload"]
        peer_eph_pub_bytes = b64d(data["eph_pub"])
        sig = b64d(data["sig"])

        # verify peer signature
        context = f"{msg['from']}||{msg['to']}||".encode("utf-8") + peer_eph_pub_bytes
        try:
            verify_signature(self.peer_pub, context, sig)
        except Exception:
            print("! [handshake] signature verification failed")
            return

        peer_eph_pub = x25519.X25519PublicKey.from_public_bytes(peer_eph_pub_bytes)
        key = derive_session_key(self._my_eph_priv, peer_eph_pub, self.me, self.peer)
        self.session = Session(aesgcm=AESGCM(key), send_counter=0, recv_seen=set())
        self._my_eph_priv = None
        self.pending_handshake = False
        print("[handshake] completed (initiator)")

    def encrypt(self, plaintext: str) -> Tuple[str, str]:
        assert self.session is not None
        # Compose 12-byte nonce: 4 bytes time + 8 bytes counter (big-endian)
        t = int(time.time()) & 0xFFFFFFFF
        ctr = self.session.send_counter
        self.session.send_counter += 1
        nonce = t.to_bytes(4, "big") + ctr.to_bytes(8, "big")
        ct = self.session.aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return b64e(nonce), b64e(ct)

    def decrypt(self, nonce_b64: str, ct_b64: str) -> Optional[str]:
        assert self.session is not None
        nonce = b64d(nonce_b64)
        if nonce in self.session.recv_seen:
            return None  # replay
        self.session.recv_seen.add(nonce)
        pt = self.session.aesgcm.decrypt(nonce, b64d(ct_b64), None)
        return pt.decode("utf-8")

    async def send_secure_message(self, text: str):
        if self.session is None:
            print("! no session key; run /rekey")
            return
        nonce_b64, ct_b64 = self.encrypt(text)
        msg = {"from": self.me, "to": self.peer, "type": "msg", "nonce": nonce_b64, "body": ct_b64}
        await self.send_json(msg)

    async def recv_loop(self):
        while True:
            msg = await self.read_json()
            if msg is None:
                print("[disconnected]")
                os._exit(0)

            mtype = msg.get("type")
            if mtype == "presence":
                # optional presence updates
                continue

            if msg.get("from") != self.peer and mtype in ("handshake_init", "handshake_resp", "msg"):
                # Ignore spoofed/other-user messages
                continue

            if mtype == "handshake_init":
                await self.handle_handshake_init(msg)
            elif mtype == "handshake_resp":
                await self.handle_handshake_resp(msg)
            elif mtype == "msg":
                if self.session is None:
                    print("! received encrypted message but no session key")
                    continue
                try:
                    pt = self.decrypt(msg["nonce"], msg["body"])
                    if pt is None:
                        print("! dropped replayed message")
                    else:
                        print(f"{self.peer}: {pt}")
                except Exception:
                    print("! decryption failed")
            else:
                # Unknown messages ignored
                pass

    async def input_loop(self):
        loop = asyncio.get_running_loop()
        # initial handshake
        await self.start_handshake()

        while True:
            text = await loop.run_in_executor(None, input, "")
            if text.strip() == "/quit":
                print("bye")
                os._exit(0)
            if text.strip() == "/rekey":
                await self.start_handshake()
                continue
            await self.send_secure_message(text)

async def main():
    if len(sys.argv) != 5:
        print("Usage: python client.py <server_host> <server_port> <my_username> <peer_username>")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    me, peer = sys.argv[3], sys.argv[4]

    cli = SecureChatClient(host, port, me, peer)
    await cli.connect()
    print(f"[connected] as {me}, chatting with {peer}")
    print("Commands: /rekey, /quit")

    await asyncio.gather(cli.recv_loop(), cli.input_loop())

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except Exception:
        traceback.print_exc()
