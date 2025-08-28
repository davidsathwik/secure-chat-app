# server.py
# Minimal relay server (no plaintext access). Clients connect via TCP,
# identify themselves, and the server routes JSON messages by "to" field.
# The server does not participate in crypto; it only forwards.
#
# Start:
#   python server.py 0.0.0.0 5678

import asyncio, sys, json, traceback
from cryptography.hazmat.primitives import serialization
import os
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

clients = {}  # username -> (writer, reader)

async def send_json(writer: asyncio.StreamWriter, obj: dict):
    data = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
    writer.write(data)
    await writer.drain()

async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    username = None
    try:
        # Expect intro
        line = await reader.readline()
        if not line:
            writer.close()
            await writer.wait_closed()
            return
        try:
            intro = json.loads(line.decode("utf-8").strip())
        except Exception:
            await send_json(writer, {"type": "error", "error": "invalid_json"})
            writer.close()
            await writer.wait_closed()
            return

        if intro.get("type") != "intro" or "username" not in intro:
            await send_json(writer, {"type": "error", "error": "expected_intro"})
            writer.close()
            await writer.wait_closed()
            return

        username = str(intro["username"])
        if username in clients:
            await send_json(writer, {"type": "error", "error": "username_in_use"})
            writer.close()
            await writer.wait_closed()
            return

        clients[username] = (writer, reader)
        await send_json(writer, {"type": "intro_ok"})

        # Broadcast presence (optional)
        for u, (w, _) in clients.items():
            if u != username:
                try:
                    await send_json(w, {"type": "presence", "user": username, "event": "join"})
                except Exception:
                    pass

        # Route loop
        while True:
            line = await reader.readline()
            if not line:
                break
            try:
                msg = json.loads(line.decode("utf-8").strip())
            except Exception:
                await send_json(writer, {"type": "error", "error": "invalid_json"})
                continue

            to_user = msg.get("to")
            if not to_user or to_user not in clients:
                await send_json(writer, {"type": "error", "error": "recipient_unavailable"})
                continue

            # overwrite "from" to prevent spoofing
            msg["from"] = username
            # Forward
            target_writer, _ = clients[to_user]
            try:
                await send_json(target_writer, msg)
            except Exception:
                await send_json(writer, {"type": "error", "error": "delivery_failed"})

    except Exception:
        traceback.print_exc()
    finally:
        # Cleanup
        if username and username in clients:
            del clients[username]
            # notify others
            for u, (w, _) in list(clients.items()):
                try:
                    await send_json(w, {"type": "presence", "user": username, "event": "leave"})
                except Exception:
                    pass
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
        print(f"Disconnected: {peer} as {username}")

async def main():
    if len(sys.argv) != 3:
        print("Usage: python server.py <host> <port>")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    server = await asyncio.start_server(handle_client, host, port)
    addr = ", ".join(str(sock.getsockname()) for sock in server.sockets)
    print(f"Relay server listening on {addr}")
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main())
with open(os.path.join(BASE_DIR, "private.pem"), "rb") as f:
    private_key = serialization.load_pem_private_key(f.read(), password=None)
