# Python 3.10+ · Flask · сервер-ретранслятор: хранит публичные ключи и зашифрованные пакеты
# здесь НЕТ ни приватных ключей, ни расшифровки: сервер не может прочитать ни одного сообщения
import base64
import hashlib
import os
import re
import secrets
import threading
import time

from flask import Flask, jsonify, request, send_from_directory

app = Flask(__name__, static_folder="static")

NAME_RE = re.compile(r"^[a-z0-9_]{2,32}$")
MAX_FIELD = 4096

lock = threading.Lock()
pubkeys: dict[str, bytes] = {}      # имя -> публичный ключ (DER)
inbox: dict[str, list[dict]] = {}   # имя -> очередь пакетов
server_log: list[dict] = []         # всё, что видел сервер


def short(data: bytes, n: int = 16) -> str:
    h = data.hex()
    return h if len(h) <= n * 2 else h[: n * 2] + "…"


def b64(value) -> bytes:
    if not isinstance(value, str) or len(value) > MAX_FIELD:
        raise ValueError("bad field")
    return base64.b64decode(value, validate=True)


@app.get("/")
def index():
    return send_from_directory("static", "index.html")


@app.get("/api/session")
def new_session():
    # изолирует разные вкладки/визиты друг от друга: каждая получает свой префикс
    # имён (room_alice/room_bob) вместо общих "alice"/"bob", чтобы регистрация
    # из одной вкладки не затирала ключи и инбокс другой
    return jsonify({"room": secrets.token_hex(4)})


@app.post("/api/register")
def register():
    body = request.get_json(force=True, silent=True) or {}
    name = body.get("name")
    try:
        der = b64(body.get("public_key"))
    except ValueError:
        return jsonify({"error": "bad public_key"}), 400
    if not isinstance(name, str) or not NAME_RE.match(name) or not 100 < len(der) < 1024:
        return jsonify({"error": "bad request"}), 400
    with lock:
        pubkeys[name] = der          # демо: при перезапуске клиента ключ заменяется новым
        inbox[name] = []
    return jsonify({"name": name, "fingerprint": hashlib.sha256(der).hexdigest()[:16]})


@app.get("/api/pubkey/<name>")
def pubkey(name):
    with lock:
        der = pubkeys.get(name)
    if der is None:
        return jsonify({"error": "unknown user"}), 404
    return jsonify({"name": name, "public_key": base64.b64encode(der).decode(),
                    "fingerprint": hashlib.sha256(der).hexdigest()[:16]})


@app.get("/api/keys")
def keys():
    with lock:
        return jsonify({n: hashlib.sha256(d).hexdigest()[:16] for n, d in pubkeys.items()})


@app.post("/api/send")
def send():
    body = request.get_json(force=True, silent=True) or {}
    try:
        sender, receiver = body["from"], body["to"]
        key, nonce, ct, tag = (b64(body[k]) for k in ("key", "nonce", "ct", "tag"))
    except (KeyError, ValueError):
        return jsonify({"error": "bad packet"}), 400
    if not (isinstance(sender, str) and isinstance(receiver, str) and NAME_RE.match(sender) and NAME_RE.match(receiver)):
        return jsonify({"error": "bad names"}), 400
    if len(nonce) != 12 or len(tag) != 16 or not ct:
        return jsonify({"error": "bad lengths"}), 400

    # имитация атакующего в сети (чекбокс в демо): меняем один бит шифротекста в пути.
    # сервер при этом всё равно ничего не знает о содержимом
    if bool(body.get("tamper")):
        broken = bytearray(ct)
        broken[0] ^= 0x01
        ct = bytes(broken)

    with lock:
        if receiver not in pubkeys:
            return jsonify({"error": "unknown receiver"}), 404
        packet = {"from": sender, "to": receiver, "key": base64.b64encode(key).decode(),
                  "nonce": base64.b64encode(nonce).decode(), "ct": base64.b64encode(ct).decode(),
                  "tag": base64.b64encode(tag).decode()}
        inbox.setdefault(receiver, []).append(packet)
        entry = {"from": sender, "to": receiver, "encrypted_key": short(key, 12), "nonce": short(nonce, 12),
                 "ciphertext": short(ct, 16), "tag": short(tag, 16), "size": len(key) + len(nonce) + len(ct) + len(tag),
                 "time": time.strftime("%H:%M:%S")}
        server_log.append(entry)
    return jsonify({"ok": True, "entry": entry})


@app.get("/api/inbox/<name>")
def get_inbox(name):
    with lock:
        packets, inbox[name] = inbox.get(name, []), []
    return jsonify(packets)


@app.get("/api/server-log")
def get_log():
    with lock:
        return jsonify(list(server_log))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"открой http://127.0.0.1:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)