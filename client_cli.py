# Python 3.10+ · консольный клиент · запуск: python client_cli.py alice   (в другом окне: python client_cli.py bob)
# приватный ключ создаётся здесь и никуда не отправляется; наружу уходит только публичный
import argparse
import base64
import json
import sys
import threading
import time
import urllib.error
import urllib.request

import crypto_core as cc


def call(server: str, path: str, body: dict | None = None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(server + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())


def poll(server: str, me: str, private, stop: threading.Event):
    while not stop.is_set():
        try:
            for raw in call(server, f"/api/inbox/{me}"):
                try:
                    text = cc.decrypt_message(cc.Packet.from_wire(raw), private)
                    print(f"\r[{raw['from']}] {text}\n> ", end="", flush=True)
                except cc.DecryptionError:
                    print(f"\r[{raw['from']}] ОТКЛОНЕНО: тег GCM не совпал, данные изменены\n> ", end="", flush=True)
        except (urllib.error.URLError, OSError):
            pass
        stop.wait(1.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("--server", default="http://127.0.0.1:5000")
    args = ap.parse_args()
    me, server = args.name.lower(), args.server.rstrip("/")

    private, public = cc.generate_keypair()
    der = cc.public_der(public)
    info = call(server, "/api/register", {"name": me, "public_key": base64.b64encode(der).decode()})
    print(f"вы: {me} · отпечаток ключа {info['fingerprint']} · приватный ключ остался в памяти этого процесса")
    print("формат: имя: текст   (пример: bob: привет), выход: /q\n")

    stop = threading.Event()
    threading.Thread(target=poll, args=(server, me, private, stop), daemon=True).start()
    try:
        while True:
            line = input("> ").strip()
            if line == "/q":
                break
            if ":" not in line:
                continue
            to, text = (s.strip() for s in line.split(":", 1))
            try:
                pk = call(server, f"/api/pubkey/{to}")
            except urllib.error.HTTPError:
                print(f"пользователь {to!r} не найден")
                continue
            peer_der = base64.b64decode(pk["public_key"])
            packet = cc.encrypt_message(text, me, to, cc.load_public_der(peer_der))
            call(server, "/api/send", packet.to_wire())
            print(f"  отправлено: ключ {len(packet.enc_key)} Б + nonce + шифротекст {len(packet.ciphertext)} Б + тег (получатель {pk['fingerprint']})")
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop.set()


if __name__ == "__main__":
    sys.exit(main())
