#!/usr/bin/env python3
"""
linkctl — client LINK v2 en ligne de commande (TCP ou série).

Implémentation indépendante de la spécification (docs/LINK_Protocol_v2.md),
utile pour tester un device, provisionner un mot de passe ou valider un firmware.

Dépendances : pip install cryptography pyserial

Exemples :
  python tools/linkctl.py discover
  python tools/linkctl.py --tcp 127.0.0.1:5000 info
  python tools/linkctl.py --tcp 127.0.0.1:5000 setpwd monSecret
  python tools/linkctl.py --tcp 127.0.0.1:5000 --password monSecret call SETLED ON
  python tools/linkctl.py --serial /dev/ttyACM0 --password monSecret call GETTEMP
"""
import argparse
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = 0xB2
F_ENC, F_RESP, F_EVENT = 0x01, 0x02, 0x04
DISCOVERY_PORT = 47800


# ---------------------------------------------------------------- tramage --

def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def cobs_encode(data: bytes) -> bytes:
    out, block = bytearray(), bytearray()
    for b in data:
        if b == 0:
            out += bytes([len(block) + 1]) + block
            block.clear()
        else:
            block.append(b)
            if len(block) == 254:
                out += b"\xff" + block
                block.clear()
    out += bytes([len(block) + 1]) + block
    return bytes(out)


def cobs_decode(data: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(data):
        code = data[i]
        if code == 0:
            raise ValueError("COBS invalide")
        out += data[i + 1:i + code]
        i += code
        if code != 0xFF and i < len(data):
            out.append(0)
    return bytes(out)


def varint(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def encode_fields(fields) -> bytes:
    out = bytearray()
    for f in fields:
        b = f if isinstance(f, bytes) else str(f).encode()
        out += varint(len(b)) + b
    return bytes(out)


def decode_fields(body: bytes):
    fields, i = [], 0
    while i < len(body):
        n, shift = 0, 0
        while True:
            c = body[i]
            i += 1
            n |= (c & 0x7F) << shift
            shift += 7
            if not c & 0x80:
                break
        fields.append(body[i:i + n].decode(errors="replace"))
        i += n
    return fields


# ---------------------------------------------------------------- liens ----

class TcpLink:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=5)

    def write(self, data):
        self.s.sendall(data)

    def read(self):
        return self.s.recv(4096)


class SerialLink:
    def __init__(self, port, baud=115200):
        import serial  # pyserial
        self.s = serial.Serial(port, baud, timeout=5)

    def write(self, data):
        self.s.write(data)

    def read(self):
        first = self.s.read(1)
        return first + self.s.read(self.s.in_waiting)


# ---------------------------------------------------------------- client ---

class LinkError(Exception):
    pass


class LinkClient:
    def __init__(self, link, app_id, verbose=False):
        self.link, self.app_id, self.verbose = link, app_id, verbose
        self.buf = bytearray()
        self.seq = 0
        self.session = None
        self.events = []

    # -- bas niveau
    def _frames(self):
        while True:
            if 0 in self.buf:
                idx = self.buf.index(0)
                block = bytes(self.buf[:idx])
                del self.buf[:idx + 1]
                if block:
                    return block
                continue
            chunk = self.link.read()
            if not chunk:
                raise LinkError("connexion fermée")
            self.buf += chunk

    def request_v1(self, *fields):
        self.link.write(("\x1f".join(("LINK",) + fields) + "\0").encode())
        while True:
            block = self._frames()
            if block.startswith(b"LINK\x1f"):
                return block.decode(errors="replace").split("\x1f")[1:]

    def request(self, command, *args):
        self.seq = (self.seq % 0xFFFF) + 1
        body = encode_fields([self.app_id, command, *args])
        s = self.session
        flags = 0
        if s:
            flags = F_ENC
            s["ctr_tx"] += 1
            ctr = struct.pack("<I", s["ctr_tx"])
            hdr = struct.pack("<BBHH", MAGIC, flags, self.seq, len(body) + 20)
            ct = AESGCM(s["k_tx"]).encrypt(self._iv(s["iv_tx"], s["ctr_tx"]), body, hdr + ctr)
            frame = hdr + ctr + ct
        else:
            frame = struct.pack("<BBHH", MAGIC, flags, self.seq, len(body)) + body
        frame += struct.pack("<H", crc16(frame))
        if self.verbose:
            print(f">> {command} {args} ({'chiffré' if s else 'clair'})", file=sys.stderr)
        self.link.write(cobs_encode(frame) + b"\0")
        while True:
            block = self._frames()
            if block.startswith(b"LINK\x1f"):
                continue
            fields, flags, seq = self._decode(block)
            if fields is None:
                continue
            if flags & F_EVENT:
                self.events.append(fields)
                continue
            if seq == self.seq:
                if self.verbose:
                    print(f"<< {fields[2:]}", file=sys.stderr)
                return fields[3:]

    @staticmethod
    def _iv(base, ctr):
        return base[:8] + bytes(a ^ b for a, b in zip(base[8:], struct.pack(">I", ctr)))

    def _decode(self, block):
        f = cobs_decode(block)
        if len(f) < 8 or f[0] != MAGIC:
            return None, 0, 0
        _, flags, seq, blen = struct.unpack("<BBHH", f[:6])
        if len(f) != 8 + blen or crc16(f[:6 + blen]) != struct.unpack("<H", f[6 + blen:])[0]:
            return None, 0, 0
        body = f[6:6 + blen]
        if flags & F_ENC:
            s = self.session
            ctr = struct.unpack("<I", body[:4])[0]
            if not s or ctr <= s["ctr_rx"]:
                return None, 0, 0
            body = AESGCM(s["k_rx"]).decrypt(self._iv(s["iv_rx"], ctr), body[4:], f[:6] + body[:4])
            s["ctr_rx"] = ctr
        return decode_fields(body), flags, seq

    # -- haut niveau
    def hello(self, expected_fp=None):
        priv = ec.generate_private_key(ec.SECP256R1())
        ce_pub = priv.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint)
        cn = os.urandom(16)
        self.session = None
        r = self.request("HELLO", "2", ce_pub.hex(), cn.hex())
        if r[0] == "ERR":
            raise LinkError(f"HELLO refusé : {r}")
        _, de_hex, dn_hex, ds_hex, kdf, salt_hex, iters, prov, sig_hex = r[:9]
        de_pub, dn, ds_pub = bytes.fromhex(de_hex), bytes.fromhex(dn_hex), bytes.fromhex(ds_hex)
        salt, iters, prov = bytes.fromhex(salt_hex), int(iters), int(prov)
        fp = hashlib.sha256(ds_pub).digest()[:8].hex()
        if expected_fp and fp != expected_fp.lower():
            raise LinkError(f"empreinte inattendue {fp} (attendu {expected_fp}) — MITM ?")

        app = self.app_id.encode()
        th = hashlib.sha256(b"LINKv2/HS" + bytes([len(app)]) + app + ce_pub + cn + de_pub + dn +
                            ds_pub + bytes([len(kdf)]) + kdf.encode() + salt +
                            struct.pack(">I", iters) + bytes([prov])).digest()
        sig = bytes.fromhex(sig_hex)
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ds_pub)
        from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                   th, ec.ECDSA(Prehashed(hashes.SHA256())))
        z = priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), de_pub))
        okm = HKDF(hashes.SHA256(), 56, th, b"LINKv2 session keys").derive(z)
        self.session = dict(th=th, k_tx=okm[:16], k_rx=okm[16:32], iv_tx=okm[32:44], iv_rx=okm[44:56],
                            ctr_tx=0, ctr_rx=0, salt=salt, iters=iters, prov=prov, fp=fp)
        return self.session

    def _key(self, password, salt, iters):
        return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iters, 32)

    def _proof(self, key, label):
        return hmac.new(key, label + self.session["th"], hashlib.sha256).hexdigest()

    def auth(self, password):
        s = self.session
        return self.request("AUTH", self._proof(self._key(password, s["salt"], s["iters"]), b"LINKv2/AUTH"))

    def setpwd(self, password, iters=100_000):
        salt = os.urandom(16)
        return self.request("SETPWD", salt.hex(), str(iters), self._key(password, salt, iters).hex())

    def chpwd(self, old, new, iters=100_000):
        s = self.session
        old_proof = self._proof(self._key(old, s["salt"], s["iters"]), b"LINKv2/CHPWD")
        salt = os.urandom(16)
        return self.request("CHPWD", old_proof, salt.hex(), str(iters), self._key(new, salt, iters).hex())


def discover(timeout=1.5, port=DISCOVERY_PORT):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.2)
    for addr in ("255.255.255.255", "127.0.0.1"):
        try:
            s.sendto(b"LINK\x1fDISCOVER\0", (addr, port))
        except OSError:
            pass
    found, end = {}, time.time() + timeout
    while time.time() < end:
        try:
            data, (ip, _) = s.recvfrom(1024)
        except socket.timeout:
            continue
        parts = data.rstrip(b"\0").decode(errors="replace").split("\x1f")
        if len(parts) >= 4 and parts[2] == "RETURN" and parts[3] == "DISCOVER":
            info = dict(p.split("=", 1) for p in parts[4:] if "=" in p)
            found[(ip, info.get("UID"))] = dict(ip=ip, app=parts[1], **info)
    return list(found.values())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tcp", help="hôte:port")
    ap.add_argument("--serial", help="port série (ex. /dev/ttyACM0, COM3)")
    ap.add_argument("--app", default="DRAGON")
    ap.add_argument("--password")
    ap.add_argument("--fp", help="empreinte attendue (épinglage strict)")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("action", choices=["discover", "info", "setpwd", "chpwd", "call", "events"])
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()

    if a.action == "discover":
        for d in discover():
            print(d)
        return

    if a.tcp:
        host, port = a.tcp.rsplit(":", 1)
        link = TcpLink(host, int(port))
    elif a.serial:
        link = SerialLink(a.serial)
    else:
        ap.error("--tcp ou --serial requis")

    c = LinkClient(link, a.app, a.verbose)
    if a.action == "info":
        print("GETV (v1) :", c.request_v1(a.app, "GETV"))
        s = c.hello(a.fp)
        print(f"Session sécurisée OK — empreinte {s['fp']}, provisionné={s['prov']}")
        return

    s = c.hello(a.fp)
    if a.action == "setpwd":
        print("SETPWD :", c.setpwd(a.args[0]))
        return
    if a.password:
        r = c.auth(a.password)
        if r[0] != "OK":
            sys.exit(f"AUTH refusé : {r}")
    if a.action == "chpwd":
        print("CHPWD :", c.chpwd(a.password, a.args[0]))
    elif a.action == "call":
        print(c.request(a.args[0], *a.args[1:]))
    elif a.action == "events":
        print(c.request("SUBSCRIBE"))
        while True:
            try:
                c.request("PING")
            except KeyboardInterrupt:
                return
            for e in c.events:
                print("EVENT", e[1:])
            c.events.clear()
            time.sleep(1)


if __name__ == "__main__":
    main()
