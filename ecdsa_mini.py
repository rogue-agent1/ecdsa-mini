#!/usr/bin/env python3
"""ecdsa_mini - ECDSA on secp256k1."""
import argparse, hashlib, secrets, sys

# secp256k1 parameters
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

def modinv(a, m):
    if a < 0: a = a % m
    g, x, _ = extended_gcd(a, m)
    return x % m

def extended_gcd(a, b):
    if a == 0: return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x

def point_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and y1 != y2: return None
    if x1 == x2: m = (3 * x1 * x1) * modinv(2 * y1, P) % P
    else: m = (y2 - y1) * modinv(x2 - x1, P) % P
    x3 = (m * m - x1 - x2) % P
    y3 = (m * (x1 - x3) - y1) % P
    return (x3, y3)

def scalar_mult(k, point):
    result = None; addend = point
    while k:
        if k & 1: result = point_add(result, addend)
        addend = point_add(addend, addend); k >>= 1
    return result

def sign(privkey, msg):
    z = int(hashlib.sha256(msg.encode()).hexdigest(), 16)
    while True:
        k = secrets.randbelow(N - 1) + 1
        x, _ = scalar_mult(k, (Gx, Gy))
        r = x % N
        if r == 0: continue
        s = (modinv(k, N) * (z + r * privkey)) % N
        if s == 0: continue
        return r, s

def verify(pubkey, msg, r, s):
    z = int(hashlib.sha256(msg.encode()).hexdigest(), 16)
    w = modinv(s, N)
    u1 = (z * w) % N; u2 = (r * w) % N
    pt = point_add(scalar_mult(u1, (Gx, Gy)), scalar_mult(u2, pubkey))
    return pt is not None and pt[0] % N == r

def main():
    p = argparse.ArgumentParser(description="ECDSA secp256k1")
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("keygen")
    s = sub.add_parser("sign"); s.add_argument("key"); s.add_argument("message")
    v = sub.add_parser("verify"); v.add_argument("pubx"); v.add_argument("puby"); v.add_argument("message"); v.add_argument("r"); v.add_argument("s")
    sub.add_parser("demo")
    a = p.parse_args()
    if a.cmd == "keygen":
        priv = secrets.randbelow(N - 1) + 1
        pub = scalar_mult(priv, (Gx, Gy))
        print(f"Private: {priv:064x}")
        print(f"Public X: {pub[0]:064x}")
        print(f"Public Y: {pub[1]:064x}")
    elif a.cmd == "sign":
        r, s = sign(int(a.key, 16), a.message)
        print(f"r: {r:064x}"); print(f"s: {s:064x}")
    elif a.cmd == "verify":
        ok = verify((int(a.pubx,16),int(a.puby,16)), a.message, int(a.r,16), int(a.s,16))
        print(f"Valid: {ok}")
    elif a.cmd == "demo":
        priv = secrets.randbelow(N - 1) + 1
        pub = scalar_mult(priv, (Gx, Gy))
        msg = "Hello ECDSA!"
        r, s = sign(priv, msg)
        ok = verify(pub, msg, r, s)
        print(f"Message: {msg}")
        print(f"Signature valid: {ok}")
        ok2 = verify(pub, "tampered", r, s)
        print(f"Tampered valid: {ok2}")
    else: p.print_help()

if __name__ == "__main__": main()
