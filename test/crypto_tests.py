#!/usr/bin/env python3
"""Check the C crypto core against independent implementations
(python-cryptography, PyNaCl/libsodium, hashlib) on random inputs, plus
the RFC 7748 X25519 vectors."""
import hashlib, hmac, os, random, subprocess, sys

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.poly1305 import Poly1305
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
import nacl.bindings as sod

CLI = os.path.join(os.path.dirname(__file__), '..', 'host', 'crypto-cli')
p = subprocess.Popen([CLI], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
fails = 0
count = 0


def h(b):
    return b.hex() if b else '-'


def ask(*args):
    p.stdin.write(' '.join(str(a) for a in args) + '\n')
    p.stdin.flush()
    r = p.stdout.readline().strip()
    return r


def check(name, got, want):
    global fails, count
    count += 1
    if got != want:
        fails += 1
        if fails < 20:
            print(f'FAIL {name}\n  got  {got}\n  want {want}')


rng = random.Random(1234)


def rb(n):
    return bytes(rng.getrandbits(8) for _ in range(n))


SIZES = [0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 1000, 1420, 1500]

# ChaCha20 stream (nonce 12 bytes, counter 32-bit): cryptography wants a
# 16-byte nonce = le32(counter) || nonce.
for n in SIZES:
    k, nonce, d = rb(32), rb(12), rb(n)
    ctr = rng.getrandbits(31)
    c = Cipher(algorithms.ChaCha20(k, ctr.to_bytes(4, 'little') + nonce), mode=None).encryptor()
    check(f'chacha {n}', ask('chacha', h(k), h(nonce), ctr, h(d)), h(c.update(d)))

for n in SIZES:
    k, d = rb(32), rb(n)
    check(f'poly {n}', ask('poly', h(k), h(d)), Poly1305.generate_tag(k, d).hex())

for n in SIZES:
    for adl in (0, 1, 16, 32, 45):
        k, ad, d = rb(32), rb(adl), rb(n)
        ctr = rng.getrandbits(64)
        nonce = b'\0\0\0\0' + ctr.to_bytes(8, 'little')
        want = ChaCha20Poly1305(k).encrypt(nonce, d, ad if adl else None)
        check(f'aead_enc {n}/{adl}', ask('aead_enc', h(k), ctr, h(ad), h(d)), h(want))
        check(f'aead_dec {n}/{adl}', ask('aead_dec', h(k), ctr, h(ad), h(want)), h(d))
        bad = bytearray(want)
        bad[rng.randrange(len(bad))] ^= 1 << rng.randrange(8)
        check(f'aead_dec tamper {n}/{adl}', ask('aead_dec', h(k), ctr, h(ad), h(bytes(bad))), 'FAIL')

for n in (0, 16, 32, 100):
    k, ad, d, nonce = rb(32), rb(16), rb(n), rb(24)
    want = sod.crypto_aead_xchacha20poly1305_ietf_encrypt(d, ad, nonce, k)
    check(f'xaead_enc {n}', ask('xaead_enc', h(k), h(nonce), h(ad), h(d)), h(want))
    check(f'xaead_dec {n}', ask('xaead_dec', h(k), h(nonce), h(ad), h(want)), h(d))

for n in SIZES + [2000, 4096]:
    for kl in (0, 16, 32):
        for ol in (16, 32):
            k, d = rb(kl), rb(n)
            want = hashlib.blake2s(d, key=k, digest_size=ol).hexdigest()
            check(f'b2s {n}/{kl}/{ol}', ask('b2s', ol, h(k), h(d)), want)

for n in SIZES:
    k, d = rb(32), rb(n)
    check(f'hmac {n}', ask('hmac', h(k), h(d)), hmac.new(k, d, hashlib.blake2s).hexdigest())

# RFC 7748 section 5.2
check('x25519 rfc1', ask('x25519',
      'a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4',
      'e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c'),
      'c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552')
check('x25519 rfc2', ask('x25519',
      '4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d',
      'e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493'),
      '95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957')
# Iterated: 1000 rounds of k, u = x25519(k, u), k
k = u = bytes([9] + [0] * 31)
for i in range(1000):
    r = bytes.fromhex(ask('x25519', h(k), h(u)))
    k, u = r, k
    if i == 0:
        check('x25519 iter1', k.hex(), '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079')
check('x25519 iter1000', k.hex(), '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51')

for i in range(200):
    a = X25519PrivateKey.generate()
    b = X25519PrivateKey.generate()
    araw = a.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    braw = b.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    check(f'x25519 rand {i}', ask('x25519', h(araw), h(braw)), a.exchange(b.public_key()).hex())
    # public key from the base point
    check(f'x25519 base {i}', ask('x25519', h(araw), '09' + '00' * 31),
          a.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())
# Non-canonical u (top bit set, values >= p) must be accepted and reduced.
for i in range(50):
    sk = rb(32)
    u = bytearray(rb(32))
    u[31] |= 0x80
    a = X25519PrivateKey.from_private_bytes(sk)
    want = a.exchange(X25519PublicKey.from_public_bytes(bytes(u)))
    check(f'x25519 noncanon {i}', ask('x25519', h(sk), h(bytes(u))), want.hex())
check('x25519 zero', ask('x25519', h(rb(32)), '00' * 32), 'FAIL')

p.stdin.close()
p.wait()
print(f'crypto: {count - fails}/{count} passed')
sys.exit(1 if fails else 0)
