#!/usr/bin/env python3
"""Real Linux kernel WireGuard server for testing AmiWG, without root.

The kernel's wg0 runs in a private user+network namespace. This process
opens UDP <port> on the host first, then enters the namespace and relays
datagrams between that socket and wg0's socket on 127.0.0.1:51821.

Behind the tunnel (10.8.0.1, the address from server.conf) it runs:
  TCP 5001  sink:   send data here (upload), speed printed on close
  TCP 5002  source: connect and read (download), 4 MB then close
  TCP 8080  HTTP:   GET /4mb (or /<n>k, /<n>mb) for wget and similar
and it answers ping (the kernel does).

usage: python3 test/realserver.py test/amiga/server.conf [--port 51820] [--seconds 7200]
"""
import os, sys, socket, select, subprocess, threading, time, re, argparse

ap = argparse.ArgumentParser()
ap.add_argument("conf")
ap.add_argument("--port", type=int, default=51820)
ap.add_argument("--seconds", type=int, default=7200)
args = ap.parse_args()

# --- read the server.conf written for the userspace test server
conf = open(args.conf).read()
def field(name, section):
    m = re.search(r"\[" + section + r"\](.*?)(?=\n\[|\Z)", conf, re.S)
    v = re.search(r"^\s*" + name + r"\s*=\s*(\S+)", m.group(1), re.M) if m else None
    return v.group(1) if v else None
priv = field("PrivateKey", "Interface")
addr = field("Address", "Interface")            # e.g. 10.8.0.1/24
peer = field("PublicKey", "Peer")
allowed = field("AllowedIPs", "Peer")
psk = field("PresharedKey", "Peer")
myip = addr.split("/")[0]

def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)

# --- host-side socket, opened before leaving the host's namespace
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 21)
outer.bind(("0.0.0.0", args.port))

uid, gid = os.getuid(), os.getgid()
os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
open("/proc/self/setgroups", "w").write("deny")
open("/proc/self/uid_map", "w").write(f"0 {uid} 1")
open("/proc/self/gid_map", "w").write(f"0 {gid} 1")

def sh(*cmd, inp=None):
    subprocess.run(cmd, check=True, input=inp, text=True)

keydir = os.path.dirname(os.path.abspath(args.conf))
kf = os.path.join(keydir, ".srv.key")
with open(os.open(kf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
    f.write(priv + "\n")
sh("ip", "link", "set", "lo", "up")
sh("ip", "link", "add", "wg0", "type", "wireguard")
cmd = ["wg", "set", "wg0", "private-key", kf, "listen-port", "51821",
       "peer", peer, "allowed-ips", allowed]
if psk:
    pf = os.path.join(keydir, ".srv.psk")
    with open(os.open(pf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(psk + "\n")
    cmd += ["preshared-key", pf]
sh(*cmd)
os.unlink(kf)
if psk: os.unlink(pf)
sh("ip", "addr", "add", addr, "dev", "wg0")
sh("ip", "link", "set", "wg0", "mtu", "1420", "up")

inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
inner.bind(("127.0.0.1", 0))
inner.connect(("127.0.0.1", 51821))

# --- speed servers inside the namespace
def speed(n, t):
    t = max(t, 1e-6)
    return f"{n} bytes in {t:.2f} s = {n / t / 1024:.1f} KB/s"

def sink():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((myip, 5001)); s.listen(4)
    while True:
        c, a = s.accept()
        t0 = time.time(); n = 0
        while True:
            d = c.recv(65536)
            if not d: break
            n += len(d)
        c.close()
        log("upload (Amiga -> server):", speed(n, time.time() - t0))

def source():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((myip, 5002)); s.listen(4)
    blk = bytes(range(256)) * 256
    while True:
        c, a = s.accept()
        t0 = time.time(); n = 0
        try:
            while n < 4 << 20:
                c.sendall(blk); n += len(blk)
            c.shutdown(socket.SHUT_WR)
            while c.recv(4096): pass       # wait for the Amiga to close
        except OSError:
            pass
        c.close()
        log("download (server -> Amiga):", speed(n, time.time() - t0))

def http():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((myip, 8080)); s.listen(4)
    blk = bytes(range(256)) * 256
    while True:
        c, a = s.accept()
        try:
            req = b""
            while b"\r\n\r\n" not in req:
                d = c.recv(4096)
                if not d: break
                req += d
            path = req.split(b" ")[1].decode() if req.count(b" ") >= 2 else "/4mb"
            m = re.match(r"/(\d+)(k|mb)$", path.lower())
            size = (int(m.group(1)) << (10 if m.group(2) == "k" else 20)) if m else 4 << 20
            c.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n"
                      b"Content-Length: %d\r\nConnection: close\r\n\r\n" % size)
            t0 = time.time(); n = 0
            while n < size:
                k = min(len(blk), size - n)
                c.sendall(blk[:k]); n += k
            c.shutdown(socket.SHUT_WR)
            while c.recv(4096): pass
            log(f"http GET {path}:", speed(n, time.time() - t0))
        except OSError as e:
            log("http:", e)
        c.close()

for f in (sink, source, http):
    threading.Thread(target=f, daemon=True).start()

log(f"kernel WireGuard up: {addr}, UDP {args.port} on the host; "
    f"TCP 5001 sink, 5002 source, 8080 http on {myip}")

# --- relay
amiga = None
pk_in = pk_out = 0
last_report = time.time()
end = time.time() + args.seconds
while time.time() < end:
    r, _, _ = select.select([outer, inner], [], [], 1.0)
    if outer in r:
        while True:
            try: d, a = outer.recvfrom(2048, socket.MSG_DONTWAIT)
            except BlockingIOError: break
            if a != amiga:
                log("peer at", f"{a[0]}:{a[1]}")
                amiga = a
            inner.send(d); pk_in += 1
    if inner in r:
        while True:
            try: d = inner.recv(2048, socket.MSG_DONTWAIT)
            except (BlockingIOError, ConnectionRefusedError): break
            if amiga: outer.sendto(d, amiga); pk_out += 1
    if time.time() - last_report > 60 and (pk_in or pk_out):
        hs = subprocess.run(["wg", "show", "wg0", "latest-handshakes"], capture_output=True, text=True).stdout.split()
        age = int(time.time()) - int(hs[1]) if len(hs) > 1 and hs[1] != "0" else None
        log(f"relay: {pk_in} in, {pk_out} out; last handshake "
            + (f"{age} s ago" if age is not None else "never"))
        last_report = time.time()
