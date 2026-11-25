#!/usr/bin/env python3
"""Bounded Linux test of the NOID path of a built miner against local mocks only.

Usage: python3 tools/test-noid-mock.py /path/to/suprminer-fpga /path/to/checkout

A mock VU9P bridge emulates the NOID image's registers (job registers, rings with their counter
offsets, the hit FIFO, drops); its search results come from a small oracle compiled from the
checkout's algo/noid.c.  A mock parano1d-stratum-v1 pool checks every share (nonce prefix, work
domain, digest below the share target, duplicates).  Covered: --selftest pass and fail, subscribe /
authorize / notify / submit, mining.pause, a clean job switch, host verification of hits (one
corrupted hit must count as a hardware error and must not be submitted) and SIGINT exit.  An LD_PRELOAD
guard forbids USB and non-loopback connections.  It does not test a bitstream, real timing or a real pool.
"""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time

ORACLE = r'''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "algo/noid.h"
static void rd_words(const char *hex, uint32_t *w, int n) {
    for (int i = 0; i < n; i++) { char t[9]; memcpy(t, hex + 8 * i, 8); t[8] = 0; w[i] = (uint32_t) strtoul(t, NULL, 16); }
}
int main(void) {
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char cmd[16];
        if (sscanf(line, "%15s", cmd) != 1) continue;
        if (!strcmp(cmd, "SEARCH")) {
            /* SEARCH <ms+fa 32 words hex, 256 chars> <target 8 words hex> <start> <n> */
            char jw[300], tw[80]; unsigned long long start, n; uint32_t w[32], t[8]; uint8_t tb[32], d[32];
            struct noid_job j;
            if (sscanf(line, "%*s %299s %79s %llx %llu", jw, tw, &start, &n) != 4) return 2;
            rd_words(jw, w, 32); rd_words(tw, t, 8);
            for (int i = 0; i < 8; i++) for (int b = 0; b < 4; b++) tb[4 * i + b] = (uint8_t)(t[i] >> (8 * b));
            memset(&j, 0, sizeof(j));
            for (int k = 0; k < 4; k++) {
                j.ms[k].lo = w[4*k] | (uint64_t) w[4*k+1] << 32; j.ms[k].hi = w[4*k+2] | (uint64_t) w[4*k+3] << 32;
                j.fa[k].lo = w[16+4*k] | (uint64_t) w[16+4*k+1] << 32; j.fa[k].hi = w[16+4*k+2] | (uint64_t) w[16+4*k+3] << 32;
            }
            for (unsigned long long c = 0; c < n; c++) {
                uint64_t cnt = (start + c) & NOID_CNT_MASK;
                noid_job_digest(&j, cnt, d);
                if (noid_le256_lt(d, tb)) printf("%010llx %016llx\n", (unsigned long long) cnt, (unsigned long long) noid_digest_top64(d));
            }
            printf("END\n");
        } else if (!strcmp(cmd, "DIGEST")) {
            char fh[600]; uint8_t f[256], d[32];
            if (sscanf(line, "%*s %599s", fh) != 1 || noid_hex2bin(f, fh, 256)) return 2;
            noid_pow_digest(f, d);
            for (int i = 0; i < 32; i++) printf("%02x", d[i]);
            printf("\n");
        }
        fflush(stdout);
    }
    return 0;
}
'''

GUARD = r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <unistd.h>
static void denied(void) { static const char m[] = "NOID_GUARD_DENIED\n"; if (write(2, m, sizeof(m)-1) < 0) _exit(96); _exit(97); }
int libusb_init(void **ctx) { (void)ctx; denied(); return -1; }
int connect(int fd, const struct sockaddr *a, socklen_t n) {
    static int (*real)(int,const struct sockaddr*,socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "connect");
    if (!a || a->sa_family != AF_INET || ((const struct sockaddr_in *)a)->sin_addr.s_addr != htonl(INADDR_LOOPBACK)) denied();
    return real(fd, a, n);
}
'''

NAMESPACE = bytes.fromhex("a1b2c3d4e5f60718")
RINGS, RING_LEN = 3, 18
N_RING0, N_RING = 2048, 256        # counters the mock searches per run (ring 0 / others)
SHARE_BITS = 250
MAINNET = [  # (fields with field 10 zero, network target) of mainnet blocks 48700 and 48701
    ("4882730fd886c9f42cd5d46ea347fd360a840f876c3f9f3bb83d20f133c41627d925b3c93e90bbedec4182aac70e15017ac8a890e9cf5d46c2012365c49fd6b3"
     "9ed62f3692f5615c0df416128f9adea1c1156f683dbb199266eb0acb75f90bc1f987986a0000000000000000000000003cbe0000000000000000000000000000"
     "564b924bdc139702a3e289feec44eeace685495a5a0d90d7c93ec10476f05be700000000000000000000000000000000ed5704de69183bdf9058c160566e629c"
     "67d536b3ac4e0c1865224c010000000018000000000000000000000000000000465a0000000000000000000000000000fd9c0100000000000000000000000000",
     "ed5704de69183bdf9058c160566e629c67d536b3ac4e0c1865224c0100000000"),
    ("d6361dd756915445eb8a0f5340c457a9006d5c4bc580fcd623b38bdd9ff38ee75d8cecb4617abaa3c9a36c95bf7daf0b49151f9ae3a99b4a5c2a2d185775b916"
     "1f8b6f40c75ed05440ebaa195e727aad612ff9dac7119bb9b24caec59f4620ce0488986a0000000000000000000000003dbe0000000000000000000000000000"
     "76ba2f07e76c873bfa8dde35133a0c22ae76d0f452f32a847254eddf994cd8ff000000000000000000000000000000004e2a6c7185512411afae7594f499c4e4"
     "59760e10db5b1c8e024a10010000000018000000000000000000000000000000475a0000000000000000000000000000fe9c0100000000000000000000000000",
     "4e2a6c7185512411afae7594f499c4e459760e10db5b1c8e024a100100000000"),
]


def le_target(bits):
    return (1 << bits).to_bytes(32, "little")


class Oracle:
    def __init__(self, path):
        self.p = subprocess.Popen([str(path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.lock = threading.Lock()

    def search(self, job_words, target_words, start, n):
        with self.lock:
            self.p.stdin.write("SEARCH %s %s %x %d\n" % ("".join("%08x" % w for w in job_words),
                                                          "".join("%08x" % w for w in target_words), start, n))
            self.p.stdin.flush()
            hits = []
            while True:
                line = self.p.stdout.readline().strip()
                if line == "END":
                    return hits
                c, t = line.split()
                hits.append((int(c, 16), int(t, 16)))

    def digest(self, fields):
        with self.lock:
            self.p.stdin.write("DIGEST %s\n" % fields.hex())
            self.p.stdin.flush()
            return bytes.fromhex(self.p.stdout.readline().strip())

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=5)


class Server:
    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.errors = []
        self.closed = False

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()

    def loop(self):
        while not self.closed:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            self.handler(conn)
        except Exception as exc:  # reported by the main thread
            self.errors.append(repr(exc))
        finally:
            conn.close()

    def close(self):
        self.closed = True
        self.sock.close()


def lines(conn):
    buf = b""
    while True:
        data = conn.recv(65536)
        if not data:
            return
        buf += data
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode()


class Bridge:
    """The NOID image's register file as seen through the line-protocol bridge."""

    def __init__(self, oracle, fault=False):
        self.oracle, self.fault = oracle, fault
        self.regs = [0] * 48
        self.run = 0
        self.fifo, self.drops, self.counter = [], 0, 0
        self.loads, self.injected = 0, 0

    def start_search(self):
        words = self.regs[0:32]
        target = self.regs[32:40]
        start = self.regs[40] | (self.regs[41] & 0xff) << 32
        per_ring = []
        for r in range(RINGS):
            s = (start + (r << 32)) & 0xFFFFFFFFFF
            per_ring.append([(r, c, t) for c, t in self.oracle.search(words, target, s, N_RING0 if r == 0 else N_RING)])
        merged = []
        for i in range(max(len(x) for x in per_ring)):
            merged += [x[i] for x in per_ring if i < len(x)]
        if self.fault:
            merged = [(r, c, t ^ 1) for r, c, t in merged]
        # one corrupted hit in the first mining job (target 2^SHARE_BITS, counters from 0)
        if not self.fault and not self.injected and start == 0 and target == words_of(le_target(SHARE_BITS)) and merged:
            r, c, t = merged[0]
            merged.insert(1, (r, (c + 1) & 0xFFFFFFFFFF, t ^ 0x8000))
            self.injected = 1
        self.fifo = merged[:511]
        self.drops += max(0, len(merged) - 511)
        self.counter = (start + N_RING0) & 0xFFFFFFFFFF
        self.loads += 1

    def read(self, a):
        head = self.fifo[0] if self.fifo else None
        if a < 0xC0:
            return self.regs[a // 4]
        return {
            0x200: self.run, 0x204: (len(self.fifo) << 16) | (2 if self.fifo else 0) | self.run,
            0x210: head[1] & 0xFFFFFFFF if head else 0,
            0x214: (1 << 31 | head[0] << 16 | head[1] >> 32) if head else 0,
            0x218: head[2] & 0xFFFFFFFF if head else 0, 0x21C: head[2] >> 32 if head else 0,
            0x220: 0x40ED0001, 0x224: RINGS * RING_LEN, 0x228: self.counter & 0xFFFFFFFF, 0x22C: self.counter >> 32,
            0x230: self.drops, 0x234: 400000, 0x23C: 0x10, 0x248: RINGS, 0x24C: RING_LEN,
        }.get(a, 0xDEADBEEF)

    def write(self, a, v):
        if a < 0xC0:
            if not self.run:
                self.regs[a // 4] = v
        elif a == 0x200:
            was = self.run
            self.run = v & 1
            if self.run and (not was or v & 2):
                self.start_search()
        elif a == 0x208 and v & 1 and self.fifo:
            self.fifo.pop(0)

    def handle(self, conn):
        for line in lines(conn):
            p = line.split()
            if p[0] == "PING":
                out = "OK 1"
            elif p[0] == "TEMP":
                out = "OK C=41.0 VCCINT=0.720 VCCAUX=1.800 VCCBRAM=0.850"
            elif p[0] == "R":
                out = "OK %08x" % self.read(int(p[1], 16))
            elif p[0] == "RB":
                a, n = int(p[1], 16), int(p[2])
                out = "OK " + " ".join("%08x" % self.read(a + 4 * i) for i in range(n))
            elif p[0] == "W":
                self.write(int(p[1], 16), int(p[2], 16))
                out = "OK"
            elif p[0] == "WB":
                a = int(p[1], 16)
                for i, v in enumerate(p[2:]):
                    self.write(a + 4 * i, int(v, 16))
                out = "OK"
            else:
                out = "ERR unknown"
            conn.sendall((out + "\n").encode())


def words_of(b):
    return [int.from_bytes(b[4 * i:4 * i + 4], "little") for i in range(len(b) // 4)]


class Pool:
    def __init__(self, oracle):
        self.oracle = oracle
        self.jobs = {}
        self.accepted = {"A": 0, "B": 0}
        self.rejected, self.stale, self.seen = [], 0, set()
        self.phase = "A"
        self.paused_at = None
        self.send_lock = threading.Lock()
        self.connections = 0

    def job(self, name, idx):
        fields = bytes.fromhex(MAINNET[idx][0])
        jid = ("%s" % name) * 32
        self.jobs[jid] = {"name": name, "fields": fields, "domain": ("d%s" % name.lower()) * 32}
        return {"job_id": jid, "height": 48700 + idx, "clean": True, "pow_fields_hex": fields.hex(),
                "nonce_field_index": 10, "nonce_bits": 64, "nonce_prefix_hex": NAMESPACE.hex(),
                "share_target_hex": le_target(SHARE_BITS).hex(), "block_target_hex": MAINNET[idx][1],
                "work_domain_id": self.jobs[jid]["domain"], "expires_in_seconds": 60}

    def send(self, conn, obj):
        with self.send_lock:
            conn.sendall((json.dumps(obj) + "\n").encode())

    def handle(self, conn):
        for line in lines(conn):
            m = json.loads(line)
            method, ident, params = m.get("method"), m.get("id"), m.get("params")
            if method == "mining.subscribe":
                self.send(conn, {"id": ident, "error": None, "result": {"nonce_bits": 64, "protocol": "parano1d-stratum-v1",
                                                                        "session_namespace": NAMESPACE.hex()}})
            elif method == "mining.authorize":
                assert params[0].startswith("o1") and "." in params[0]
                self.connections += 1
                self.send(conn, {"id": ident, "result": True, "error": None})
                self.send(conn, {"id": None, "method": "mining.notify",
                                 "params": [self.job(self.phase, 0 if self.phase == "A" else 1)]})
            elif method == "mining.extranonce.subscribe":
                self.send(conn, {"id": ident, "result": True, "error": None})
            elif method == "mining.submit":
                assert isinstance(params, list) and len(params) == 3, params
                jid, nonce_hex, domain = params
                job = self.jobs.get(jid)
                nonce = bytes.fromhex(nonce_hex)
                assert len(nonce) == 16 and nonce[8:] == NAMESPACE, nonce_hex
                assert job and domain == job["domain"], (jid, domain)
                fields = job["fields"][:160] + nonce + job["fields"][176:]
                digest = self.oracle.digest(fields)
                key = (jid, nonce_hex)
                if job["name"] != self.phase:
                    self.stale += 1
                    self.send(conn, {"id": ident, "result": None, "error": {"code": -32000, "message": "stale share (job superseded)"}})
                elif key in self.seen or int.from_bytes(digest, "little") >= 1 << SHARE_BITS:
                    self.rejected.append((jid, nonce_hex))
                    self.send(conn, {"id": ident, "result": None, "error": {"code": -32000, "message": "rejected"}})
                else:
                    self.seen.add(key)
                    self.accepted[job["name"]] += 1
                    self.send(conn, {"id": ident, "result": True, "error": None})
                    if self.phase == "A" and self.accepted["A"] >= 10 and self.paused_at is None:
                        self.paused_at = time.monotonic()
                        self.send(conn, {"id": None, "method": "mining.pause", "params": [{"reason": "test"}]})
                        threading.Timer(1.0, self.resume, args=(conn,)).start()
            else:
                self.send(conn, {"id": ident, "result": True, "error": None})

    def resume(self, conn):
        self.phase = "B"
        self.send(conn, {"id": None, "method": "mining.notify", "params": [self.job("B", 1)]})


def run_miner(binary, temp, args, env, timeout, until=None):
    log = (temp / "miner.log").open("w+")
    p = subprocess.Popen([str(binary), *args], cwd=temp, env=env, stdin=subprocess.DEVNULL, stdout=log,
                         stderr=subprocess.STDOUT, start_new_session=True)
    deadline = time.monotonic() + timeout
    try:
        while time.monotonic() < deadline:
            if p.poll() is not None:
                break
            if until and until():
                time.sleep(0.3)
                os.killpg(p.pid, signal.SIGINT)
                p.wait(timeout=10)
                break
            time.sleep(0.05)
        else:
            raise AssertionError("deadline expired\n" + (temp / "miner.log").read_text()[-6000:])
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
            p.wait()
    log.seek(0)
    out = log.read()
    log.close()
    assert "NOID_GUARD_DENIED" not in out, out[-4000:]
    return p.returncode, out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--keep-log", type=Path, help="copy the last miner log here")
    a = parser.parse_args()
    binary, checkout = a.binary.resolve(strict=True), a.checkout.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="noid-mock-") as t:
        temp = Path(t)
        (temp / "oracle.c").write_text(ORACLE)
        (temp / "guard.c").write_text(GUARD)
        subprocess.run(["cc", "-O2", "-I", str(checkout), "-o", str(temp / "oracle"), str(temp / "oracle.c"),
                        str(checkout / "algo" / "noid.c"), "-lpthread"], check=True, timeout=60)
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-o", str(temp / "guard.so"), str(temp / "guard.c"), "-ldl"],
                       check=True, timeout=30)
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C", "LD_PRELOAD": str(temp / "guard.so")}
        oracle = Oracle(temp / "oracle")
        servers = []
        try:
            # 1. selftest against a correct image and against one whose digests are off by one bit
            for fault, want in ((False, 0), (True, 1)):
                br = Bridge(oracle, fault)
                s = Server(br.handle); s.start(); servers.append(s)
                rc, out = run_miner(binary, temp, ["-a", "noid", "--fpga", "vu9p", "--device", f"127.0.0.1:{s.port}",
                                                   "--selftest", "--no-color"], env, 120)
                assert rc == want, (fault, rc, out[-6000:])
                assert ("noid SELFTEST PASS" in out) == (not fault), out[-6000:]
                if not fault:
                    assert "block nonce OK" in out and "selftest batch" in out, out[-6000:]
                print("PASS selftest", "faulty image rejected" if fault else "clean image", flush=True)
            # 2. mining: subscribe, notify, shares, a corrupted hit, pause, clean job switch, SIGINT
            br = Bridge(oracle)
            pool = Pool(oracle)
            sb, sp = Server(br.handle), Server(pool.handle)
            sb.start(); sp.start(); servers += [sb, sp]
            rc, out = run_miner(binary, temp, ["-a", "noid", "--fpga", "vu9p", "--device", f"127.0.0.1:{sb.port}",
                                               "-o", f"stratum+tcp://127.0.0.1:{sp.port}", "-u", "o1TESTADDRESS.worker",
                                               "-p", "x", "--no-color", "--api-bind", "0", "-R", "1", "-r", "0"],
                                env, 120, until=lambda: pool.accepted["B"] >= 10)
            errors = sb.errors + sp.errors
            assert not errors, errors
            assert rc == 0, (rc, out[-6000:])
            assert pool.accepted["A"] >= 10 and pool.accepted["B"] >= 10, (pool.accepted, out[-6000:])
            assert not pool.rejected, (pool.rejected, out[-6000:])
            assert pool.connections == 1, ("unexpected reconnect", out[-6000:])
            assert len(re.findall("HARDWARE ERROR", out)) == 1, out[-6000:]
            assert "pool paused mining" in out and "NOID session namespace" in out, out[-6000:]
            print(json.dumps({"status": "PASS", "scope": "local mocks only", "accepted": pool.accepted,
                              "stale_after_switch": pool.stale, "rejected": 0, "hardware_errors_detected": 1,
                              "bridge_job_loads": br.loads}))
        finally:
            for s in servers:
                s.close()
            oracle.close()
            if a.keep_log and (temp / "miner.log").exists():
                a.keep_log.write_text((temp / "miner.log").read_text())


if __name__ == "__main__":
    main()
