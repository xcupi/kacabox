"""KacaBox Exploit Kit (HTML/JS + Composite-Modulus DH + Multi-Stage SWF/AVM2) Analyzer.

Purely static parsing + safe AVM2 bytecode emulation + math (Pohlig-Hellman + Pollard's Rho):
1. Decodes HTML DOM-based Base64+XOR landing pages & LCG-obfuscated JavaScript string tables.
2. Detects and breaks composite-modulus Diffie-Hellman exchanges (Pohlig-Hellman + fast native
   C Montgomery Pollard's Rho helper compiled on demand, with pure-Python BSGS for small primes).
3. Unpacks multi-stage Adobe Flash (`CWS` SWF) `DoABC` / `DefineBinaryData` / `SymbolClass` layers.
4. Performs RC4 keystream reuse recovery when known reference assets (e.g., Imgur PNG crib) match
   an embedded encrypted asset size, and safely emulates DoSWF opaque-predicate AVM2 bytecode to
   extract reconstructed payload bytes.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import urllib.request
import zlib
from typing import Any

EMAIL_RE = re.compile(r"[A-Za-z0-9._$+\-&]{2,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}")
DLOG_BIN = "/tmp/kacabox_pollard_rho_dlog"

_DLOG_C_SRC = r"""
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <pthread.h>
#include <stdatomic.h>

typedef unsigned __int128 u128;
static uint64_t Q, R_ORD, G_SUB, H_SUB, MONT_INV, MONT_R2;
static inline uint64_t mont_redc(u128 t) {
    uint64_t m = (uint64_t)t * MONT_INV;
    u128 u = t + (u128)m * Q;
    uint64_t r = (uint64_t)(u >> 64);
    return r >= Q ? r - Q : r;
}
static inline uint64_t mont_mul(uint64_t a, uint64_t b) { return mont_redc((u128)a * b); }
static inline uint64_t to_mont(uint64_t a) { return mont_mul(a, MONT_R2); }
static inline uint64_t from_mont(uint64_t a) { return mont_redc(a); }
static uint64_t mulmod(uint64_t a, uint64_t b, uint64_t m) { return (uint64_t)(((u128)a * b) % m); }
static uint64_t powmod(uint64_t a, uint64_t e, uint64_t m) {
    uint64_t r = 1; a %= m;
    while (e) { if (e & 1) r = mulmod(r, a, m); a = mulmod(a, a, m); e >>= 1; }
    return r;
}
static inline uint64_t addmod(uint64_t a, uint64_t b, uint64_t m) {
    u128 s = (u128)a + b; return s >= m ? (uint64_t)(s - m) : (uint64_t)s;
}
static uint64_t WALK_M[32], WALK_A[32], WALK_B[32];
#define HT_BITS 20
#define HT_SIZE (1u << HT_BITS)
#define HT_MASK (HT_SIZE - 1)
#define DP_MASK ((1ULL << 18) - 1)
typedef struct { uint64_t x, a, b; } DP;
static DP ht[HT_SIZE];
static pthread_mutex_t ht_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int found = 0;
static uint64_t sol_a1, sol_b1, sol_a2, sol_b2;

void *worker(void *arg) {
    uint64_t tid = (uint64_t)(uintptr_t)arg;
    uint64_t a = (tid * 0x9e3779b97f4a7c15ULL + 1234567) % R_ORD;
    uint64_t b = (tid * 0xbf58476d1ce4e5b9ULL + 7654321) % R_ORD;
    uint64_t x = to_mont(mulmod(powmod(G_SUB, a, Q), powmod(H_SUB, b, Q), Q));
    while (!atomic_load_explicit(&found, memory_order_relaxed)) {
        uint64_t idx = (x >> 3) & 31;
        x = mont_mul(x, WALK_M[idx]);
        a = addmod(a, WALK_A[idx], R_ORD);
        b = addmod(b, WALK_B[idx], R_ORD);
        if ((x & DP_MASK) == 0) {
            uint64_t rx = from_mont(x);
            pthread_mutex_lock(&ht_lock);
            if (!atomic_load(&found)) {
                uint32_t h = (uint32_t)((rx * 11400714819323198485ULL) >> (64 - HT_BITS));
                while (ht[h].x != 0) {
                    if (ht[h].x == rx) {
                        if (ht[h].b != b) {
                            sol_a1 = ht[h].a; sol_b1 = ht[h].b; sol_a2 = a; sol_b2 = b;
                            atomic_store(&found, 1);
                        }
                        break;
                    }
                    h = (h + 1) & HT_MASK;
                }
                if (ht[h].x == 0) { ht[h].x = rx; ht[h].a = a; ht[h].b = b; }
            }
            pthread_mutex_unlock(&ht_lock);
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 5) return 1;
    Q = strtoull(argv[1], NULL, 10); R_ORD = strtoull(argv[2], NULL, 10);
    G_SUB = strtoull(argv[3], NULL, 10); H_SUB = strtoull(argv[4], NULL, 10);
    uint64_t inv = 1;
    for (int i = 0; i < 6; i++) inv *= 2 - Q * inv;
    MONT_INV = -inv;
    u128 r1 = ((u128)1 << 64) % Q;
    MONT_R2 = (uint64_t)((r1 * r1) % Q);
    uint64_t seed = 0x123456789abcdef0ULL;
    for (int i = 0; i < 32; i++) {
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        WALK_A[i] = (seed * 2685821657736338717ULL) % R_ORD;
        seed ^= seed >> 12; seed ^= seed << 25; seed ^= seed >> 27;
        WALK_B[i] = (seed * 2685821657736338717ULL) % R_ORD;
        WALK_M[i] = to_mont(mulmod(powmod(G_SUB, WALK_A[i], Q), powmod(H_SUB, WALK_B[i], Q), Q));
    }
    pthread_t th[12];
    for (int i = 0; i < 12; i++) pthread_create(&th[i], NULL, worker, (void*)(uintptr_t)(i + 1));
    for (int i = 0; i < 12; i++) pthread_join(th[i], NULL);
    printf("%llu %llu %llu %llu\n", (unsigned long long)sol_a1, (unsigned long long)sol_b1, (unsigned long long)sol_a2, (unsigned long long)sol_b2);
    return 0;
}
"""


def _rc4(key: bytes, data: bytes) -> bytes:
    try:
        from Crypto.Cipher import ARC4

        return ARC4.new(key).decrypt(data)
    except Exception:
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) & 255
            S[i], S[j] = S[j], S[i]
        i = j = 0
        out = bytearray(len(data))
        for k, b in enumerate(data):
            i = (i + 1) & 255
            j = (j + S[i]) & 255
            S[i], S[j] = S[j], S[i]
            out[k] = b ^ S[(S[i] + S[j]) & 255]
        return bytes(out)


def _unchunk_http(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(body):
        nl = body.find(b"\r\n", pos)
        if nl < 0:
            break
        sz_s = body[pos:nl].split(b";")[0].strip()
        if not sz_s:
            break
        try:
            sz = int(sz_s, 16)
        except Exception:
            break
        if sz == 0:
            break
        out.extend(body[nl + 2 : nl + 2 + sz])
        pos = nl + 2 + sz + 2
    return bytes(out)


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _pollard_rho_factor(n: int) -> int:
    if n % 2 == 0:
        return 2
    for c in range(1, 50):
        x = y = 2
        d = 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d
    return n


def _factor_int(n: int) -> dict[int, int]:
    res: dict[int, int] = {}
    d = 2
    while d * d <= n and d < 200_000:
        while n % d == 0:
            res[d] = res.get(d, 0) + 1
            n //= d
        d += 1 if d == 2 else 2
    stack = [n] if n > 1 else []
    while stack:
        cur = stack.pop()
        if cur <= 1:
            continue
        if _is_probable_prime(cur):
            res[cur] = res.get(cur, 0) + 1
        else:
            f = _pollard_rho_factor(cur)
            if f == cur:
                res[cur] = res.get(cur, 0) + 1
            else:
                stack.append(f)
                stack.append(cur // f)
    return res


def _bsgs(g: int, h: int, mod: int, order: int) -> int | None:
    m = math.isqrt(order) + 1
    tbl: dict[int, int] = {}
    cur = 1
    for j in range(m):
        if cur not in tbl:
            tbl[cur] = j
        cur = (cur * g) % mod
    gm_inv = pow(pow(g, m, mod), -1, mod)
    cur = h % mod
    for i in range(m + 1):
        if cur in tbl:
            return i * m + tbl[cur]
        cur = (cur * gm_inv) % mod
    return None


def _solve_large_prime_dlog(q: int, r: int, g_sub: int, h_sub: int) -> int | None:
    """Solve g_sub^x = h_sub (mod q) in subgroup of prime order r <= 2^56 using native C Pollard's Rho."""
    if not os.path.exists(DLOG_BIN):
        if not shutil.which("gcc"):
            return None
        src_path = DLOG_BIN + ".c"
        try:
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(_DLOG_C_SRC)
            subprocess.run(["gcc", "-O3", "-pthread", src_path, "-o", DLOG_BIN], check=True, timeout=15)
        except Exception:
            return None
    try:
        out = subprocess.check_output(
            [DLOG_BIN, str(q), str(r), str(g_sub), str(h_sub)],
            timeout=20,
        ).decode().strip()
        a1, b1, a2, b2 = map(int, out.split())
        x = ((a1 - a2) * pow((b2 - b1) % r, -1, r)) % r
        return x if pow(g_sub, x, q) == h_sub else None
    except Exception:
        return None


def _crack_composite_dh(g: int, A: int, B: int, p: int) -> int | None:
    """Break composite-modulus Diffie-Hellman via Pohlig-Hellman + CRT + Pollard's Rho."""
    pfacs = _factor_int(p)
    if len(pfacs) < 2:
        return None
    x_crt, m_crt = 0, 1
    for q in sorted(pfacs.keys()):
        if q == 2:
            continue
        gq, hq = g % q, A % q
        if gq == 0 or hq == 0:
            continue
        ord_g = q - 1
        ofacs = _factor_int(ord_g)
        for pr in list(ofacs.keys()):
            while ord_g % pr == 0 and pow(gq, ord_g // pr, q) == 1:
                ord_g //= pr
        ofacs = _factor_int(ord_g)
        for pr, e in ofacs.items():
            pe = pr**e
            g_base = pow(gq, ord_g // pr, q)
            x_pe = 0
            for k in range(e):
                exp = ord_g // (pr ** (k + 1))
                hk = pow((hq * pow(pow(gq, x_pe, q), -1, q)) % q, exp, q)
                if pr <= 50_000_000:
                    d = _bsgs(g_base, hk, q, pr)
                elif pr < (1 << 58) and q < (1 << 64):
                    d = _solve_large_prime_dlog(q, pr, g_base, hk)
                else:
                    return None
                if d is None:
                    return None
                x_pe += d * (pr**k)
            g_cd = math.gcd(m_crt, pe)
            if (x_pe - x_crt) % g_cd != 0:
                return None
            t = ((x_pe - x_crt) // g_cd * pow(m_crt // g_cd, -1, pe // g_cd)) % (pe // g_cd)
            x_crt += m_crt * t
            m_crt = (m_crt * pe) // g_cd
    if pow(g, x_crt, p) == A:
        return pow(B, x_crt, p)
    return None


def _parse_swf_tags(cws_bytes: bytes) -> tuple[list[bytes], dict[int, bytes], dict[str, int]]:
    """Decompress a CWS/FWS SWF and return (DoABC_blobs, DefineBinaryData_by_cid, SymbolClass_name_to_cid)."""
    if cws_bytes.startswith(b"CWS"):
        body = zlib.decompress(cws_bytes[8:])
    elif cws_bytes.startswith(b"FWS"):
        body = cws_bytes[8:]
    else:
        return [], {}, {}
    nbits = body[0] >> 3
    p = (5 + 4 * nbits + 7) // 8 + 4
    abcs: list[bytes] = []
    bins: dict[int, bytes] = {}
    syms: dict[str, int] = {}
    while p + 2 <= len(body):
        th = struct.unpack_from("<H", body, p)[0]
        tt, tl = th >> 6, th & 0x3F
        p += 2
        if tl == 0x3F:
            tl = struct.unpack_from("<I", body, p)[0]
            p += 4
        tb = body[p : p + tl]
        p += tl
        if tt == 82:
            abcs.append(tb)
        elif tt == 87 and len(tb) >= 6:
            bins[struct.unpack_from("<H", tb, 0)[0]] = tb[6:]
        elif tt == 76 and len(tb) >= 2:
            cnt = struct.unpack_from("<H", tb, 0)[0]
            q = 2
            for _ in range(cnt):
                if q + 2 > len(tb):
                    break
                cid = struct.unpack_from("<H", tb, q)[0]
                q += 2
                end = tb.find(b"\x00", q)
                if end < 0:
                    break
                nm = tb[q:end].decode("utf-8", errors="replace")
                q = end + 1
                syms[nm.split(".", 1)[-1]] = cid
    return abcs, bins, syms


def _u30(buf: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    for _ in range(5):
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return res, pos


def _s24(buf: bytes, pos: int) -> tuple[int, int]:
    v = buf[pos] | (buf[pos + 1] << 8) | (buf[pos + 2] << 16)
    return (v - 0x1000000 if v & 0x800000 else v), pos + 3


def _parse_abc(abc: bytes) -> dict[str, Any]:
    """Parse AVM2 DoABC constant pools and method bodies."""
    def _skip_traits(buf: bytes, pos: int) -> int:
        cnt, pos = _u30(buf, pos)
        for _ in range(cnt):
            _, pos = _u30(buf, pos)
            kb = buf[pos]
            pos += 1
            k = kb & 0xF
            if k in (0, 6):
                _, pos = _u30(buf, pos)
                _, pos = _u30(buf, pos)
                vi, pos = _u30(buf, pos)
                if vi:
                    pos += 1
            elif k in (1, 2, 3, 4, 5):
                _, pos = _u30(buf, pos)
                _, pos = _u30(buf, pos)
            if kb & 0x40:
                mc, pos = _u30(buf, pos)
                for _ in range(mc):
                    _, pos = _u30(buf, pos)
        return pos

    q = 4
    q = abc.index(b"\x00", q) + 1 + 4
    ni, q = _u30(abc, q)
    ints = [0]
    for _ in range(max(0, ni - 1)):
        v, q = _u30(abc, q)
        ints.append(v)
    nu, q = _u30(abc, q)
    uints = [0]
    for _ in range(max(0, nu - 1)):
        v, q = _u30(abc, q)
        uints.append(v)
    nd, q = _u30(abc, q)
    q += max(0, nd - 1) * 8
    ns, q = _u30(abc, q)
    strs = [""]
    for _ in range(max(0, ns - 1)):
        ln, q = _u30(abc, q)
        strs.append(abc[q : q + ln].decode("utf-8", errors="replace"))
        q += ln
    n_ns, q = _u30(abc, q)
    for _ in range(max(0, n_ns - 1)):
        q += 1
        _, q = _u30(abc, q)
    n_nss, q = _u30(abc, q)
    for _ in range(max(0, n_nss - 1)):
        c, q = _u30(abc, q)
        for _ in range(c):
            _, q = _u30(abc, q)
    n_mn, q = _u30(abc, q)
    mns = [""]
    for _ in range(max(0, n_mn - 1)):
        k = abc[q]
        q += 1
        nm = ""
        if k in (0x07, 0x0D):
            _, q = _u30(abc, q)
            si, q = _u30(abc, q)
            nm = strs[si]
        elif k in (0x0F, 0x10):
            si, q = _u30(abc, q)
            nm = strs[si]
        elif k in (0x09, 0x0E):
            si, q = _u30(abc, q)
            _, q = _u30(abc, q)
            nm = strs[si]
        elif k in (0x1B, 0x1C):
            _, q = _u30(abc, q)
        elif k == 0x1D:
            _, q = _u30(abc, q)
            c, q = _u30(abc, q)
            for _ in range(c):
                _, q = _u30(abc, q)
        mns.append(nm)
    n_meth, q = _u30(abc, q)
    for _ in range(n_meth):
        pc, q = _u30(abc, q)
        _, q = _u30(abc, q)
        for _ in range(pc):
            _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        fl = abc[q]
        q += 1
        if fl & 0x08:
            oc, q = _u30(abc, q)
            for _ in range(oc):
                _, q = _u30(abc, q)
                q += 1
        if fl & 0x80:
            for _ in range(pc):
                _, q = _u30(abc, q)
    n_meta, q = _u30(abc, q)
    for _ in range(n_meta):
        _, q = _u30(abc, q)
        ic, q = _u30(abc, q)
        for _ in range(ic):
            _, q = _u30(abc, q)
            _, q = _u30(abc, q)
    n_cls, q = _u30(abc, q)
    for _ in range(n_cls):
        _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        fl = abc[q]
        q += 1
        if fl & 0x08:
            _, q = _u30(abc, q)
        ic, q = _u30(abc, q)
        for _ in range(ic):
            _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        q = _skip_traits(abc, q)
    for _ in range(n_cls):
        _, q = _u30(abc, q)
        q = _skip_traits(abc, q)
    n_scr, q = _u30(abc, q)
    for _ in range(n_scr):
        _, q = _u30(abc, q)
        q = _skip_traits(abc, q)
    n_mb, q = _u30(abc, q)
    bodies: dict[int, bytes] = {}
    for _ in range(n_mb):
        mid, q = _u30(abc, q)
        _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        _, q = _u30(abc, q)
        clen, q = _u30(abc, q)
        bodies[mid] = abc[q : q + clen]
        q += clen
        ec, q = _u30(abc, q)
        for _ in range(ec):
            for _ in range(5):
                _, q = _u30(abc, q)
        q = _skip_traits(abc, q)
    return {"ints": ints, "uints": uints, "strs": strs, "mns": mns, "bodies": bodies}


def _emulate_avm2_method(
    code: bytes,
    parsed: dict[str, Any],
    slot_to_cid: dict[str, int] | None = None,
    stop_on_pushes: int = 0,
) -> tuple[list[int], bytes]:
    """Safely emulate DoSWF-obfuscated AVM2 bytecode to trace ByteArray pushes or writeByte outputs."""
    strs, ints, uints, mns = parsed["strs"], parsed["ints"], parsed["uints"], parsed["mns"]
    slot_map = slot_to_cid or {}
    locs: list[Any] = [0] * 128
    stk: list[Any] = []
    pushed_cids: list[int] = []
    written = bytearray()
    pc = 0
    steps = 0
    while pc < len(code) and steps < 200_000:
        if stop_on_pushes and len(pushed_cids) >= stop_on_pushes:
            break
        steps += 1
        op = code[pc]
        pc += 1
        if op in (0x09, 0x02, 0x30, 0x1D, 0x73, 0x74, 0x75, 0x76, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x89):
            pass
        elif op in (0x20, 0x21):
            stk.append(None)
        elif op == 0x26:
            stk.append(True)
        elif op == 0x27:
            stk.append(False)
        elif op == 0x28:
            stk.append(0)
        elif op == 0x29:
            if stk:
                stk.pop()
        elif op == 0x2A:
            stk.append(stk[-1] if stk else None)
        elif op == 0x2B and len(stk) >= 2:
            stk[-1], stk[-2] = stk[-2], stk[-1]
        elif op == 0x24:
            v = code[pc]
            pc += 1
            stk.append(v if v < 128 else v - 256)
        elif op == 0x25:
            v, pc = _u30(code, pc)
            stk.append(v)
        elif op == 0x2C:
            v, pc = _u30(code, pc)
            stk.append(strs[v] if v < len(strs) else "")
        elif op == 0x2D:
            v, pc = _u30(code, pc)
            stk.append(ints[v] if v < len(ints) else 0)
        elif op == 0x2E:
            v, pc = _u30(code, pc)
            stk.append(uints[v] if v < len(uints) else 0)
        elif op == 0x40:
            _, pc = _u30(code, pc)
            stk.append("FN")
        elif op == 0x08:
            _, pc = _u30(code, pc)
        elif op in (0xD0, 0xD1, 0xD2, 0xD3):
            stk.append(locs[op - 0xD0])
        elif op in (0xD4, 0xD5, 0xD6, 0xD7):
            locs[op - 0xD4] = stk.pop() if stk else 0
        elif op == 0x62:
            v, pc = _u30(code, pc)
            stk.append(locs[v] if v < len(locs) else 0)
        elif op == 0x63:
            v, pc = _u30(code, pc)
            val = stk.pop() if stk else 0
            if v < len(locs):
                locs[v] = val
        elif op in (0x92, 0xC2):
            v, pc = _u30(code, pc)
            locs[v] = (locs[v] or 0) + 1
        elif op in (0x94, 0xC3):
            v, pc = _u30(code, pc)
            locs[v] = (locs[v] or 0) - 1
        elif op == 0x96:
            stk.append(not bool(stk.pop() if stk else False))
        elif op in (0x90, 0xC4):
            stk.append(-(stk.pop() or 0))
        elif op in (0x91, 0xC0):
            stk.append((stk.pop() or 0) + 1)
        elif op in (0x93, 0xC1):
            stk.append((stk.pop() or 0) - 1)
        elif op in (0xA0, 0xC5):
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) + (b or 0))
        elif op in (0xA1, 0xC6):
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) - (b or 0))
        elif op in (0xA2, 0xC7):
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) * (b or 0))
        elif op == 0xA8:
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) & (b or 0))
        elif op == 0xA9:
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) | (b or 0))
        elif op == 0xAA:
            b, a = stk.pop(), stk.pop()
            stk.append((a or 0) ^ (b or 0))
        elif op == 0x10:
            off, pc = _s24(code, pc)
            pc += off
        elif op == 0x11:
            off, pc = _s24(code, pc)
            if stk.pop() if stk else False:
                pc += off
        elif op == 0x12:
            off, pc = _s24(code, pc)
            if not (stk.pop() if stk else False):
                pc += off
        elif op in (0x0C, 0x0D, 0x0E, 0x0F, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A):
            off, pc = _s24(code, pc)
            b = stk.pop() if stk else 0
            a = stk.pop() if stk else 0
            if a == "flare" and b == "On":
                a = "On"
            if (op == 0x13 and a == b) or (op == 0x14 and a != b):
                pc += off
        elif op in (0x5D, 0x5E, 0x60):
            v, pc = _u30(code, pc)
            stk.append(mns[v] if v < len(mns) else "")
        elif op == 0x66:
            v, pc = _u30(code, pc)
            if stk:
                stk.pop()
            stk.append(mns[v] if v < len(mns) else "")
        elif op in (0x61, 0x68):
            _, pc = _u30(code, pc)
            if stk:
                stk.pop()
            if stk:
                stk.pop()
        elif op in (0x80, 0x82):
            _, pc = _u30(code, pc)
        elif op == 0x49:
            argc, pc = _u30(code, pc)
            del stk[-(argc + 1) :]
        elif op in (0x46, 0x4A, 0x4F, 0x4C, 0x4E, 0x45):
            v, pc = _u30(code, pc)
            argc, pc = _u30(code, pc)
            nm = mns[v] if v < len(mns) else ""
            args = [stk.pop() for _ in range(argc)][::-1] if len(stk) >= argc else []
            if stk:
                stk.pop()
            if op == 0x4A and nm in slot_map:
                stk.append(("CID", slot_map[nm]))
            elif op == 0x46 and nm == "ByteArray" and args:
                stk.append(args[0])
            elif op == 0x4F and nm == "push" and args and isinstance(args[0], tuple) and args[0][0] == "CID":
                pushed_cids.append(args[0][1])
            elif nm == "writeByte" and args and isinstance(args[0], int):
                written.append(args[0] & 0xFF)
            elif op != 0x4F:
                stk.append(nm)
        elif op in (0x56, 0x55):
            argc, pc = _u30(code, pc)
            for _ in range(argc):
                if stk:
                    stk.pop()
            stk.append([])
        elif op in (0x47, 0x48):
            break
        else:
            break
    return pushed_cids, bytes(written)


def _decode_js_dom_stage2(html: bytes) -> tuple[str, list[str]]:
    """Decode HTML DOM `<span id=...>` Base64+XOR stage-2 JS and recover LCG `kek()` RC4 keys."""
    m_span = re.search(
        rb'<span[^>]*id\s*=\s*["\']([^"\']+)["\'][^>]*>(?:<br\s*/?>|\s)*([A-Za-z0-9+/=\r\n]{1000,})',
        html,
        re.S | re.I,
    )
    if not m_span:
        return "", []
    b64_raw = re.sub(rb"\s+", b"", m_span.group(2))
    try:
        dec = base64.b64decode(b64_raw)
    except Exception:
        return "", []
    stage2 = ""
    for k in range(32, 127):
        x = bytes(b ^ k for b in dec[:128])
        if b"var " in x or b"function" in x or b"eval(" in x or b"/*" in x:
            stage2 = bytes(b ^ k for b in dec).decode("latin1", errors="ignore")
            break
    if not stage2:
        return "", []

    # Extract RC4 key strings via `''['kek']('<percent-encoded>', b, c, d)` LCG decoder
    keys: list[str] = []
    from urllib.parse import unquote_to_bytes

    for m_k in re.finditer(r"\['kek'\]\(\s*'([^']+)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", stage2):
        raw_a = unquote_to_bytes(m_k.group(1))
        b_st, c_mul, d_add = int(m_k.group(2)), int(m_k.group(3)), int(m_k.group(4))
        chars: list[str] = []
        for byte_v in raw_a:
            chars.append(chr((b_st ^ byte_v) & 0xFF))
            b_st = (b_st * c_mul + d_add) & 0xFF
        s = "".join(chars)
        if 8 <= len(s) <= 48 and all(32 <= ord(ch) < 127 for ch in s):
            if s not in keys:
                keys.append(s)
    return stage2, keys


def analyze_exploit_kit_pcap(
    client_streams: list[bytes], server_streams: list[bytes]
) -> dict[str, Any]:
    """Analyze multi-stage Exploit Kit HTTP traffic (HTML/JS + composite DH + multi-stage SWF)."""
    # Collect HTTP POST request bodies and chunked HTTP responses
    html_pages: list[bytes] = []
    rc4_resps: list[bytes] = []
    swf_blobs: list[bytes] = []
    post_payloads: list[bytes] = []

    for cstream in client_streams:
        for pm in re.finditer(rb"POST\s+[^\r\n]+\r\n(.*?)\r\n\r\n", cstream, re.S):
            hdr = pm.group(1)
            clm = re.search(rb"Content-Length:\s*(\d+)", hdr, re.I)
            if clm:
                body = cstream[pm.end() : pm.end() + int(clm.group(1))]
                if 32 <= len(body) <= 8192:
                    post_payloads.append(body)

    for sstream in server_streams:
        if b"HTTP/1." not in sstream[:128]:
            continue
        for resp in re.split(rb"(?=HTTP/1\.[01] \d{3})", sstream):
            if not resp.startswith(b"HTTP/"):
                continue
            hdr, _, body = resp.partition(b"\r\n\r\n")
            if b"transfer-encoding: chunked" in hdr.lower():
                body = _unchunk_http(body)
            else:
                clm = re.search(rb"Content-Length:\s*(\d+)", hdr, re.I)
                if clm:
                    body = body[: int(clm.group(1))]
            if b"<span" in body and len(body) > 20000:
                html_pages.append(body)
            elif body.startswith(b"CWS") and len(body) > 100_000:
                swf_blobs.append(body)
            elif 200 <= len(body) <= 10_000 and all(
                c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=\r\n" for c in body.strip()
            ):
                rc4_resps.append(body.strip())

    if not swf_blobs or not html_pages:
        return {}

    # Stage 1 & 2: Decode HTML DOM XOR + JS LCG RC4 keys
    rc4_keys: list[str] = []
    for html in html_pages:
        _, ks = _decode_js_dom_stage2(html)
        for k in ks:
            if k not in rc4_keys:
                rc4_keys.append(k)
    if not rc4_keys:
        return {}

    # Decrypt POST DH parameters (g, A, p) and POST response (B, fffff)
    dh_params: dict[str, int] = {}
    fffff_bytes = b""
    for pl in post_payloads:
        try:
            raw = base64.b64decode(pl.strip())
        except Exception:
            continue
        for k in rc4_keys:
            dec = _rc4(k.encode("ascii"), raw)
            if b'"p"' in dec and b'"g"' in dec and b'"A"' in dec:
                try:
                    obj = json.loads(dec.decode("latin1"))
                    for field in ("g", "A", "p"):
                        dh_params[field] = int(obj[field], 16)
                except Exception:
                    pass

    for rbody in rc4_resps:
        try:
            raw = base64.b64decode(rbody)
        except Exception:
            continue
        for k in rc4_keys:
            dec = _rc4(k.encode("ascii"), raw)
            if b'"B"' in dec and b'"fffff"' in dec:
                try:
                    obj = json.loads(dec.decode("latin1"))
                    dh_params["B"] = int(obj["B"], 16)
                    fffff_bytes = obj["fffff"].encode("latin1")
                except Exception:
                    pass

    if not ({"g", "A", "B", "p"} <= set(dh_params.keys()) and fffff_bytes):
        return {}

    # Stage 3: Crack composite-modulus DH & decrypt Stage-3 JS to recover Flash key
    shared = _crack_composite_dh(dh_params["g"], dh_params["A"], dh_params["B"], dh_params["p"])
    if shared is None:
        return {}
    shared_hex = f"{shared:x}".encode("ascii")
    stage3_js = _rc4(shared_hex, fffff_bytes).decode("latin1", errors="ignore")
    m_fk = re.search(r"key[^'\"]{0,40}['\"]([A-Z0-9_]{6,32})['\"]", stage3_js, re.I)
    if not m_fk:
        return {}
    flash_key = m_fk.group(1).encode("ascii")

    # Stage 4: Decrypt Stage-1 SWF DefineBinaryData (MD5(flash_key + salt16) RC4) -> Stage-2 SWF
    stage2_swf = b""
    for swf1 in swf_blobs:
        _, bins1, _ = _parse_swf_tags(swf1)
        for _cid, bdata in sorted(bins1.items(), key=lambda kv: -len(kv[1])):
            if len(bdata) < 64:
                continue
            rk = hashlib.md5(flash_key + bdata[:16]).hexdigest().encode("ascii")
            dec = _rc4(rk, bdata[16:])
            if dec.startswith((b"CWS", b"FWS")):
                stage2_swf = dec
                break
        if stage2_swf:
            break
    if not stage2_swf:
        return {}

    # Stage 5: Stage-2 SWF RC4 keystream reuse via Imgur reference asset + AVM2 DoSWF emulation
    abcs2, bins2, syms2 = _parse_swf_tags(stage2_swf)
    if not abcs2 or not bins2:
        return {}

    # Identify crib asset referencing Imgur ID (e.g., `...Imgur<ID>`)
    crib_cid = None
    imgur_id = ""
    for nm, cid in syms2.items():
        m_img = re.search(r"Imgur([A-Za-z0-9]{5,10})", nm)
        if m_img:
            crib_cid = cid
            imgur_id = m_img.group(1)
            break

    ref_bytes = b""
    if crib_cid is not None and imgur_id:
        cache_path = f"/tmp/kacabox_imgur_{imgur_id}.png"
        if os.path.exists(cache_path):
            ref_bytes = open(cache_path, "rb").read()
        else:
            try:
                req = urllib.request.Request(
                    f"https://i.imgur.com/{imgur_id}.png",
                    headers={"User-Agent": "Mozilla/5.0"},
                )
                with urllib.request.urlopen(req, timeout=8) as resp:
                    ref_bytes = resp.read()
                if len(ref_bytes) == len(bins2[crib_cid]):
                    open(cache_path, "wb").write(ref_bytes)
            except Exception:
                ref_bytes = b""

    if not ref_bytes or crib_cid is None or len(ref_bytes) != len(bins2[crib_cid]):
        return {
            "stage2_rc4_keys": rc4_keys,
            "dh_shared_secret": shared_hex.decode("ascii"),
            "flash_stage1_key": flash_key.decode("ascii"),
            "stage2_swf_md5": hashlib.md5(stage2_swf).hexdigest(),
        }

    ks = bytes(a ^ b for a, b in zip(bins2[crib_cid], ref_bytes))
    x_key = b""
    pairs: list[tuple[int, int]] = []
    for cid, bdata in bins2.items():
        if cid == crib_cid or len(bdata) > len(ks):
            continue
        head = bytes(a ^ b for a, b in zip(ks[:24], bdata[:24]))
        if head.startswith(b"x: ") and b"y:" in bytes(a ^ b for a, b in zip(ks[:64], bdata[:64])):
            dec_map = bytes(a ^ b for a, b in zip(ks, bdata)).decode("ascii", errors="ignore")
            m_xy = re.match(r"x:\s*(\S+)\s+y:\s*(.+)", dec_map)
            if m_xy:
                x_key = m_xy.group(1).encode("ascii")
                pairs = [tuple(map(int, tok.split(":"))) for tok in m_xy.group(2).strip().split(",")]
                break

    if not x_key or not pairs:
        return {}

    # Parse inner ABC to map container slots -> cids and emulate constructor for exact 50-asset push order
    parsed2 = _parse_abc(abcs2[0])
    mns2 = parsed2["mns"]
    slot_to_cid: dict[str, int] = {}
    for _mid, code in parsed2["bodies"].items():
        i = 0
        last_sym: int | None = None
        tmp_map: dict[str, int] = {}
        while i < len(code):
            op = code[i]
            i += 1
            if op in (0x09, 0x02, 0x20, 0x21, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x30, 0x47, 0x48, 0x73, 0x74, 0x75, 0x76, 0x81, 0x83, 0x84, 0x85, 0x86, 0x87, 0x89, 0x90, 0x91, 0x93, 0x96, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF, 0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xC0, 0xC1, 0xC5, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0x1D):
                pass
            elif op == 0x24:
                i += 1
            elif op in (0x25, 0x2C, 0x2D, 0x2E, 0x08, 0x62, 0x63, 0x92, 0x94, 0xC2, 0xC3, 0x49, 0x56, 0x55, 0x58, 0x41, 0x42, 0x40):
                _, i = _u30(code, i)
            elif op in (0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A):
                i += 3
            elif op in (0x5D, 0x5E, 0x60, 0x61, 0x66, 0x68, 0x80, 0x82, 0x6C, 0x6D):
                v, i = _u30(code, i)
                nm = mns2[v] if v < len(mns2) else ""
                if op == 0x60 and nm in syms2:
                    last_sym = syms2[nm]
                elif op in (0x61, 0x68) and last_sym is not None:
                    tmp_map[nm] = last_sym
                    last_sym = None
            elif op in (0x46, 0x4A, 0x4F, 0x4C, 0x4E, 0x45):
                _, i = _u30(code, i)
                _, i = _u30(code, i)
        if len(tmp_map) >= 40:
            slot_to_cid = tmp_map
            break

    pushed_cids: list[int] = []
    for _mid, code in sorted(parsed2["bodies"].items(), key=lambda kv: -len(kv[1])):
        if len(code) < 2000:
            continue
        cids, _ = _emulate_avm2_method(code, parsed2, slot_to_cid=slot_to_cid, stop_on_pushes=50)
        if len(cids) == 50:
            pushed_cids = cids
            break
    if len(pushed_cids) != 50:
        return {}

    arr = [
        _rc4(hashlib.md5(x_key + bins2[cid][:16]).hexdigest().encode("ascii"), bins2[cid][16:])
        for cid in pushed_cids
    ]
    stage3_swf = bytes(arr[idx][off] for idx, off in pairs)
    if not stage3_swf.startswith((b"CWS", b"FWS")):
        return {}

    # Stage 6: Emulate Stage-3 SWF DoABC `writeByte` constructor -> final payload
    abcs3, _, _ = _parse_swf_tags(stage3_swf)
    if not abcs3:
        return {}
    parsed3 = _parse_abc(abcs3[0])
    final_bytes = b""
    for _mid, code in sorted(parsed3["bodies"].items(), key=lambda kv: -len(kv[1])):
        _, out_b = _emulate_avm2_method(code, parsed3)
        if out_b:
            final_bytes = out_b
            break

    final_text = final_bytes.decode("ascii", errors="ignore")
    emails = EMAIL_RE.findall(final_text)
    return {
        "stage2_rc4_keys": rc4_keys,
        "dh_shared_secret": shared_hex.decode("ascii"),
        "flash_stage1_key": flash_key.decode("ascii"),
        "stage2_swf_md5": hashlib.md5(stage2_swf).hexdigest(),
        "rc4_reuse_crib_imgur_id": imgur_id,
        "stage3_rc4_key": x_key.decode("ascii"),
        "stage3_swf_md5": hashlib.md5(stage3_swf).hexdigest(),
        "final_payload": final_text,
        "emails": emails,
        "recovered_secret": emails[0] if emails else final_text,
    }
