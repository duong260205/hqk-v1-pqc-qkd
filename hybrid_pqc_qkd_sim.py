#!/usr/bin/env python3
"""HQK-v1 protocol simulator and command-line experiments.

The mock engine emulates KEM/signature operations at the specified byte sizes.
QKD keys are sampled locally; the model does not include optical hardware.
"""
import argparse
import base64
import contextlib
import hashlib
import hmac
import importlib.util
import json
import math
import secrets
import statistics
import struct
import sys
import time
import unittest
import uuid

EK, CT, SIG, QID = 1184, 1088, 3309, 36
A, B = b"A" * 32, b"B" * 32
SUITE, POLICY, MODE = 1, 1, 1  # hybrid required / hybrid selected

class Abort(Exception):
    pass

def mac(k, m):
    return hmac.new(k, m, hashlib.sha256).digest()

def sha(m):
    return hashlib.sha384(m).digest()

def vec(b):
    if len(b) > 65535:
        raise Abort("oversized vector")
    return struct.pack("!H", len(b)) + b

def encode(*fields):
    """Tuple encoding: each field is a u16-length-prefixed byte string."""
    return b"".join(vec(x) for x in fields)

def packet(kind, body):
    return struct.pack("!HBBI", 1, kind, 0, len(body)) + body

def unpack(raw, kind):
    if len(raw) < 8:
        raise Abort("short header")
    v, t, flags, n = struct.unpack("!HBBI", raw[:8])
    if (v, t, flags, n) != (1, kind, 0, len(raw) - 8):
        raise Abort("noncanonical header")
    return raw[8:]

class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0
    def take(self, n):
        if self.pos + n > len(self.data):
            raise Abort("truncated body")
        out = self.data[self.pos:self.pos+n]
        self.pos += n
        return out
    def vector(self):
        return self.take(struct.unpack("!H", self.take(2))[0])
    def end(self):
        if self.pos != len(self.data):
            raise Abort("trailing bytes")

def expand(prk, info, size=32):
    """RFC 5869 HKDF-Expand with SHA-256 (PRK already pseudorandom)."""
    if not 0 < size <= 255 * 32:
        raise ValueError("invalid expansion length")
    out, prev = b"", b""
    for i in range(1, (size + 31)//32 + 1):
        prev = mac(prk, prev + info + bytes([i]))
        out += prev
    return out[:size]

def dual_prf(q, p, c):
    if len(q) != 32 or len(p) != 32:
        raise Abort("component secret length")
    return bytes(x ^ y for x, y in zip(mac(q, b"QKD" + c), mac(p, b"PQC" + c)))

def schedule(q, p, c):
    master = dual_prf(q, p, c)
    return {label: expand(master, encode(b"HQK-v1", label.encode(), c))
            for label in ("finished-A", "finished-B", "traffic-AB", "traffic-BA")}

class MockEngine:
    name = "MockCryptoEngine"
    def __init__(self):
        self.signkeys = {A: secrets.token_bytes(32), B: secrets.token_bytes(32)}
    def keygen(self):
        ek = secrets.token_bytes(EK)
        return ek, ek
    def encaps(self, ek):
        if len(ek) != EK:
            raise Abort("encapsulation key size")
        ct = secrets.token_bytes(CT)
        return ct, mac(sha(ek), ct)
    def decaps(self, dk, ct):
        return mac(sha(dk), ct)
    def sign(self, who, kind, data):
        # Shared verification secret: NOT a digital signature.
        return hashlib.shake_256(mac(self.signkeys[who], bytes([kind]) + data)).digest(SIG)
    def verify(self, who, kind, data, sig):
        return len(sig) == SIG and hmac.compare_digest(self.sign(who, kind, data), sig)
    def release(self, dk):
        pass
    def close(self):
        self.signkeys.clear()

class OQSEngine:
    name = "liboqs_ML-KEM-768_ML-DSA-65"
    def __init__(self, oqs):
        self.oqs = oqs
        self.signers, self.public = {}, {}
        try:
            for who in (A, B):
                obj = oqs.Signature("ML-DSA-65")
                self.signers[who] = obj
                self.public[who] = obj.generate_keypair()
                if len(self.public[who]) != 1952:
                    raise RuntimeError("unexpected ML-DSA public-key size")
        except Exception:
            self.close()
            raise
    def keygen(self):
        obj = self.oqs.KeyEncapsulation("ML-KEM-768")
        try:
            ek = obj.generate_keypair()
            if len(ek) != EK:
                raise RuntimeError("unexpected encapsulation key size")
            return ek, obj
        except Exception:
            obj.free()
            raise
    def encaps(self, ek):
        with self.oqs.KeyEncapsulation("ML-KEM-768") as obj:
            ct, key = obj.encap_secret(ek)
        if len(ct) != CT or len(key) != 32:
            raise RuntimeError("unexpected ML-KEM sizes")
        return ct, key
    def decaps(self, dk, ct):
        return dk.decap_secret(ct)
    def sign(self, who, kind, data):
        # Explicit message-domain prefix; empty native ML-DSA context.
        sig = self.signers[who].sign(encode(b"HQK-v1/sign", bytes([kind]), data))
        if len(sig) != SIG:
            raise RuntimeError("unexpected ML-DSA signature size")
        return sig
    def verify(self, who, kind, data, sig):
        if len(sig) != SIG:
            return False
        with self.oqs.Signature("ML-DSA-65") as obj:
            return obj.verify(encode(b"HQK-v1/sign", bytes([kind]), data), sig, self.public[who])
    def release(self, dk):
        dk.free()
    def close(self):
        for obj in self.signers.values():
            obj.free()
        self.signers.clear()

def select_engine(mode):
    if mode == "mock":
        return MockEngine(), "explicit mock selection"
    try:
        if importlib.util.find_spec("oqs") is None:
            raise ImportError("liboqs-python not installed")
        # Do not allow liboqs-python to auto-download/build a missing library.
        import os
        import ctypes
        import ctypes.util
        import platform
        from pathlib import Path
        root = Path(os.environ.get("OQS_INSTALL_PATH", str(Path.home() / "_oqs")))
        candidates = [ctypes.util.find_library("oqs"), ctypes.util.find_library("liboqs")]
        if platform.system() == "Windows":
            candidates += [str(root / "bin" / x) for x in ("oqs.dll", "liboqs.dll")]
        elif platform.system() == "Darwin":
            candidates += [str(root / "lib" / "liboqs.dylib")]
        else:
            candidates += [str(root / d / "liboqs.so") for d in ("lib", "lib64")]
        native = None
        for candidate in candidates:
            if candidate:
                try:
                    native = ctypes.CDLL(candidate)
                    break
                except OSError:
                    pass
        if native is None:
            raise ImportError("native liboqs absent; refusing wrapper auto-install")
        with contextlib.redirect_stdout(sys.stderr):
            import oqs
            if "ML-KEM-768" not in oqs.get_enabled_kem_mechanisms() or "ML-DSA-65" not in oqs.get_enabled_sig_mechanisms():
                raise RuntimeError("required mechanisms unavailable")
            engine = OQSEngine(oqs)
        return engine, None
    except Exception as exc:
        if mode == "oqs":
            raise RuntimeError("real backend required: " + str(exc)) from exc
        return MockEngine(), str(exc)

class MockKME:
    """Paired KMEs behind an HTTP-shaped in-process API; secrets never on wire.

    The shared ledger models coordination, not an ETSI transaction extension.
    """
    def __init__(self, capacity=1):
        self.capacity, self.entries = capacity, {}
    def request(self, caller, method, path, body, sid):
        if method != "POST":
            return 400, {"message": "POST required"}
        if path == "/api/v1/keys/B/enc_keys":
            if caller != A:
                return 401, {}
            if body != {"number": 1, "size": 256}:
                return 400, {"message": "invalid key request"}
            if self.capacity == 0:
                return 503, {"message": "key pool exhausted"}
            self.capacity -= 1
            qid = str(uuid.uuid4())
            key = secrets.token_bytes(32)
            self.entries[qid] = {"key": key, "sid": sid, "state": "ALLOCATED", "delivered": False}
            return 200, {"keys": [{"key_ID": qid, "key": base64.b64encode(key).decode("ascii")}]}
        if path == "/api/v1/keys/A/dec_keys":
            if caller != B:
                return 401, {}
            ids = body.get("key_IDs", [])
            if len(ids) != 1 or set(ids[0]) != {"key_ID"}:
                return 400, {"message": "invalid key ID request"}
            item = self.entries.get(ids[0]["key_ID"])
            if item is None or item["state"] != "ALLOCATED" or item["delivered"] or item["sid"] != sid:
                return 400, {"message": "unknown, consumed or session-mismatched key ID"}
            item["delivered"] = True
            return 200, {"keys": [{"key_ID": ids[0]["key_ID"], "key": base64.b64encode(item["key"]).decode("ascii")}]}
        return 400, {"message": "unknown API path"}
    def finalize(self, qid, success):
        item = self.entries[qid]
        item["state"] = "CONSUMED" if success else "BURNED"
        item["key"] = None

def checked_signature(engine, who, kind, raw):
    body = unpack(raw, kind)
    if len(body) < SIG:
        raise Abort("short signature")
    unsigned, sig = body[:-SIG], body[-SIG:]
    if not engine.verify(who, kind, unsigned, sig):
        raise Abort("M%d signature failure" % kind)
    return Reader(unsigned)

def handshake(engine, kme, fault=None):
    timings, wire = {}, {}
    dk, allocated = None, None
    def step(name, fn):
        start = time.perf_counter_ns()
        result = fn()
        timings[name] = (time.perf_counter_ns() - start)/1e6
        return result
    start_total = time.perf_counter_ns()
    try:
        ek, dk = step("ephemeral_keygen", engine.keygen)
        def m1_step():
            u = struct.pack("!HB", SUITE, POLICY) + vec(A) + vec(B) + secrets.token_bytes(32) + ek
            raw = packet(1, u + engine.sign(A, 1, u))
            if fault == "tamper_m1":
                raw = raw[:100] + bytes([raw[100] ^ 1]) + raw[101:]
            r = checked_signature(engine, A, 1, raw)
            if r.take(3) != struct.pack("!HB", SUITE, POLICY) or r.vector() != A or r.vector() != B:
                raise Abort("M1 identity/policy")
            na, received_ek = r.take(32), r.take(EK)
            r.end()
            return raw, received_ek
        m1, received_ek = step("M1_sign_serialize_parse_verify", m1_step)
        wire["M1"] = len(m1)
        def m2_step():
            ct, p_b = engine.encaps(received_ek)
            u = sha(m1) + secrets.token_bytes(32) + bytes([MODE]) + ct
            raw = packet(2, u + engine.sign(B, 2, u))
            r = checked_signature(engine, B, 2, raw)
            if r.take(48) != sha(m1):
                raise Abort("M2 transcript")
            r.take(32)
            if r.take(1) != bytes([MODE]):
                raise Abort("mode downgrade")
            p_a = engine.decaps(dk, r.take(CT))
            r.end()
            return raw, p_a, p_b
        m2, p_a, p_b = step("M2_encaps_sign_verify_decaps", m2_step)
        wire["M2"] = len(m2)
        sid = sha(encode(b"HQK-v1/sid", m1, m2))
        def allocate():
            status, response = kme.request(A, "POST", "/api/v1/keys/B/enc_keys", {"number": 1, "size": 256}, sid)
            if status != 200:
                raise Abort("enc_keys HTTP %d" % status)
            return response["keys"][0]["key_ID"], base64.b64decode(response["keys"][0]["key"], validate=True)
        allocated, q_a = step("KME_enc_keys", allocate)
        def m3_step():
            advertised = str(uuid.uuid4()) if fault == "qid_mismatch" else allocated
            u = sid + bytes([MODE]) + vec(advertised.encode("ascii"))
            raw = packet(3, u + engine.sign(A, 3, u))
            r = checked_signature(engine, A, 3, raw)
            if r.take(48) != sid or r.take(1) != bytes([MODE]):
                raise Abort("M3 session/mode")
            qid_bytes = r.vector()
            r.end()
            if len(qid_bytes) != QID:
                raise Abort("Key ID size")
            qid = qid_bytes.decode("ascii")
            if str(uuid.UUID(qid)) != qid:
                raise Abort("noncanonical Key ID")
            return raw, qid
        m3, qid = step("M3_sign_serialize_parse_verify", m3_step)
        wire["M3"] = len(m3)
        def resolve():
            status, response = kme.request(B, "POST", "/api/v1/keys/A/dec_keys", {"key_IDs": [{"key_ID": qid}]}, sid)
            if status != 200:
                raise Abort("dec_keys HTTP %d" % status)
            return base64.b64decode(response["keys"][0]["key"], validate=True)
        q_b = step("KME_dec_keys", resolve)
        th = sha(encode(b"HQK-v1/transcript", m1, m2, m3))
        c = encode(b"HQK-v1", struct.pack("!H", SUITE), bytes([MODE]), A, B, b"course-sim", th)
        ka, kb = step("dual_prf_and_expansion_both_peers", lambda: (schedule(q_a, p_a, c), schedule(q_b, p_b, c)))
        def m4_step():
            fb = mac(kb["finished-B"], encode(b"Bob Finished", th))
            raw = packet(4, sid + fb)
            if fault == "tamper_finished":
                raw = raw[:-1] + bytes([raw[-1] ^ 1])
            r = Reader(unpack(raw, 4))
            if r.take(48) != sid or not hmac.compare_digest(r.take(32), mac(ka["finished-B"], encode(b"Bob Finished", th))):
                raise Abort("Bob Finished failure")
            r.end()
            return raw, fb
        m4, fb = step("M4_finished_generate_verify", m4_step)
        wire["M4"] = len(m4)
        def m5_step():
            fa = mac(ka["finished-A"], encode(b"Alice Finished", th, fb))
            raw = packet(5, sid + fa)
            r = Reader(unpack(raw, 5))
            if r.take(48) != sid or not hmac.compare_digest(r.take(32), mac(kb["finished-A"], encode(b"Alice Finished", th, fb))):
                raise Abort("Alice Finished failure")
            r.end()
            return raw
        m5 = step("M5_finished_generate_verify", m5_step)
        wire["M5"] = len(m5)
        if ka != kb or ka["traffic-AB"] == ka["traffic-BA"]:
            raise Abort("key schedule invariant")
        kme.finalize(allocated, True)
        return {"state": "ACTIVE", "step_ms": timings, "total_ms": (time.perf_counter_ns()-start_total)/1e6,
                "wire_bytes": wire, "total_wire_bytes": sum(wire.values()), "traffic_keys_match": True}
    except Exception:
        if allocated is not None:
            kme.finalize(allocated, False)
        raise
    finally:
        if dk is not None:
            engine.release(dk)

def combiner_diagnostic(samples=2048):
    c, known = b"diagnostic-context", bytes(32)
    results = {}
    for compromised in ("PQC", "QKD"):
        outputs = []
        for _ in range(samples):
            secret = secrets.token_bytes(32)
            q, p = (secret, known) if compromised == "PQC" else (known, secret)
            output = dual_prf(q, p, c)
            # Exact removal of the known branch must recover the surviving PRF.
            known_out = mac(known, (b"PQC" if compromised == "PQC" else b"QKD") + c)
            surviving = mac(secret, (b"QKD" if compromised == "PQC" else b"PQC") + c)
            assert bytes(x ^ y for x, y in zip(output, known_out)) == surviving
            outputs.append(output)
        ones = sum(x.bit_count() for out in outputs for x in out)
        bits = samples * 256
        results[compromised + "_known"] = {"samples": samples, "unique_outputs": len(set(outputs)),
            "ones_fraction": ones/bits, "ones_z_score": (ones-bits/2)/math.sqrt(bits/4)}
    return {"interpretation": "algebra and randomness smoke test; not entropy estimation or a security proof", "cases": results}

class Tests(unittest.TestCase):
    engine = None
    diagnostic = None
    def test_1_success(self):
        kme = MockKME()
        result = handshake(self.engine, kme)
        self.assertEqual(result["state"], "ACTIVE")
        self.assertEqual(result["wire_bytes"], {"M1": 4604, "M2": 4486, "M3": 3404, "M4": 88, "M5": 88})
        self.assertTrue(all(x["state"] == "CONSUMED" and x["key"] is None for x in kme.entries.values()))
    def test_2_tampered_m1(self):
        kme = MockKME()
        with self.assertRaisesRegex(Abort, "M1 signature failure"):
            handshake(self.engine, kme, "tamper_m1")
        self.assertEqual(kme.entries, {})
    def test_3_exhaustion_and_qid_mismatch(self):
        empty = MockKME(0)
        with self.assertRaisesRegex(Abort, "enc_keys HTTP 503"):
            handshake(self.engine, empty)
        self.assertEqual(empty.entries, {})  # no allocation exists to burn
        kme = MockKME()
        with self.assertRaisesRegex(Abort, "dec_keys HTTP 400"):
            handshake(self.engine, kme, "qid_mismatch")
        self.assertTrue(all(x["state"] == "BURNED" and x["key"] is None for x in kme.entries.values()))
    def test_4_known_branch_diagnostic(self):
        type(self).diagnostic = combiner_diagnostic()
        for case in self.diagnostic["cases"].values():
            self.assertEqual(case["unique_outputs"], case["samples"])
        # Deliberately no statistical pass threshold: random tests can false-fail.
    def test_5_kme_auth_replay_session(self):
        kme, sid = MockKME(), b"s" * 48
        self.assertEqual(kme.request(B, "POST", "/api/v1/keys/B/enc_keys", {"number": 1, "size": 256}, sid)[0], 401)
        status, data = kme.request(A, "POST", "/api/v1/keys/B/enc_keys", {"number": 1, "size": 256}, sid)
        self.assertEqual(status, 200)
        body = {"key_IDs": [{"key_ID": data["keys"][0]["key_ID"]}]}
        self.assertEqual(kme.request(B, "POST", "/api/v1/keys/A/dec_keys", body, b"x" * 48)[0], 400)
        self.assertEqual(kme.request(B, "POST", "/api/v1/keys/A/dec_keys", body, sid)[0], 200)
        self.assertEqual(kme.request(B, "POST", "/api/v1/keys/A/dec_keys", body, sid)[0], 400)
    def test_6_encoding_and_hkdf(self):
        with self.assertRaises(Abort):
            unpack(packet(1, b"x") + b"x", 1)
        # RFC 5869 test case 1, expansion portion.
        prk = bytes.fromhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        self.assertEqual(expand(prk, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex(),
                         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    def test_7_finished_failure_burns_key(self):
        kme = MockKME()
        with self.assertRaisesRegex(Abort, "Bob Finished failure"):
            handshake(self.engine, kme, "tamper_finished")
        self.assertTrue(all(x["state"] == "BURNED" for x in kme.entries.values()))

def metrics(values):
    ordered = sorted(values)
    return {"mean": statistics.mean(values), "median": statistics.median(values),
            "min": min(values), "max": max(values), "p95": ordered[math.ceil(.95*len(values))-1]}

def display_results(path):
    """Print a compact view of recorded measurements without rerunning them."""
    from pathlib import Path
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    bench, tests = data["benchmark"], data["tests"]
    print("Ket qua tu tep:", Path(path).name)
    print("Backend:", data["backend"])
    print("tests: %d; failures: %d; errors: %d" %
          (tests["run"], tests["failures"], tests["errors"]))
    print("iterations: %d; warmup: %d" % (bench["iterations"], bench["warmup"]))
    for name in ("mean", "median", "p95", "min", "max"):
        print("%s: %.6f ms" % (name, bench["total_ms"][name]))
    print("wire_bytes:", bench["wire_bytes"])
    print("total_wire_bytes:", bench["total_wire_bytes"])

def run_demo(engine, mode):
    """Demonstrate a successful session or the four selected error paths."""
    print("Backend:", engine.name)
    if mode == "handshake":
        kme = MockKME()
        result = handshake(engine, kme)
        print("state:", result["state"])
        print("traffic_keys_match:", result["traffic_keys_match"])
        print("wire_bytes:", result["wire_bytes"])
        print("total_wire_bytes:", result["total_wire_bytes"])
        print("key_states:", [item["state"] for item in kme.entries.values()])
        return
    for label, fault, capacity in (
        ("M1 tampering", "tamper_m1", 1),
        ("Empty key pool", None, 0),
        ("Wrong Key ID", "qid_mismatch", 1),
        ("Finished tampering", "tamper_finished", 1),
    ):
        kme = MockKME(capacity)
        try:
            handshake(engine, kme, fault)
        except Abort as error:
            print(label + ": " + str(error))
            print("  key_states:", [item["state"] for item in kme.entries.values()])
        else:
            raise AssertionError("expected rejection: " + label)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=("auto", "mock", "oqs"), default="auto")
    parser.add_argument("--iterations", type=int, default=100)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--tests-only", action="store_true", help="run the verification suite and exit")
    parser.add_argument("--demo", choices=("handshake", "faults"), help="show a selected protocol experiment")
    parser.add_argument("--view-results", metavar="FILE", help="display measurements from an existing JSON file")
    args = parser.parse_args()
    if args.view_results:
        display_results(args.view_results)
        return 0
    if args.iterations < 1 or args.warmup < 0:
        parser.error("iterations must be positive and warmup nonnegative")
    engine, reason = select_engine(args.backend)
    try:
        if args.demo:
            run_demo(engine, args.demo)
            return 0
        Tests.engine = engine
        test_result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2 if args.tests_only else 1).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
        if not test_result.wasSuccessful():
            print(json.dumps({"backend": engine.name, "tests": "failed"}))
            return 1
        if args.tests_only:
            return 0
        for _ in range(args.warmup):
            handshake(engine, MockKME())
        runs = [handshake(engine, MockKME()) for _ in range(args.iterations)]
        summary = {"schema": "hqk-sim-v1", "backend": engine.name, "fallback_reason": reason,
            "security": "native PQC primitives; protocol model" if isinstance(engine, OQSEngine) else "emulated KEM/signatures; locally sampled QKD keys",
            "tests": {"run": test_result.testsRun, "failures": len(test_result.failures), "errors": len(test_result.errors)},
            "benchmark": {"iterations": args.iterations, "warmup": args.warmup,
                "scope": "single-process CPU wall time; both peers; includes ephemeral keygen and KME calls; excludes identity provisioning, network and QKD generation",
                "total_ms": metrics([r["total_ms"] for r in runs]),
                "step_ms": {s: metrics([r["step_ms"][s] for r in runs]) for s in runs[0]["step_ms"]},
                "wire_bytes": runs[0]["wire_bytes"], "total_wire_bytes": runs[0]["total_wire_bytes"],
                "raw_runs": [{"total_ms": r["total_ms"], "step_ms": r["step_ms"]} for r in runs]},
            "combiner_diagnostic": Tests.diagnostic, "python": sys.version.split()[0]}
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        engine.close()

if __name__ == "__main__":
    sys.exit(main())
