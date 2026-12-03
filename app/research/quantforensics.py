"""Optional post-quantum benchmark via liboqs-python. Reports unavailability instead of inventing numbers."""
import time

KEMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
SIGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]


def _oqs():
    try:
        import oqs
        return oqs
    except Exception:           # ImportError, or liboqs shared library missing
        return None


def status() -> dict:
    oqs = _oqs()
    if not oqs:
        return {"available": False, "message": "liboqs-python is not installed on this host"}
    enabled = set(oqs.get_enabled_kem_mechanisms()) | set(oqs.get_enabled_sig_mechanisms())
    return {"available": True, "algorithms": [a for a in KEMS + SIGS if a in enabled]}


def _ms(fn, n):
    t = time.perf_counter()
    for _ in range(n):
        out = fn()
    return round((time.perf_counter() - t) * 1000 / n, 4), out


def benchmark(algorithms: list[str], iterations: int = 100) -> dict:
    oqs = _oqs()
    if not oqs:
        return status()
    rows, msg = [], b"CyberFusion evidence digest"
    for alg in algorithms:
        if alg in KEMS:
            with oqs.KeyEncapsulation(alg) as kem:
                kg, pk = _ms(kem.generate_keypair, iterations)
                enc, (ct, _) = _ms(lambda: kem.encap_secret(pk), iterations)
                dec, _ = _ms(lambda: kem.decap_secret(ct), iterations)
                rows.append({"algorithm": alg, "type": "KEM", "keygen_ms": kg, "op1_ms": enc, "op2_ms": dec,
                             "public_key_bytes": len(pk), "output_bytes": len(ct)})
        elif alg in SIGS:
            with oqs.Signature(alg) as sig:
                kg, pk = _ms(sig.generate_keypair, iterations)
                sg, s = _ms(lambda: sig.sign(msg), iterations)
                vf, ok = _ms(lambda: sig.verify(msg, s, pk), iterations)
                assert ok, "signature failed to verify"
                rows.append({"algorithm": alg, "type": "Signature", "keygen_ms": kg, "op1_ms": sg, "op2_ms": vf,
                             "public_key_bytes": len(pk), "output_bytes": len(s)})
    return {"available": True, "iterations": iterations, "results": rows}
