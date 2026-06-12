#!/usr/bin/env python3
"""
assemble_corim.py — sign a poe.ctx.cbor and assemble the final COSE Sign1.

Usage:
    python3 assemble_corim.py <poe.ctx.cbor> <privkey.pem> <out.corim>

    poe.ctx.cbor  : opaque context from 'poe-gen-tool generate'
                    Format: {0: protected_bstr,
                             1: payload_bstr,
                             2: [leaf_der, int_der, root_der]}  (x5chain)
                    The chain must be embedded in the ctx; regenerate with
                    'poe-gen-tool generate --cert-chain <bundle.pem>' if
                    missing.
    privkey.pem   : EC P-384 private key for the leaf in ctx[2]
    out.corim     : output COSE Sign1 CoRIM file

Internally derives the COSE Sig_Structure (TBS):
    ["Signature1", protected_bstr, b"", payload_bstr]
signs it, then assembles the final untagged COSE Sign1:
    [protected_bstr, {33: [leaf_der, ...]}, payload_bstr, raw_sig]
where raw_sig = r || s  (48 bytes each for P-384 = 96 bytes total).

NOTE: Development/testing convenience. Production deployments should use the
      future 'poe-gen-tool derive-tbs' and 'poe-gen-tool cat-sig' sub-commands.
"""

import sys
import pathlib

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def load_privkey(path: str) -> ec.EllipticCurvePrivateKey:
    with open(path, "rb") as f:
        key = serialization.load_pem_private_key(f.read(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError(f"Expected EC private key, got {type(key)}")
    return key


def cose_raw_sig(r: int, s: int, coord_len: int = 48) -> bytes:
    """Encode r, s as COSE raw r‖s (each zero-padded to coord_len bytes)."""
    return r.to_bytes(coord_len, "big") + s.to_bytes(coord_len, "big")


def main():
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <poe.ctx.cbor> <privkey.pem> <out.corim>",
              file=sys.stderr)
        sys.exit(1)

    ctx_path, privkey_path, out_path = sys.argv[1], sys.argv[2], sys.argv[3]

    # 1. Load poe.ctx.cbor — opaque envelope
    #    {0: protected_bstr, 1: payload_bstr, 2: [cert_der, ...]}
    ctx = cbor2.loads(pathlib.Path(ctx_path).read_bytes())
    if not isinstance(ctx, dict) or 0 not in ctx or 1 not in ctx:
        print("ERROR: input is not a valid poe.ctx.cbor "
              "(expected map with keys 0 and 1)", file=sys.stderr)
        sys.exit(1)
    if 2 not in ctx:
        print("ERROR: ctx contains no x5chain (key 2); regenerate with "
              "'poe-gen-tool generate --cert-chain <bundle.pem>'",
              file=sys.stderr)
        sys.exit(1)

    protected_bstr = ctx[0]   # CBOR-encoded protected header map (bytes)
    payload_bstr   = ctx[1]   # CBOR-encoded #6.501-tagged CoRIM (bytes)
    cert_chain_der = ctx[2]   # list of DER cert bytes, leaf first

    if (not isinstance(cert_chain_der, list)
            or not cert_chain_der
            or not all(isinstance(c, (bytes, bytearray)) for c in cert_chain_der)):
        print("ERROR: ctx[2] must be a non-empty array of DER cert bstrs",
              file=sys.stderr)
        sys.exit(1)

    # 2. Derive TBS (COSE Sig_Structure) from the two ctx fields
    sig_struct_bytes = cbor2.dumps([
        "Signature1",    # context string
        protected_bstr,  # body_protected
        b"",             # external_aad (empty)
        payload_bstr,    # payload
    ])

    # 3. Sign the Sig_Structure bytes with ECDSA P-384 / SHA-384
    privkey = load_privkey(privkey_path)
    if not isinstance(privkey.curve, ec.SECP384R1):
        raise ValueError(f"Expected P-384 key, got {type(privkey.curve).__name__}")

    der_sig = privkey.sign(sig_struct_bytes, ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = cose_raw_sig(r, s, coord_len=48)  # 96 bytes total

    # 4. Assemble untagged COSE Sign1: [protected_bstr, {33:[certs]}, payload_bstr, raw_sig]
    unprotected_header = {33: list(cert_chain_der)}
    cose_sign1 = [protected_bstr, unprotected_header, payload_bstr, raw_sig]
    final_bytes = cbor2.dumps(cose_sign1)

    pathlib.Path(out_path).write_bytes(final_bytes)
    print(f"[OK] Signed CoRIM written to {out_path}  ({len(final_bytes)} bytes)")
    print(f"     Cert chain: {len(cert_chain_der)} cert(s), "
          f"sizes: {[len(c) for c in cert_chain_der]}")
    print(f"     Signature (hex): {raw_sig.hex()[:32]}...")


if __name__ == "__main__":
    main()
