#!/usr/bin/env python3
"""
assemble_corim.py — sign a poe.ctx.cbor and assemble the final COSE Sign1.

Usage:
    python3 assemble_corim.py <poe.ctx.cbor> <privkey.pem> <out.corim>

    poe.ctx.cbor  : opaque context from 'poe-gen-tool generate'
                    Format: #6.1347372387({
                        1: ctx-syntax-version (uint),
                        2: tool-version       (tstr),
                        3: payload            (bstr; CBOR-encoded #6.501 CoRIM),
                        4: protected          (bstr; CBOR-encoded COSE header),
                        5: x5chain            ([+bstr] DER chain
                                               OR "x5chain-deferred" tstr),
                      ? 6: notes              (tstr),
                    })
                    The chain MUST be embedded (key 5 must be the DER array,
                    not the deferred-marker tstr); regenerate with
                    'poe-gen-tool generate --x5chain <bundle.pem>' if missing.
    privkey.pem   : EC P-384 private key for the leaf in ctx[5][0]
    out.corim     : output COSE Sign1 CoRIM file

Internally derives the COSE Sig_Structure (TBS):
    ["Signature1", protected_bstr, b"", payload_bstr]
signs it, then assembles the final untagged COSE Sign1:
    [protected_bstr, {33: [leaf_der, ...]}, payload_bstr, raw_sig]
where raw_sig = r || s  (48 bytes each for P-384 = 96 bytes total).

NOTE: Development/testing convenience. Production deployments should use
      'poe-gen-tool sign' (in-process) or the
      'poe-gen-tool derive-tbs' + 'poe-gen-tool cat-sig' pair (external signer).
"""

import sys
import pathlib

import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


# Matches kPoeCtxTag in src/inc/constants.h ("POEc" as a big-endian uint32).
POE_CTX_TAG = 1347372387

# Matches kX5ChainDeferredMarker in src/inc/constants.h.
X5CHAIN_DEFERRED_MARKER = "x5chain-deferred"

# Inner-map keys (kCtxKey* in src/inc/constants.h).
KEY_SYNTAX_VERSION = 1
KEY_TOOL_VERSION   = 2
KEY_PAYLOAD        = 3
KEY_PROTECTED      = 4
KEY_X5CHAIN        = 5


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

    # 1. Load poe.ctx.cbor — outer is CBOR tag wrapping a map.
    outer = cbor2.loads(pathlib.Path(ctx_path).read_bytes())
    if not isinstance(outer, cbor2.CBORTag) or outer.tag != POE_CTX_TAG:
        print(f"ERROR: input is not a poe.ctx.cbor envelope "
              f"(expected outer tag {POE_CTX_TAG})", file=sys.stderr)
        sys.exit(1)

    ctx = outer.value
    if (not isinstance(ctx, dict)
            or KEY_PAYLOAD not in ctx
            or KEY_PROTECTED not in ctx
            or KEY_X5CHAIN not in ctx):
        print("ERROR: ctx envelope is missing one of keys "
              f"{KEY_PAYLOAD}/{KEY_PROTECTED}/{KEY_X5CHAIN}", file=sys.stderr)
        sys.exit(1)

    payload_bstr   = ctx[KEY_PAYLOAD]
    protected_bstr = ctx[KEY_PROTECTED]
    cert_chain_der = ctx[KEY_X5CHAIN]

    if cert_chain_der == X5CHAIN_DEFERRED_MARKER:
        print("ERROR: ctx x5chain is deferred; regenerate with "
              "'poe-gen-tool generate --x5chain <bundle.pem>'",
              file=sys.stderr)
        sys.exit(1)

    if (not isinstance(cert_chain_der, list)
            or not cert_chain_der
            or not all(isinstance(c, (bytes, bytearray)) for c in cert_chain_der)):
        print(f"ERROR: ctx[{KEY_X5CHAIN}] must be a non-empty array of DER "
              "cert bstrs", file=sys.stderr)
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
