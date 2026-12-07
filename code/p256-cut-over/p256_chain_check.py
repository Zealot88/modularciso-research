#!/usr/bin/env python3
"""p256_chain_check.py - flag ECDSA P-256 CA keys in TLS certificate chains.

modularCISO research companion to RP-2026-12 (Chrome P-256 CA distrust, 15 Mar 2027).

Usage:
  p256_chain_check.py --host example.com[:443] [--roots /etc/ssl/certs/ca-certificates.crt]
  p256_chain_check.py --pem fullchain.pem      [--roots bundle.pem]
  p256_chain_check.py --hosts-file hosts.txt   [--roots bundle.pem] [--json]

Exit codes: 2 = at least one P-256 CA key found,
            1 = no P-256 CA key found, but at least one target could not be
                scanned (connection or parse error) - the result is incomplete,
            0 = every target scanned and none has a P-256 CA key.
Use the exit code as a CI/CD gate: only 0 means "checked and clear".

Version 1.0.2 (7 Dec 2026): a PEM file with no certificates is reported as an
error instead of crashing; IPv6 targets work as [addr]:port; indented comment
lines in a hosts file are ignored; a root bundle certificate that cannot be
parsed is skipped with a warning instead of aborting the run.
Version 1.0.1 (7 Dec 2026): an unreachable host no longer lets a run exit 0.

Source and releases: https://github.com/Zealot88/modularciso-research

Requires: Python 3.9+, the 'cryptography' package (42 or later), and the openssl CLI for --host.
The root certificate is usually NOT sent by the server; pass --roots so the
script can find the trust anchor by subject and report its key type too.
"""
import argparse
import ipaddress
import json
import re
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa, ed25519, ed448

PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


def key_desc(cert):
    k = cert.public_key()
    if isinstance(k, ec.EllipticCurvePublicKey):
        return {"secp256r1": "ECDSA P-256", "secp384r1": "ECDSA P-384",
                "secp521r1": "ECDSA P-521"}.get(k.curve.name, "EC " + k.curve.name)
    if isinstance(k, rsa.RSAPublicKey):
        return "RSA %d" % k.key_size
    if isinstance(k, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(k, ed448.Ed448PublicKey):
        return "Ed448"
    return type(k).__name__  # e.g. a future ML-DSA key type


def is_ca(cert):
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return cert.issuer == cert.subject  # v1 self-signed root


def load_pems(data, skip_bad=False):
    """Parse every PEM certificate in data.

    skip_bad=True is for root bundles: one certificate the library cannot parse
    is skipped with a warning instead of aborting the run. Chains are parsed
    strictly, because a skipped chain certificate could hide a P-256 CA.
    """
    certs = []
    for blob in PEM_RE.findall(data):
        try:
            certs.append(x509.load_pem_x509_certificate(blob))
        except ValueError as e:
            if not skip_bad:
                raise
            print(f"warning: skipped a root certificate that could not be parsed: {e}", file=sys.stderr)
    return certs


def parse_hostport(hostport):
    """'host', 'host:port', '[v6addr]' or '[v6addr]:port' -> (host, port)."""
    if hostport.startswith("["):
        host, sep, rest = hostport[1:].partition("]")
        if not sep or (rest and not rest.startswith(":")):
            raise ValueError(f"bad IPv6 target {hostport!r}; use [addr]:port")
        port = rest[1:] or "443"
    elif hostport.count(":") > 1:
        raise ValueError(f"bad target {hostport!r}; write IPv6 addresses as [addr]:port")
    else:
        host, _, port = hostport.partition(":")
        port = port or "443"
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"bad target {hostport!r}")
    return host, port


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def fetch_chain(hostport, timeout=15):
    host, port = parse_hostport(hostport)
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cmd = ["openssl", "s_client", "-connect", connect, "-showcerts"]
    if not _is_ip(host):  # SNI carries names, not addresses
        cmd[4:4] = ["-servername", host]
    out = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    certs = load_pems(out.stdout)
    if not certs:
        raise RuntimeError(f"no certificates received from {connect}")
    return certs


def read_hosts(path):
    """One target per line; '#' starts a comment, blank lines are skipped."""
    with open(path) as f:
        return [s for s in (line.split("#", 1)[0].strip() for line in f) if s]


def find_anchor(top, roots):
    if top.issuer == top.subject:
        return None  # chain already ends in a self-signed cert
    for r in roots:
        if r.subject == top.issuer:
            return r
    return None


def analyse(name, chain, roots):
    rows, flagged = [], False
    for i, c in enumerate(chain):
        role = "leaf" if i == 0 and not is_ca(c) else ("root" if c.issuer == c.subject else "CA")
        kd = key_desc(c)
        hit = role != "leaf" and kd == "ECDSA P-256"
        flagged |= hit
        rows.append({"pos": i, "role": role, "key": kd, "subject": c.subject.rfc4514_string(),
                     "not_after": c.not_valid_after_utc.date().isoformat(), "p256_ca": hit})
    anchor = find_anchor(chain[-1], roots)
    if anchor is not None:
        kd = key_desc(anchor)
        hit = kd == "ECDSA P-256"
        flagged |= hit
        rows.append({"pos": len(chain), "role": "root (trust store)", "key": kd,
                     "subject": anchor.subject.rfc4514_string(),
                     "not_after": anchor.not_valid_after_utc.date().isoformat(), "p256_ca": hit})
    elif chain[-1].issuer != chain[-1].subject:
        rows.append({"pos": len(chain), "role": "root (not resolved)", "key": "unknown",
                     "subject": chain[-1].issuer.rfc4514_string(), "not_after": "",
                     "p256_ca": False})
    return {"target": name, "p256_ca_in_chain": flagged, "chain": rows}


def print_report(res):
    verdict = "P-256 CA KEY FOUND - replace before 2027-03-15" if res["p256_ca_in_chain"] else "clear"
    print(f"\n== {res['target']}: {verdict}")
    for r in res["chain"]:
        mark = "  <-- P-256 CA KEY" if r["p256_ca"] else ""
        print(f"  {r['pos']}  {r['role']:<20} {r['key']:<12} {r['subject']}{mark}")
    leaf = res["chain"][0]
    if leaf["role"] == "leaf" and leaf["key"] == "ECDSA P-256":
        print("  note: leaf key is P-256 (not blocked by Chrome today; plan P-384/RSA-3072+)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--host")
    g.add_argument("--pem")
    g.add_argument("--hosts-file")
    ap.add_argument("--roots", help="PEM bundle used to resolve the trust anchor")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    roots = []
    if a.roots:
        with open(a.roots, "rb") as f:
            roots = load_pems(f.read(), skip_bad=True)
    targets, errors = [], 0
    if a.pem:
        try:
            with open(a.pem, "rb") as f:
                certs = load_pems(f.read())
            if not certs:
                raise ValueError("no PEM certificates found")
            targets.append((a.pem, certs))
        except ValueError as e:
            errors += 1
            print(f"error: {a.pem}: {e}", file=sys.stderr)
    else:
        hosts = [a.host] if a.host else read_hosts(a.hosts_file)
        for h in hosts:
            try:
                targets.append((h, fetch_chain(h)))
            except Exception as e:  # keep scanning the rest of the list
                errors += 1
                print(f"error: {h}: {e}", file=sys.stderr)
    if not targets:
        return 1
    results = [analyse(n, c, roots) for n, c in targets]
    if a.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print_report(r)
    if any(r["p256_ca_in_chain"] for r in results):
        return 2
    # A host that could not be scanned is not a clear host. Exiting 0 here
    # would let a CI gate pass on a list it never fully checked.
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
