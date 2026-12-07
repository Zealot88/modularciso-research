"""Unit tests for p256_chain_check.py v1.0.2 (pytest). Builds synthetic chains offline."""
import datetime as dt
import os
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

import p256_chain_check as m


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer, ca):
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=90))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(signer, hashes.SHA384() if isinstance(signer, ec.EllipticCurvePrivateKey) else hashes.SHA256())


def _key(kind):
    return {"p256": lambda: ec.generate_private_key(ec.SECP256R1()),
            "p384": lambda: ec.generate_private_key(ec.SECP384R1()),
            "rsa3072": lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072)}[kind]()


def build(root_kind, int_kind, leaf_kind):
    rk, ik, lk = _key(root_kind), _key(int_kind), _key(leaf_kind)
    root = _cert("Test Root", "Test Root", rk.public_key(), rk, True)
    inter = _cert("Test Int", "Test Root", ik.public_key(), rk, True)
    leaf = _cert("site.example", "Test Int", lk.public_key(), ik, False)
    return root, inter, leaf


def pem(*certs):
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def test_p256_intermediate_flagged(tmp_path):
    root, inter, leaf = build("p384", "p256", "p256")
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter))
    r = tmp_path / "roots.pem"; r.write_bytes(pem(root))
    assert m.main(["--pem", str(f), "--roots", str(r)]) == 2


def test_p256_leaf_only_not_flagged(tmp_path):
    root, inter, leaf = build("p384", "p384", "p256")
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter))
    r = tmp_path / "roots.pem"; r.write_bytes(pem(root))
    assert m.main(["--pem", str(f), "--roots", str(r)]) == 0


def test_p256_root_resolved_from_store_flagged(tmp_path):
    root, inter, leaf = build("p256", "rsa3072", "rsa3072")
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter))
    r = tmp_path / "roots.pem"; r.write_bytes(pem(root))
    assert m.main(["--pem", str(f), "--roots", str(r)]) == 2


def test_rsa_leaf_under_p256_ca_flagged(tmp_path):
    # Chrome judges CA keys, not the leaf: an RSA leaf under a P-256 CA is still blocked.
    root, inter, leaf = build("rsa3072", "p256", "rsa3072")
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter, root))
    assert m.main(["--pem", str(f)]) == 2


def test_unresolved_root_reported(tmp_path):
    root, inter, leaf = build("p384", "p384", "p384")
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter))
    res = m.analyse("x", m.load_pems(f.read_bytes()), [])
    assert res["chain"][-1]["role"] == "root (not resolved)"
    assert res["p256_ca_in_chain"] is False


def test_key_descriptions():
    root, inter, leaf = build("p384", "p256", "rsa3072")
    assert m.key_desc(root) == "ECDSA P-384"
    assert m.key_desc(inter) == "ECDSA P-256"
    assert m.key_desc(leaf) == "RSA 3072"


def test_unreachable_host_is_not_clear(monkeypatch, tmp_path):
    # A host that cannot be scanned must not let the run exit 0 (v1.0.1).
    root, inter, leaf = build("p384", "p384", "p384")
    chains = {"good.example": [leaf, inter]}

    def fake_fetch(h, timeout=15):
        if h not in chains:
            raise RuntimeError("no certificates received")
        return chains[h]

    monkeypatch.setattr(m, "fetch_chain", fake_fetch)
    hosts = tmp_path / "hosts.txt"; hosts.write_text("good.example\nmissing.example\n")
    r = tmp_path / "roots.pem"; r.write_bytes(pem(root))
    assert m.main(["--hosts-file", str(hosts), "--roots", str(r)]) == 1
    hosts.write_text("good.example\n")
    assert m.main(["--hosts-file", str(hosts), "--roots", str(r)]) == 0


def test_real_chrome_root_store_has_three_p256_roots():
    # Needs a PEM snapshot of the Chrome Root Store; point P256_CHROME_ROOTS at it.
    p = pathlib.Path(os.environ.get("P256_CHROME_ROOTS", "chrome_root_store.certs"))
    if not p.exists():
        pytest.skip("set P256_CHROME_ROOTS to a PEM snapshot of the Chrome Root Store")
    roots = m.load_pems(p.read_bytes())
    p256 = sorted(r.subject.rfc4514_string() for r in roots if m.key_desc(r) == "ECDSA P-256")
    assert len(p256) == 3
    assert any("Amazon Root CA 3" in s for s in p256)
    assert any("GlobalSign ECC Root CA - R4" in s for s in p256)
    assert any("e-Szigno Root CA 2017" in s for s in p256)


def test_pem_without_certificates_is_an_error_not_a_crash(tmp_path, capsys):
    # v1.0.2: used to raise IndexError with a traceback.
    f = tmp_path / "empty.pem"; f.write_text("not a certificate\n")
    assert m.main(["--pem", str(f)]) == 1
    assert "no PEM certificates found" in capsys.readouterr().err


@pytest.mark.parametrize("target,expected", [
    ("example.com", ("example.com", "443")),
    ("example.com:8443", ("example.com", "8443")),
    ("192.0.2.1:443", ("192.0.2.1", "443")),
    ("[2001:db8::1]", ("2001:db8::1", "443")),
    ("[2001:db8::1]:8443", ("2001:db8::1", "8443")),
])
def test_parse_hostport(target, expected):
    assert m.parse_hostport(target) == expected


@pytest.mark.parametrize("target", ["2001:db8::1", "[2001:db8::1", "host:http", "host:0", ":443"])
def test_parse_hostport_rejects(target):
    with pytest.raises(ValueError):
        m.parse_hostport(target)


def test_bad_target_is_not_clear(tmp_path):
    # An unparseable target is an incomplete scan, like an unreachable one.
    hosts = tmp_path / "hosts.txt"; hosts.write_text("2001:db8::1\n")
    assert m.main(["--hosts-file", str(hosts)]) == 1


def test_hosts_file_comments(tmp_path):
    hosts = tmp_path / "hosts.txt"
    hosts.write_text("# inventory\n  # indented comment\n\na.example  # edge\n b.example:8443\n")
    assert m.read_hosts(hosts) == ["a.example", "b.example:8443"]


def test_unparseable_root_is_skipped_but_unparseable_chain_is_an_error(tmp_path, capsys):
    root, inter, leaf = build("p384", "p256", "p256")
    bad = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    r = tmp_path / "roots.pem"; r.write_bytes(bad + pem(root))
    f = tmp_path / "chain.pem"; f.write_bytes(pem(leaf, inter))
    assert m.main(["--pem", str(f), "--roots", str(r)]) == 2
    assert "skipped a root certificate" in capsys.readouterr().err
    f.write_bytes(pem(leaf) + bad)
    assert m.main(["--pem", str(f)]) == 1
