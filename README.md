# modularCISO research

Research papers from [modularCISO](https://modularciso.com/research/) and the
code that goes with them.

| Paper | Published | Code |
|---|---|---|
| **RP-2026-12 · The P-256 Cut-Over:** Chrome's CA distrust, the post-quantum pivot, and what it means for every layer of enterprise infrastructure | 6 Dec 2026 | [`code/p256-cut-over`](code/p256-cut-over) |

Each paper is in [`research/`](research) as a PDF and a Word file, and on its
page at [modularciso.com/research](https://modularciso.com/research/).

## RP-2026-12: the P-256 cut-over

From 00:00 UTC on **15 March 2027**, Chrome stops trusting any TLS certificate
chain to a Chrome Root Store root that contains a CA certificate with an ECDSA
P-256 key. That covers roots, intermediates and cross-certificates, whenever
they were issued. The leaf key does not count. The paper covers which CAs are
affected, how to find your exposure, and why P-384 is a stop-gap on the way to
post-quantum.

* Paper: [PDF](research/RP-2026-12_P-256_Cut-Over.pdf) ·
  [Word](research/RP-2026-12_P-256_Cut-Over.docx) ·
  [web page](https://modularciso.com/research/p256-cut-over/)

### `p256_chain_check.py`

This tool flags any CA certificate with a P-256 key in a TLS chain. It reads a
PEM bundle, or connects to hosts with the OpenSSL CLI. It then finds the trust
anchor in a root bundle, because servers usually don't send the root.

Requirements: Python 3.9+, `cryptography` 42 or later, and the `openssl`
command for host scans.

```sh
cd code/p256-cut-over
python3 p256_chain_check.py --host example.com --roots /etc/ssl/certs/ca-certificates.crt
python3 p256_chain_check.py --hosts-file hosts.txt --roots roots.pem --json > p256_scan.json
python3 p256_chain_check.py --pem fullchain.pem --roots roots.pem      # pre-deploy gate
```

A hosts file has one target per line, as `host`, `host:port` or `[ipv6]:port`.
`#` starts a comment.

| Exit code | Meaning |
|---|---|
| 0 | Every target was scanned and none has a P-256 CA key. |
| 1 | No P-256 CA key was found, but at least one target could not be scanned, so the result is incomplete. |
| 2 | At least one P-256 CA key was found. |

As a CI/CD gate, only **0** means "checked and clear".

#### Tests

```sh
cd code/p256-cut-over
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
```

The tests build synthetic chains offline. One also checks that Chrome's root
store holds exactly the three P-256 roots named in the paper (Section 5.2). To
run it, point `P256_CHROME_ROOTS` at a copy of Chromium's
[`root_store.certs`](https://github.com/chromium/chromium/blob/main/net/data/ssl/chrome_root_store/root_store.certs);
without it, that test is skipped. CI runs it against Chromium's current file,
so a new P-256 root in Chrome's store would make the build fail.

#### Versions

* **1.0.2** (7 Dec 2026): a PEM file with no certificates is reported as an
  error instead of crashing. IPv6 targets work as `[addr]:port`. Indented
  comments in a hosts file are ignored. A root-bundle certificate that
  `cryptography` cannot parse is skipped with a warning instead of aborting
  the run.
* **1.0.1** (7 Dec 2026): an unreachable host no longer lets a run exit 0.
* **1.0.0** (6 Dec 2026): released with the paper.

## Disclosure

The papers are researched and drafted with the help of Claude, an AI model made
by Anthropic. Anthropic is a party to events described in RP-2026-12. The
paper's front matter says how this was handled. RP-2026-12 has not yet been
reviewed by an external PKI practitioner. It is security research, not legal
advice.

## Licence

The code is under the [MIT licence](LICENSE). The papers in `research/` are
© modularCISO and marked TLP:CLEAR: share them freely, unmodified, with
attribution.

Security reports: see [SECURITY.md](SECURITY.md).
