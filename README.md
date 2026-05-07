# copy-fail-check

Non-destructive runtime detector for **CVE-2026-31431** (Copy Fail), the AF_ALG + splice page-cache mutation primitive in the Linux kernel disclosed by Theori and Xint on April 29, 2026.

The check actually exercises the kernel path. It does not guess from `uname -r`. Distribution backports do not bump the version string, so any version-based heuristic produces false negatives. This script either triggers the bug against its own scratch file or it does not.

## What it does

1. Creates a temp file containing `init` + 28 zero bytes (mode 0600 in the system temp dir).
2. Syncs the file to disk and re-reads it so the page cache is populated.
3. Drives one `AF_ALG` + `splice()` decrypt against the file's own page-cache pages, with `vuln` as the controlled 4-byte payload.
4. Reads the file back from the page cache.
5. If the first four bytes are now `vuln`, the kernel is vulnerable. The on-disk inode is unchanged.
6. Unlinks the temp file. The page-cache mutation evaporates with the inode.

No system file is touched. No payload is written to disk. No kernel module is loaded. The check runs unprivileged.

## Exit codes

| Code | Meaning |
|------|---------|
| `0`  | Kernel is **not vulnerable**, or the AF_ALG path is structurally blocked here (seccomp, missing module, missing capability). Safe to proceed. |
| `100` | Kernel **is vulnerable**. CI step should fail. |
| `1`  | Detector could not run (Python < 3.10, unexpected error). Investigate. |

## Requirements

- Linux (kernel ≥ 4.14 to even have the relevant interfaces)
- Python ≥ 3.10 (`os.splice` was added in 3.10)
- No third-party Python packages

## Usage

### One-liner (ad-hoc check on any Linux box)

```bash
curl -fsSL https://raw.githubusercontent.com/ANIMARUM-Cyber/copy-fail-check/main/check.py | python3 -
```

The piped script never writes itself to disk. Read the source first if you want to audit it (it is ~150 lines of well-commented Python).

### GitHub Actions

```yaml
- name: Check runner kernel for Copy Fail (CVE-2026-31431)
  uses: ANIMARUM-Cyber/copy-fail-check@v1
```

By default the step fails the workflow if the runner is vulnerable. To report without failing:

```yaml
- name: Check runner kernel for Copy Fail (CVE-2026-31431)
  uses: ANIMARUM-Cyber/copy-fail-check@v1
  with:
    fail-on-vulnerable: 'false'
```

The action exposes a `status` output (`vulnerable` / `clean` / `error`) for downstream steps.

### GitLab CI

```yaml
copy-fail-check:
  stage: test
  image: python:3.12-slim
  script:
    - curl -fsSL https://raw.githubusercontent.com/ANIMARUM-Cyber/copy-fail-check/main/check.py | python3 -
```

### CircleCI

```yaml
- run:
    name: Copy Fail check
    command: curl -fsSL https://raw.githubusercontent.com/ANIMARUM-Cyber/copy-fail-check/main/check.py | python3 -
```

### Self-hosted shell / cron / Ansible

```bash
python3 check.py
echo "rc=$?"
```

## Audit

The whole detector is one file. If you want to read it before trusting it, the relevant points are:

- The `AF_ALG` constants are defined inline (Python's `socket` module does not expose them). They match `<linux/socket.h>`.
- The cipher template is `authencesn(hmac(sha256),cbc(aes))`, the same template the public exploit uses, because that template's ESN scratch write is the actual bug.
- The temp file is created with `tempfile.mkstemp(prefix="cfcheck-")`, which uses mode 0600 in the system temp dir. It is unlinked in a `finally` block.
- All file descriptors and sockets are closed in `finally` blocks.
- The check never writes to any file descriptor it did not create itself.
- A failed AF_ALG bind (`EAFNOSUPPORT`, `ENOENT`, `EACCES`, `EPERM`) is treated as "not exploitable in this environment" and exits 0, not as an error.

## Mitigation when the check returns 100

Patch the kernel as soon as your distribution ships the backport of upstream commit `a664bf3d603d`. Until then, disable `algif_aead`:

```bash
echo "install algif_aead /bin/false" > /etc/modprobe.d/disable-algif-aead.conf
rmmod algif_aead 2>/dev/null || true
```

Per CERT-EU Security Advisory 2026-005, this does not affect dm-crypt/LUKS, kTLS, IPsec/XFRM, OpenSSL, GnuTLS, NSS, or SSH. The only consumer it breaks is software explicitly configured to use the OpenSSL `afalg` engine, which is rare in modern deployments.

For containerized workloads, block AF_ALG socket creation via seccomp at the runtime layer; this prevents exploitation even on unpatched kernels and is appropriate as a permanent baseline regardless of patch state.

## Credits

| Role | Who |
|------|-----|
| Discovery and original disclosure | Theori / Xint |
| Canonical writeup | <https://copy.fail> |
| Public C reimplementation | Tony Gies |
| This Python detector + GitHub Action | ANIMARUM Cyber Team |

## Further reading

- ANIMARUM blog post on Copy Fail: <https://blog.animarum.se/copy-fail-cve-2026-31431-when-the-file-on-disk-is-not-the-file-you-run/>
- CERT-EU Security Advisory 2026-005: <https://cert.europa.eu/publications/security-advisories/2026-005/>
- Upstream patch: torvalds/linux commit `a664bf3d603d`

## License

MIT — see `LICENSE`.
