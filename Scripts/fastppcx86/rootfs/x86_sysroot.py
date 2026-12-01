#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Pinned Arch Linux x86_64 + multilib sysroot: resolve, fetch, verify, extract, hash.

Subcommands:
  resolve       parse core.db/extra.db/multilib.db from the mirror, compute the depends
                closure of the manifest's roots and rewrite the manifest's package pins
  fetch         download pinned packages and signatures into a cache, check sha256 and
                OpenPGP Web-of-Trust signatures against the Arch Linux Master Keys
  extract       extract the pinned packages into a sysroot directory and materialize
                the Mozilla TLS root CA bundle for immediate HTTPS connectivity
  hash          content hash of a tree (sorted paths, sha256, modes, symlink targets)
  align         PT_LOAD p_align distribution of every x86_64 and i386 ELF file in a tree
  publish       upload this manifest's pinned files from the cache to an rclone snapshot
  overlay-init  prepare a per-user rootfs overlay for guest pacman: a local package
                database describing the pinned base, multilib-enabled pacman.conf +
                mirrorlist, and (--with-pacman) pacman + archlinux-keyring extracted into it

Needs only Python 3 (stdlib), zstd (for .zst packages) and gpg/gpgv (for signature checks).
Never needs root or an x86_64 build host.
"""

import argparse
import collections
import hashlib
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

FORMAT = "1"
SKIP_MEMBERS = {".PKGINFO", ".INSTALL", ".MTREE", ".BUILDINFO", ".CHANGELOG"}
# Bare host-identity, DNS, timezone, and mount template stubs shipped by Arch's
# `filesystem` package, plus runtime/mount-point/kernel-FS directory trees that
# belong strictly to the host (or container /) rather than the RootFS.
HOST_ETC_STUBS = {
    "etc/passwd",
    "etc/group",
    "etc/shadow",
    "etc/gshadow",
    "etc/hosts",
    "etc/hostname",
    "etc/resolv.conf",
    "etc/localtime",
    "etc/machine-id",
    "etc/fstab",
    "etc/subuid",
    "etc/subgid",
}
HOST_ONLY_DIRS = (
    "home",
    "mnt",
    "media",
    "srv",
    "tmp",
    "var/tmp",
    "var/run",
    "var/lock",
    "dev",
    "run",
    "proc",
    "sys",
)


def is_host_only_rel(rel):
    if rel in HOST_ETC_STUBS:
        return True
    return any(rel == d or rel.startswith(d + "/") for d in HOST_ONLY_DIRS)
# Systemd/udev/kernel hooks that target PID 1, root udevd, or host kernel state
# and therefore cannot run inside a rootless user-namespace guest pacman transaction.
MASKED_SYSTEMD_HOOKS = (
    "20-systemd-sysusers.hook",
    "21-systemd-tmpfiles.hook",
    "25-systemd-binfmt.hook",
    "25-systemd-catalog.hook",
    "25-systemd-hwdb.hook",
    "25-systemd-sysctl.hook",
    "30-systemd-daemon-reload-system.hook",
    "30-systemd-daemon-reload-user.hook",
    "35-systemd-enqueue-marked.hook",
    "35-systemd-udev-reload.hook",
    "35-systemd-update.hook",
    "36-systemd-modules-load.hook",
    "60-depmod.hook",
    "dbus-reload.hook",
)
KEYRING_GPG_MEMBER = "usr/share/pacman/keyrings/archlinux.gpg"
KEYRING_REVOKED_MEMBER = "usr/share/pacman/keyrings/archlinux-revoked"

# Fast global Geo-CDN mirror tried ahead of the date-pinned Arch Linux Archive URL
# in the manifest header when fetching exact pinned package filenames (sha256 + PGP
# verified). When a package rolls on the CDN, fetch_one falls back seamlessly to the
# immutable archive.archlinux.org snapshot recorded in the manifest.
FAST_CDN_MIRROR = "https://geo.mirror.pkgbuild.com"
PUBLISH_REMOTE = "r2:omarchyppc64le/x86rootfs"

VERBOSE = False
QUIET_SUMMARY = False


def log(*a):
    print(*a, file=sys.stderr, flush=True)


def vlog(*a):
    if VERBOSE:
        print(*a, file=sys.stderr, flush=True)


def fmt_mb(nbytes):
    return f"{nbytes / (1024 * 1024):.1f} MB"


def fmt_mb_pair(done_bytes, total_bytes):
    return f"{done_bytes / (1024 * 1024):.0f}/{total_bytes / (1024 * 1024):.0f} MB"


class ProgressBar:
    """Compact single-line TTY progress bar on stderr with graceful non-TTY fallback."""

    def __init__(self, label, total):
        self.label = label
        self.total = max(1, int(total))
        self.current = 0
        self.is_tty = sys.stderr.isatty() and not VERBOSE
        self.last_draw = 0.0
        if not self.is_tty and not VERBOSE:
            log(f"  • {self.label}...")

    def update(self, current, detail="", force=False):
        self.current = min(max(0, int(current)), self.total)
        if not self.is_tty:
            return
        now = time.monotonic()
        if not force and (now - self.last_draw) < 0.05 and self.current < self.total:
            return
        self.last_draw = now
        cols = shutil.get_terminal_size((80, 24)).columns
        pct = int((self.current * 100) // self.total)
        bar_width = 18 if cols >= 92 else 12
        filled = (self.current * bar_width) // self.total
        bar = "█" * filled + "░" * (bar_width - filled)
        suffix = f"  {detail}" if detail else ""
        line = f"  \033[32m●\033[0m {self.label:<26} [{bar}] {pct:3d}%{suffix}"
        # Account for the 9 invisible ANSI escape chars when clipping to terminal width
        max_len = max(40, cols - 1) + 9
        if len(line) > max_len:
            line = line[:max_len]
        sys.stderr.write("\r\033[K" + line)
        sys.stderr.flush()

    def finish(self, detail=""):
        suffix = f" ({detail})" if detail else ""
        if self.is_tty:
            sys.stderr.write(f"\r\033[K  \033[32m✓\033[0m {self.label}{suffix}\n")
            sys.stderr.flush()
        else:
            log(f"  ✓ {self.label}{suffix}")


def die(msg, code=1):
    if sys.stderr.isatty():
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()
    log("error: " + msg)
    sys.exit(code)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def repo_file_url(mirror, repo, filename, arch="x86_64"):
    base = mirror.rstrip("/")
    return f"{base}/{repo}/os/{arch}/{filename}"


def download(url, dest, on_chunk=None):
    tmp = dest + ".part"
    vlog(f"  fetch {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "fastppcx86-sysroot/1"})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        while True:
            chunk = r.read(1 << 18)
            if not chunk:
                break
            f.write(chunk)
            if on_chunk is not None:
                on_chunk(len(chunk))
        lastmod = r.headers.get("Last-Modified", "")
    os.replace(tmp, dest)
    return lastmod


# --------------------------------------------------------------------------- manifest

class Manifest:
    def __init__(self):
        self.header = {}          # key -> value (single-valued)
        self.dbs = []             # (repo, sha256, lastmod)
        self.roots = []
        self.keyring = None       # dict
        self.pkgs = []            # dicts
        self.comments = []

    @staticmethod
    def load(path):
        m = Manifest()
        with open(path) as f:
            for lineno, line in enumerate(f, 1):
                s = line.rstrip("\n")
                if not s.strip() or s.lstrip().startswith("#"):
                    if lineno <= 40 and s.startswith("#"):
                        m.comments.append(s)
                    continue
                t = s.split()
                k = t[0]
                if k in ("format", "arch", "mirror", "keyring-fingerprint", "snapshot"):
                    m.header[k] = " ".join(t[1:])
                elif k == "db":
                    m.dbs.append((t[1], t[2], " ".join(t[3:])))
                elif k == "root":
                    m.roots.extend(t[1:])
                elif k in ("pkg", "keyring"):
                    d = dict(name=t[1], version=t[2], repo=t[3], filename=t[4], sha256=t[5],
                             csize=int(t[6]), isize=int(t[7]))
                    if k == "pkg":
                        m.pkgs.append(d)
                    else:
                        m.keyring = d
                else:
                    die(f"{path}:{lineno}: unknown manifest key {k!r}")
        if m.header.get("format") != FORMAT:
            die(f"{path}: manifest format {m.header.get('format')!r}, expected {FORMAT}")
        return m

    def save(self, path):
        out = []
        out.extend(self.comments)
        out.append(f"format {FORMAT}")
        for k in ("arch", "mirror", "keyring-fingerprint", "snapshot"):
            if k in self.header:
                out.append(f"{k} {self.header[k]}")
        for repo, sha, lm in self.dbs:
            out.append(f"db {repo} {sha} {lm}")
        for i in range(0, len(self.roots), 8):
            out.append("root " + " ".join(self.roots[i:i + 8]))

        def pl(k, d):
            return (f"{k} {d['name']} {d['version']} {d['repo']} {d['filename']} "
                    f"{d['sha256']} {d['csize']} {d['isize']}")

        if self.keyring:
            out.append(pl("keyring", self.keyring))
        for d in sorted(self.pkgs, key=lambda d: d["name"]):
            out.append(pl("pkg", d))
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            f.write("\n".join(out) + "\n")
        os.replace(tmp, path)


# --------------------------------------------------------------------------- resolve

def parse_db(path, repo):
    """Return {name: entry}. Handles both split and merged pacman db layouts."""
    pkgs = {}
    fields = collections.defaultdict(dict)
    with tarfile.open(path, "r:*") as tf:
        for mem in tf:
            if not mem.isfile():
                continue
            d = mem.name.split("/")[0]
            data = tf.extractfile(mem).read().decode()
            key = None
            for line in data.split("\n"):
                if line.startswith("%") and line.endswith("%"):
                    key = line[1:-1]
                    fields[d].setdefault(key, [])
                elif line and key:
                    fields[d][key].append(line)
    bad = []
    for d, f in fields.items():
        if not f.get("NAME") or not f.get("SHA256SUM"):
            bad.append(d)
            continue
        name = f["NAME"][0]
        pkgs[name] = dict(
            name=name, version=f["VERSION"][0], filename=f["FILENAME"][0],
            sha256=f["SHA256SUM"][0], csize=int(f["CSIZE"][0]),
            isize=int(f.get("ISIZE", ["0"])[0]), repo=repo,
            depends=f.get("DEPENDS", []), provides=f.get("PROVIDES", []),
            arch=f.get("ARCH", [""])[0], pgpsig=f.get("PGPSIG", [""])[0])
    if bad:
        log(f"  {repo}.db: skipped {len(bad)} malformed entries: {' '.join(sorted(bad)[:5])}")
    return pkgs


def depname(dep):
    return re.split(r"[<>=]", dep, maxsplit=1)[0]


def cmd_resolve(a):
    m = Manifest.load(a.manifest)
    mirror = a.mirror or m.header["mirror"]
    arch = m.header.get("arch", "x86_64")
    os.makedirs(a.cache, exist_ok=True)
    repos = a.repos.split(",")
    dbs = []
    m.dbs = []
    for repo in repos:
        p = os.path.join(a.cache, f"{repo}.db")
        lm = download(repo_file_url(mirror, repo, f"{repo}.db", arch), p)
        m.dbs.append((repo, sha256_file(p), lm.replace(" ", "_") if lm else "-"))
        dbs.append(parse_db(p, repo))
    byname = {}
    provides = collections.defaultdict(list)
    for db in dbs:
        for name, e in db.items():
            if name not in byname:
                byname[name] = e
    for name in sorted(byname):
        for pv in byname[name]["provides"]:
            provides[depname(pv)].append(name)
    prefer = dict(x.split("=", 1) for x in (a.prefer or []))

    selected = {}
    queue = list(m.roots)
    while queue:
        dep = queue.pop(0)
        n = depname(dep)
        if n in selected:
            continue
        if n in byname:
            pick = n
        else:
            cands = provides.get(n, [])
            already = [c for c in cands if c in selected]
            if already:
                continue
            if not cands:
                die(f"unresolvable dependency {dep!r}")
            pick = prefer.get(n) or cands[0]
            if len(cands) > 1:
                log(f"  note: {n} provided by {cands}; picked {pick}")
        if pick in selected:
            continue
        e = byname[pick]
        selected[pick] = e
        queue.extend(e["depends"])
    m.pkgs = [dict((k, e[k]) for k in ("name", "version", "repo", "filename", "sha256",
                                        "csize", "isize")) for e in selected.values()]
    kr = byname.get("archlinux-keyring")
    if not kr:
        die("archlinux-keyring not found in repos")
    m.keyring = dict((k, kr[k]) for k in ("name", "version", "repo", "filename", "sha256",
                                          "csize", "isize"))
    m.header["mirror"] = mirror
    m.save(a.manifest)
    tot = sum(p["csize"] for p in m.pkgs)
    itot = sum(p["isize"] for p in m.pkgs)
    log(f"resolved {len(m.pkgs)} packages, {tot/1e6:.1f} MB download, "
        f"{itot/1e6:.1f} MB installed; manifest {a.manifest} rewritten")


# --------------------------------------------------------------------------- fetch/verify

def fetch_one(mirrors, repo, filename, sha, cache, want_sig=True, arch="x86_64", on_progress=None):
    dest = os.path.join(cache, filename)
    if os.path.exists(dest) and sha256_file(dest) != sha:
        vlog(f"  {filename}: cached copy has wrong sha256, kept as .bad, refetching")
        os.replace(dest, dest + ".bad")
    last_err = None
    if not os.path.exists(dest):
        for mir in mirrors:
            attempt_bytes = 0

            def _chunk(n):
                nonlocal attempt_bytes
                attempt_bytes += n
                if on_progress is not None:
                    on_progress(attempt_bytes)

            try:
                download(repo_file_url(mir, repo, filename, arch), dest, on_chunk=_chunk)
                break
            except Exception as e:
                last_err = e
                vlog(f"  {mir}: {e}")
        else:
            die(f"{filename}: not downloadable from any mirror ({last_err}).")
    got = sha256_file(dest)
    if got != sha:
        os.rename(dest, dest + ".bad")
        die(f"{filename}: sha256 mismatch: manifest {sha}, got {got} (kept as .bad)")
    if want_sig and not os.path.exists(dest + ".sig"):
        for mir in mirrors:
            try:
                download(repo_file_url(mir, repo, filename + ".sig", arch), dest + ".sig")
                break
            except Exception as e:
                last_err = e
        else:
            die(f"{filename}.sig: not downloadable ({last_err})")
    return dest


def read_keyring_members(pkgpath):
    out = {}
    for mem, fobj in iter_pkg(pkgpath):
        n = mem.name.lstrip("./")
        if n in (KEYRING_GPG_MEMBER, KEYRING_REVOKED_MEMBER) and fobj is not None:
            out[n] = fobj.read()
    return out


class Verifier:
    """Verify Arch Linux package signatures via 3-of-5 Master-Key Web-of-Trust."""

    def __init__(self, m, cache, keyring_pkg):
        master_fprs = [x.strip().upper() for x in m.header["keyring-fingerprint"].split() if x.strip()]
        if not master_fprs:
            die("manifest keyring-fingerprint header lists no master key fingerprints")
        self.home = tempfile.mkdtemp(prefix="fastppcx86-gpg-")
        os.chmod(self.home, 0o700)
        with open(os.path.join(self.home, "gpg.conf"), "w") as f:
            f.write("no-greeting\nno-permission-warning\ncompletes-needed 3\nmarginals-needed 3\nmax-cert-depth 5\n")

        members = read_keyring_members(keyring_pkg)
        if KEYRING_GPG_MEMBER not in members:
            die(f"{KEYRING_GPG_MEMBER} missing from {keyring_pkg}")

        kr = os.path.join(self.home, "archlinux.gpg")
        with open(kr, "wb") as f:
            f.write(members[KEYRING_GPG_MEMBER])

        gpg = ["gpg", "--homedir", self.home, "--batch", "--quiet"]
        subprocess.run(gpg + ["--import", kr], check=True, stderr=subprocess.DEVNULL)

        # Verify all pinned Master Keys are present before trusting anything.
        cols_all = subprocess.run(gpg + ["--with-colons", "--list-keys"] + master_fprs,
                                  capture_output=True, text=True)
        present_fprs = set(re.findall(r"^fpr:+([0-9A-F]+):", cols_all.stdout, re.M))
        missing_masters = [f for f in master_fprs if f not in present_fprs]
        if cols_all.returncode != 0 or missing_masters:
            die(f"pinned Arch Master Key(s) missing from {KEYRING_GPG_MEMBER}: {missing_masters}")

        # Remove any revoked keys shipped in archlinux-revoked.
        revoked_raw = members.get(KEYRING_REVOKED_MEMBER, b"").decode("utf-8", errors="replace")
        revoked = [ln.split(":")[0].strip() for ln in revoked_raw.splitlines()
                   if ln.strip() and not ln.lstrip().startswith("#")]
        if revoked:
            subprocess.run(gpg + ["--yes", "--delete-keys"] + revoked,
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Assign ultimate ownertrust strictly to the pinned Arch Linux Master Keys and
        # compute Web-of-Trust validity across packager keys.
        ownertrust = "".join(f"{fpr}:6:\n" for fpr in master_fprs)
        subprocess.run(gpg + ["--import-ownertrust"], input=ownertrust, text=True,
                       check=True, stderr=subprocess.DEVNULL)
        subprocess.run(gpg + ["--check-trustdb"], check=True, stderr=subprocess.DEVNULL)

        cols = subprocess.run(gpg + ["--with-colons", "--list-keys"],
                              capture_output=True, text=True, check=True).stdout
        valid_fprs = []
        want_fpr = False
        for line in cols.splitlines():
            parts = line.split(":")
            if parts[0] == "pub":
                want_fpr = parts[1] in ("f", "u")
            elif parts[0] == "fpr" and want_fpr:
                valid_fprs.append(parts[9])
                want_fpr = False
        if not valid_fprs:
            die("no Web-of-Trust validated packager keys found in archlinux.gpg")

        self.gpgv_kr = os.path.join(self.home, "trusted.gpg")
        with open(self.gpgv_kr, "wb") as f:
            f.write(subprocess.run(gpg + ["--export"] + valid_fprs,
                                   check=True, capture_output=True).stdout)

    def verify(self, path):
        r = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", self.gpgv_kr,
                            path + ".sig", path], capture_output=True, text=True)
        valid = re.findall(r"^\[GNUPG:\] VALIDSIG (\S+)", r.stdout, re.M)
        if r.returncode != 0 or not valid:
            die(f"{os.path.basename(path)}: signature verification failed\n{r.stdout}{r.stderr}")

    def close(self):
        shutil.rmtree(self.home, ignore_errors=True)


def mirrors_of(a, m):
    if a.mirror:
        return a.mirror
    header = m.header["mirror"]
    out = [FAST_CDN_MIRROR]
    if header not in out:
        out.append(header)
    snap = m.header.get("snapshot")
    if snap and snap not in out:
        out.append(snap)
    return out


def do_fetch(a, m):
    os.makedirs(a.cache, exist_ok=True)
    mirrors = mirrors_of(a, m)
    arch = m.header.get("arch", "x86_64")
    sig = not a.no_verify_signatures
    ordered = sorted(m.pkgs, key=lambda d: d["name"])
    total_pkgs = len(ordered) + 1
    total_bytes = m.keyring["csize"] + sum(p["csize"] for p in ordered)
    need_download = any(
        not os.path.exists(os.path.join(a.cache, item["filename"]))
        for item in [m.keyring] + ordered
    )
    label = "Downloading & verifying" if need_download else "Verifying cached packages"
    bar = ProgressBar(label, total_bytes)
    done_bytes = 0

    kp = fetch_one(
        mirrors, m.keyring["repo"], m.keyring["filename"], m.keyring["sha256"],
        a.cache, sig, arch,
        on_progress=lambda cur: bar.update(done_bytes + cur, f"{fmt_mb_pair(done_bytes + cur, total_bytes)} (1/{total_pkgs})"),
    )
    done_bytes += m.keyring["csize"]
    bar.update(done_bytes, f"{fmt_mb_pair(done_bytes, total_bytes)} (1/{total_pkgs})")

    ver = None
    if sig:
        if not shutil.which("gpg") or not shutil.which("gpgv"):
            die("gpg/gpgv not found; install them or pass --no-verify-signatures")
        ver = Verifier(m, a.cache, kp)
        ver.verify(kp)

    paths = []
    for idx, p in enumerate(ordered, 2):
        path = fetch_one(
            mirrors, p["repo"], p["filename"], p["sha256"], a.cache, sig, arch,
            on_progress=lambda cur, i=idx: bar.update(done_bytes + cur, f"{fmt_mb_pair(done_bytes + cur, total_bytes)} ({i}/{total_pkgs})"),
        )
        if ver:
            ver.verify(path)
        done_bytes += p["csize"]
        bar.update(done_bytes, f"{fmt_mb_pair(done_bytes, total_bytes)} ({idx}/{total_pkgs})")
        paths.append((p, path))
    if ver:
        ver.close()
    sig_note = "PGP + sha256 OK" if sig else "sha256 OK"
    bar.finish(f"{len(paths)} pkgs, {fmt_mb(sum(p['csize'] for p in ordered))}, {sig_note}")
    return paths


def cmd_fetch(a):
    do_fetch(a, Manifest.load(a.manifest))


# --------------------------------------------------------------------------- extract

def iter_pkg(path):
    """Yield (TarInfo, fileobj-or-None) for a package, streaming."""
    proc = None
    if path.endswith(".zst"):
        if not shutil.which("zstd"):
            die("zstd not found (needed for .pkg.tar.zst)")
        proc = subprocess.Popen(["zstd", "-dcq", path], stdout=subprocess.PIPE)
        tf = tarfile.open(fileobj=proc.stdout, mode="r|")
    elif path.endswith(".xz"):
        tf = tarfile.open(path, mode="r|xz")
    elif path.endswith(".gz"):
        tf = tarfile.open(path, mode="r|gz")
    else:
        tf = tarfile.open(path, mode="r|")
    try:
        for mem in tf:
            yield mem, (tf.extractfile(mem) if mem.isreg() else None)
    finally:
        tf.close()
        if proc:
            try:
                while proc.stdout.read(1 << 20):
                    pass
            except OSError:
                pass
            proc.stdout.close()
            if proc.wait() != 0:
                die(f"zstd failed on {path}")


def safe_rel(name):
    n = name
    while n.startswith("./"):
        n = n[2:]
    n = n.strip("/")
    parts = [x for x in n.split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts):
        die(f"refusing path with '..': {name}")
    return "/".join(parts)


def ensure_parent(root, rel, dirmodes):
    """Create parent directories, refusing to traverse symlinks."""
    cur = root
    for comp in rel.split("/")[:-1]:
        cur = os.path.join(cur, comp)
        if os.path.islink(cur):
            die(f"package path {rel} traverses symlink {cur}")
        if not os.path.isdir(cur):
            os.mkdir(cur, 0o755)
            dirmodes.setdefault(os.path.relpath(cur, root), 0o755)


def make_writable_tree(path):
    for dp, dns, fns in os.walk(path):
        for n in dns:
            p = os.path.join(dp, n)
            if not os.path.islink(p):
                os.chmod(p, (os.lstat(p).st_mode & 0o7777) | 0o700)


def populate_ca_bundle(dest):
    """Deterministically build /etc/ca-certificates/extracted/tls-ca-bundle.pem from
    mozilla.trust.p11-kit so HTTPS works immediately in Steam, curl, and pacman
    even though pacman post-transaction hooks do not run during pure tar extraction."""
    p11_src = os.path.join(dest, "usr", "share", "ca-certificates", "trust-source", "mozilla.trust.p11-kit")
    if not os.path.isfile(p11_src):
        return 0
    certs = []
    with open(p11_src, "r", encoding="utf-8", errors="replace") as f:
        text = f.read()
    for block in text.split("[p11-kit-object-v1]"):
        if "-----BEGIN CERTIFICATE-----" not in block:
            continue
        header, rest = block.split("-----BEGIN CERTIFICATE-----", 1)
        if "trusted: true" not in header or "distrusted: true" in header:
            continue
        if "-----END CERTIFICATE-----" not in rest:
            continue
        body = rest.split("-----END CERTIFICATE-----", 1)[0]
        label_m = re.search(r'^label:\s*"([^"]+)"', header, re.M)
        label = label_m.group(1) if label_m else ""
        pem = (f"# {label}\n" if label else "") + "-----BEGIN CERTIFICATE-----" + body + "-----END CERTIFICATE-----\n"
        certs.append(pem)
    if not certs:
        return 0
    ext_dir = os.path.join(dest, "etc", "ca-certificates", "extracted")
    os.makedirs(ext_dir, exist_ok=True)
    bundle = "".join(certs)
    for fname in ("tls-ca-bundle.pem", "ca-bundle.trust.crt"):
        outp = os.path.join(ext_dir, fname)
        if os.path.lexists(outp):
            os.unlink(outp)
        with open(outp, "w", encoding="utf-8") as f:
            f.write(bundle)
        os.chmod(outp, 0o444)
    return len(certs)


def extract(pkgs_paths, dest, force):
    if os.path.lexists(dest):
        if os.listdir(dest) and not force:
            die(f"{dest} exists and is not empty (use --force to replace it)")
        make_writable_tree(dest)
        shutil.rmtree(dest)
    os.makedirs(dest)
    dirmodes = {}
    owner = {}
    collisions = []
    scriptlets = []
    sources = [(p["name"], path) for p, path in pkgs_paths]
    bar = ProgressBar("Extracting RootFS", len(sources))
    for idx, (pname, path) in enumerate(sources, 1):
        links = []
        for mem, fobj in iter_pkg(path):
            rel = safe_rel(mem.name)
            if not rel:
                continue
            if rel in SKIP_MEMBERS:
                if rel == ".INSTALL":
                    scriptlets.append(pname)
                continue
            if is_host_only_rel(rel):
                continue
            full = os.path.join(dest, rel)
            ensure_parent(dest, rel, dirmodes)
            if mem.isdir():
                if os.path.islink(full):
                    continue
                if not os.path.isdir(full):
                    os.mkdir(full, 0o700)
                dirmodes[rel] = mem.mode & 0o7777
                continue
            if os.path.lexists(full):
                if os.path.isdir(full) and not os.path.islink(full):
                    die(f"{pname}: {rel} is a directory in an earlier package")
                if owner.get(rel) not in (None, pname):
                    collisions.append((rel, owner[rel], pname))
                if not os.path.islink(full):
                    os.chmod(full, 0o600)
                os.unlink(full)
            owner[rel] = pname
            if mem.issym():
                os.symlink(mem.linkname, full)
            elif mem.islnk():
                links.append((safe_rel(mem.linkname), rel, mem.mode & 0o7777))
                continue
            elif mem.isreg():
                with open(full, "wb") as f:
                    shutil.copyfileobj(fobj, f, 1 << 20)
                os.chmod(full, mem.mode & 0o7777)
                os.utime(full, (mem.mtime, mem.mtime))
            else:
                vlog(f"  skipped special file {rel} ({pname}, type {mem.type!r})")
                continue
        for target, rel, mode in links:
            full = os.path.join(dest, rel)
            ensure_parent(dest, rel, dirmodes)
            if os.path.lexists(full):
                os.unlink(full)
            shutil.copy2(os.path.join(dest, target), full)
            os.chmod(full, mode)
        bar.update(idx, f"({idx}/{len(sources)}) {pname}")
    ca_count = populate_ca_bundle(dest)
    # Materialize standard systemd-tmpfiles /etc symlinks (usr/lib/tmpfiles.d/etc.conf)
    # that Arch's filesystem package creates post-install rather than in the tarball;
    # pressure-vessel's srt-client-container bind-mounts <rootfs>/etc/os-release via bwrap.
    etc_dir = os.path.join(dest, "etc")
    os.makedirs(etc_dir, exist_ok=True)
    if os.path.isfile(os.path.join(dest, "usr", "lib", "os-release")):
        os_rel_link = os.path.join(etc_dir, "os-release")
        if not os.path.lexists(os_rel_link):
            os.symlink("../usr/lib/os-release", os_rel_link)
    mtab_link = os.path.join(etc_dir, "mtab")
    if not os.path.lexists(mtab_link):
        os.symlink("../proc/self/mounts", mtab_link)
    for rel in sorted(dirmodes, key=lambda r: -r.count("/")):
        os.chmod(os.path.join(dest, rel), dirmodes[rel])
    os.chmod(dest, 0o755)
    ca_note = f", {ca_count} TLS root CAs" if ca_count else ""
    bar.finish(f"{len(sources)} pkgs{ca_note}")
    return collisions, scriptlets


def cmd_extract(a):
    m = Manifest.load(a.manifest)
    paths = do_fetch(a, m)
    dest = os.path.abspath(a.dest)
    vlog(f"extracting into {dest}")
    collisions, scriptlets = extract(paths, dest, a.force)
    for rel, o, n in collisions:
        vlog(f"  file collision: {rel} from {o} replaced by {n}")
    vlog(f"  install scriptlets NOT run: {', '.join(scriptlets) or 'none'}")
    digest, count = tree_hash(dest, a.contents_out, show_progress=True)
    if not QUIET_SUMMARY:
        print(f"sysroot {dest}")
        print(f"packages {len(paths)} download_bytes {sum(p['csize'] for p, _ in paths)} "
              f"installed_bytes {sum(p['isize'] for p, _ in paths)}")
        print(f"entries {count}")
        print(f"content-hash sha256:{digest}")


# --------------------------------------------------------------------------- hash

def tree_entries(root, show_progress=False):
    all_nodes = []
    for dp, dns, fns in os.walk(root):
        dns.sort()
        for n in dns + fns:
            all_nodes.append(os.path.join(dp, n))
    bar = ProgressBar("Indexing RootFS contents", len(all_nodes)) if show_progress else None
    out = []
    for idx, p in enumerate(all_nodes, 1):
        rel = os.path.relpath(p, root)
        st = os.lstat(p)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            out.append((rel, f"l {os.readlink(p)}"))
        elif stat.S_ISDIR(st.st_mode):
            out.append((rel, f"d {mode:04o}"))
        elif stat.S_ISREG(st.st_mode):
            if not mode & 0o400:
                os.chmod(p, mode | 0o400)
                try:
                    digest = sha256_file(p)
                finally:
                    os.chmod(p, mode)
            else:
                digest = sha256_file(p)
            out.append((rel, f"f {mode:04o} {digest}"))
        else:
            out.append((rel, f"? {mode:04o}"))
        if bar is not None:
            bar.update(idx, f"({idx}/{len(all_nodes)})")
    out.sort(key=lambda e: e[0].encode("utf-8", "surrogateescape"))
    if bar is not None:
        bar.finish(f"{len(out)} files")
    return out


def tree_hash(root, contents_out=None, show_progress=False):
    ents = tree_entries(root, show_progress=show_progress)
    h = hashlib.sha256()
    lines = []
    for rel, desc in ents:
        line = f"{desc} {rel}\n"
        lines.append(line)
        h.update(line.encode("utf-8", "surrogateescape"))
    if contents_out:
        with open(contents_out, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.writelines(lines)
    return h.hexdigest(), len(ents)


def cmd_hash(a):
    digest, count = tree_hash(a.root, a.contents_out)
    print(f"entries {count}")
    print(f"content-hash sha256:{digest}")


# --------------------------------------------------------------------------- align

def elf_loads(path):
    with open(path, "rb") as f:
        hdr = f.read(64)
        if len(hdr) < 52 or hdr[:4] != b"\x7fELF" or hdr[5] != 1:
            return None
        elf_class = hdr[4]
        aligns = []
        if elf_class == 2 and len(hdr) >= 64:
            e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
            e_phoff, = struct.unpack_from("<Q", hdr, 32)
            e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 54)
            if e_phoff and e_phnum:
                f.seek(e_phoff)
                ph = f.read(e_phentsize * e_phnum)
                for i in range(e_phnum):
                    off = i * e_phentsize
                    if off + 56 > len(ph):
                        break
                    p_type, = struct.unpack_from("<I", ph, off)
                    if p_type == 1:
                        aligns.append(struct.unpack_from("<Q", ph, off + 48)[0])
        elif elf_class == 1:
            e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
            e_phoff, = struct.unpack_from("<I", hdr, 28)
            e_phentsize, e_phnum = struct.unpack_from("<HH", hdr, 42)
            if e_phoff and e_phnum:
                f.seek(e_phoff)
                ph = f.read(e_phentsize * e_phnum)
                for i in range(e_phnum):
                    off = i * e_phentsize
                    if off + 32 > len(ph):
                        break
                    p_type, = struct.unpack_from("<I", ph, off)
                    if p_type == 1:
                        aligns.append(struct.unpack_from("<I", ph, off + 28)[0])
        else:
            return None
        tname = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}.get(e_type, str(e_type))
        return (tname, e_machine, aligns)


def cmd_align(a):
    dist = collections.Counter()
    segs = collections.Counter()
    by_mach = collections.Counter()
    for dp, dns, fns in os.walk(a.root):
        for n in fns:
            p = os.path.join(dp, n)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            try:
                r = elf_loads(p)
            except OSError:
                continue
            if r is None:
                continue
            tname, mach, aligns = r
            if mach not in (62, 3):  # EM_X86_64 = 62, EM_386 = 3
                continue
            by_mach[mach] += 1
            if not aligns:
                continue
            for x in aligns:
                segs[x] += 1
            dist[(mach, tname, min(aligns))] += 1
    print(f"x86 ELF files: x86_64={by_mach[62]} i386={by_mach[3]} ({sum(segs.values())} PT_LOAD segments)")
    for (mach, t, al), c in sorted(dist.items()):
        mname = "x86_64" if mach == 62 else "i386"
        print(f"  {mname:6s}  min p_align {al:#8x}  {t:4s}  {c} files")


# --------------------------------------------------------------------------- overlay-init

ALPM_DB_VERSION = "9"
META_MEMBERS = {".PKGINFO", ".MTREE", ".INSTALL", ".BUILDINFO", ".CHANGELOG"}


def parse_pkginfo(text):
    info = collections.defaultdict(list)
    for line in text.splitlines():
        if line.startswith("#") or " = " not in line:
            continue
        key, value = line.split(" = ", 1)
        info[key.strip()].append(value.strip())
    return info


def read_package(path, dest=None, base=None):
    info = {}
    files = []
    md5s = {}
    mtree = install = None
    links = []
    dirmodes = {}
    for mem, fobj in iter_pkg(path):
        rel = safe_rel(mem.name)
        if not rel:
            continue
        if rel in META_MEMBERS:
            data = fobj.read() if fobj else b""
            if rel == ".PKGINFO":
                info = parse_pkginfo(data.decode())
            elif rel == ".MTREE":
                mtree = data
            elif rel == ".INSTALL":
                install = data
            continue
        files.append(rel + "/" if mem.isdir() else rel)
        want_md5 = mem.isreg() and (not info or rel in info.get("backup", []))
        if dest is None:
            if want_md5:
                md5s[rel] = hashlib.md5(fobj.read()).hexdigest()
            continue
        if is_host_only_rel(rel):
            continue
        full = os.path.join(dest, rel)
        if base:
            parts = rel.split("/")
            for i in range(1, len(parts) + (1 if mem.isdir() else 0)):
                prefix = "/".join(parts[:i])
                if os.path.islink(os.path.join(base, prefix)) and not os.path.lexists(os.path.join(dest, prefix)):
                    die(f"{os.path.basename(path)}: {rel} runs through the base's symlink {prefix}")
        ensure_parent(dest, rel, dirmodes)
        if mem.isdir():
            if not os.path.isdir(full) or os.path.islink(full):
                if os.path.lexists(full):
                    die(f"{path}: {rel} is a directory in the package but not in {dest}")
                os.mkdir(full, 0o700)
                dirmodes[rel] = mem.mode & 0o7777
            continue
        if os.path.lexists(full):
            if os.path.isdir(full) and not os.path.islink(full):
                die(f"{path}: {rel} is a directory in {dest}")
            os.unlink(full)
        if mem.issym():
            os.symlink(mem.linkname, full)
        elif mem.islnk():
            links.append((safe_rel(mem.linkname), rel, mem.mode & 0o7777))
        elif mem.isreg():
            h = hashlib.md5()
            with open(full, "wb") as f:
                for chunk in iter(lambda: fobj.read(1 << 20), b""):
                    h.update(chunk)
                    f.write(chunk)
            if want_md5:
                md5s[rel] = h.hexdigest()
            os.chmod(full, mem.mode & 0o7777)
            os.utime(full, (mem.mtime, mem.mtime))
        else:
            log(f"  skipped special file {rel} ({os.path.basename(path)}, type {mem.type!r})")
    if dest is not None:
        for target, rel, mode in links:
            full = os.path.join(dest, rel)
            if os.path.lexists(full):
                os.unlink(full)
            shutil.copy2(os.path.join(dest, target), full)
            os.chmod(full, mode)
        for rel in sorted(dirmodes, key=lambda r: -r.count("/")):
            os.chmod(os.path.join(dest, rel), dirmodes[rel])
    if not info:
        die(f"{path}: no .PKGINFO")
    return info, files, md5s, mtree, install


def write_local_entry(local, info, files, md5s, mtree, install, explicit):
    name, version = info["pkgname"][0], info["pkgver"][0]
    entry = os.path.join(local, f"{name}-{version}")
    os.makedirs(entry, exist_ok=True)

    def section(key, values):
        values = [v for v in values if v]
        return f"%{key}%\n" + "".join(v + "\n" for v in values) + "\n" if values else ""

    builddate = info.get("builddate", ["0"])
    desc = "".join([
        section("NAME", [name]), section("VERSION", [version]), section("BASE", info.get("pkgbase", [])),
        section("DESC", info.get("pkgdesc", [])), section("URL", info.get("url", [])),
        section("ARCH", info.get("arch", [])), section("BUILDDATE", builddate),
        section("INSTALLDATE", builddate), section("PACKAGER", info.get("packager", [])),
        section("SIZE", info.get("size", [])), section("REASON", [] if explicit else ["1"]),
        section("GROUPS", info.get("group", [])), section("LICENSE", info.get("license", [])),
        section("VALIDATION", ["pgp"]), section("REPLACES", info.get("replaces", [])),
        section("DEPENDS", info.get("depend", [])), section("OPTDEPENDS", info.get("optdepend", [])),
        section("CONFLICTS", info.get("conflict", [])), section("PROVIDES", info.get("provides", [])),
        section("XDATA", info.get("xdata", [])),
    ])
    backup = [f"{b}\t{md5s[b]}" for b in info.get("backup", []) if b in md5s]
    listing = section("FILES", sorted(set(files), key=lambda s: s.encode("utf-8", "surrogateescape"))) + section("BACKUP", backup)
    with open(os.path.join(entry, "desc"), "w") as f:
        f.write(desc)
    with open(os.path.join(entry, "files"), "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(listing)
    if mtree is not None:
        with open(os.path.join(entry, "mtree"), "wb") as f:
            f.write(mtree)
    if install is not None:
        with open(os.path.join(entry, "install"), "wb") as f:
            f.write(install)
    return name


def bootstrap_packages(a, m, dest, local, installed):
    mirrors = mirrors_of(a, m)
    arch = m.header.get("arch", "x86_64")
    dbs = []
    for repo in a.repos.split(","):
        p = os.path.join(a.cache, f"{repo}.db")
        for mir in mirrors:
            try:
                download(repo_file_url(mir, repo, f"{repo}.db", arch), p)
                break
            except Exception as e:
                log(f"  {mir}: {e}")
        else:
            die(f"{repo}.db: not downloadable from any mirror")
        dbs.append(parse_db(p, repo))
    byname = {}
    for db in dbs:
        for name, e in db.items():
            byname.setdefault(name, e)
    provides = collections.defaultdict(list)
    for name in sorted(byname):
        for pv in byname[name]["provides"]:
            provides[depname(pv)].append(name)

    have = set()
    for name, info in installed.items():
        have.add(name)
        have.update(depname(pv) for pv in info.get("provides", []))
    exclude = set(a.exclude or [])
    selected, unmet = [], []
    queue = list(a.packages)
    while queue:
        dep = queue.pop(0)
        n = depname(dep)
        if n in have:
            continue
        if n in exclude:
            unmet.append(dep)
            continue
        pick = n if n in byname else (provides.get(n) or [None])[0]
        if pick is None:
            die(f"unresolvable dependency {dep!r}")
        if pick in have:
            continue
        have.add(pick)
        have.update(depname(pv) for pv in byname[pick]["provides"])
        selected.append(pick)
        queue.extend(byname[pick]["depends"])

    sig = not a.no_verify_signatures
    ver = None
    if sig:
        kp = fetch_one(mirrors, m.keyring["repo"], m.keyring["filename"], m.keyring["sha256"], a.cache, True, arch)
        ver = Verifier(m, a.cache, kp)
    vlog(f"bootstrapping {len(selected)} packages into {dest}: {' '.join(selected)}")
    bar = ProgressBar("Installing guest pacman", len(selected))
    for idx, name in enumerate(selected, 1):
        e = byname[name]
        path = fetch_one(mirrors, e["repo"], e["filename"], e["sha256"], a.cache, sig, arch)
        if ver:
            ver.verify(path)
        info, files, md5s, mtree, install = read_package(path, dest, a.base)
        write_local_entry(local, info, files, md5s, mtree, install, explicit=name in a.packages)
        if install is not None:
            vlog(f"  {name}: install scriptlet NOT run")
        bar.update(idx, f"({idx}/{len(selected)}) {name}")
    if ver:
        ver.close()
    bar.finish(f"{len(selected)} pkgs")
    if unmet:
        vlog(f"  not installed (--exclude): {' '.join(sorted(set(unmet)))}")
    return selected


def adjust_pacman_conf(dest):
    """Enable [multilib] + Omarchy Color/ILoveCandy, disable sandbox/DownloadUser/CheckSpace
    for rootless user-namespace use, and ensure /etc/pacman.d/mirrorlist has an active mirror."""
    conf = os.path.join(dest, "etc", "pacman.conf")
    if os.path.exists(conf):
        with open(conf) as f:
            lines = f.read().split("\n")
        out = []
        i = 0
        has_multilib = any(ln.strip() == "[multilib]" for ln in lines)
        has_disable_sandbox = any(ln.strip() == "DisableSandbox" for ln in lines)
        has_noextract = any(ln.lstrip().startswith("NoExtract") for ln in lines)
        noextract_globs = " ".join(sorted(HOST_ETC_STUBS) + [f"{d}*" for d in HOST_ONLY_DIRS])
        while i < len(lines):
            line = lines[i]
            if line.strip() == "[options]" and not has_noextract:
                out.append(line)
                out.append(f"NoExtract = {noextract_globs}")
                has_noextract = True
                i += 1
                continue
            if line.strip() == "#Color":
                out.append("Color")
                if not any(ln.strip() == "ILoveCandy" for ln in lines):
                    out.append("ILoveCandy")
                i += 1
                continue
            if line.strip() == "#VerbosePkgLists":
                out.append("VerbosePkgLists")
                i += 1
                continue
            if line.startswith("DownloadUser") or line.startswith("CheckSpace"):
                out.append("# fastppcx86 overlay: disabled for rootless user-namespace pacman")
                out.append("#" + line)
                if line.startswith("DownloadUser") and not has_disable_sandbox:
                    out.append("DisableSandbox")
                    has_disable_sandbox = True
                i += 1
                continue
            if not has_multilib and line.strip() == "#[multilib]":
                out.append("[multilib]")
                if i + 1 < len(lines) and lines[i + 1].strip().startswith("#Include"):
                    out.append(lines[i + 1].lstrip("#"))
                    i += 2
                    has_multilib = True
                    continue
            out.append(line)
            i += 1
        if not has_multilib:
            out.extend(["", "[multilib]", "Include = /etc/pacman.d/mirrorlist", ""])
        with open(conf, "w") as f:
            f.write("\n".join(out))

    ml_dir = os.path.join(dest, "etc", "pacman.d")
    os.makedirs(ml_dir, exist_ok=True)
    ml = os.path.join(ml_dir, "mirrorlist")
    existing = ""
    if os.path.exists(ml):
        with open(ml) as f:
            existing = f.read()
    active_line = f"Server = {FAST_CDN_MIRROR}/$repo/os/$arch"
    if not any(ln.strip() == active_line for ln in existing.splitlines()):
        with open(ml, "w") as f:
            f.write("# Configured by fastppcx86 x86_sysroot.py\n" + active_line + "\n\n" + existing)

    hooks_dir = os.path.join(ml_dir, "hooks")
    os.makedirs(hooks_dir, exist_ok=True)
    for hook_name in MASKED_SYSTEMD_HOOKS:
        hook_link = os.path.join(hooks_dir, hook_name)
        if not os.path.lexists(hook_link):
            os.symlink("/dev/null", hook_link)


# --------------------------------------------------------------------------- publish

def do_publish(a, m):
    if not shutil.which("rclone"):
        die("rclone not found")
    arch = m.header.get("arch", "x86_64")
    wanted = ([m.keyring] if m.keyring else []) + list(m.pkgs)
    by_repo = collections.defaultdict(list)
    missing, bad = [], []
    for d in wanted:
        path = os.path.join(a.cache, d["filename"])
        if not os.path.exists(path):
            missing.append(d["filename"])
            continue
        got = sha256_file(path)
        if got != d["sha256"]:
            bad.append(f"{d['filename']}: manifest {d['sha256']}, cache {got}")
            continue
        by_repo[d["repo"]].append(d["filename"])
        sig = path + ".sig"
        if os.path.exists(sig):
            by_repo[d["repo"]].append(d["filename"] + ".sig")
        elif not a.allow_unsigned:
            bad.append(f"{d['filename']}.sig: not in the cache")
    if missing:
        die(f"{len(missing)} pinned file(s) missing from {a.cache}: {', '.join(missing[:4])}")
    if bad:
        die("refusing to publish:\n  " + "\n  ".join(bad[:8]))
    for repo in sorted(by_repo):
        names = sorted(by_repo[repo])
        lst = os.path.join(a.cache, f".publish-{repo}.files")
        with open(lst, "w") as f:
            f.write("\n".join(names) + "\n")
        cmd = ["rclone", "copy", "--s3-no-check-bucket", "--files-from", lst,
               a.cache, f"{a.remote}/{repo}/os/{arch}/"]
        if a.dry_run:
            cmd.append("--dry-run")
        try:
            subprocess.run(cmd, check=True)
        finally:
            os.unlink(lst)


def cmd_publish(a):
    do_publish(a, Manifest.load(a.manifest))


def cmd_overlay_init(a):
    m = Manifest.load(a.manifest)
    dest = os.path.abspath(a.dest)
    if not os.path.isdir(dest):
        die(f"{dest}: no such directory (create the overlay directory first)")
    local = os.path.join(dest, "var", "lib", "pacman", "local")
    if os.path.isdir(local) and set(os.listdir(local)) - {"ALPM_DB_VERSION"}:
        die(f"{local} already holds packages; refusing to register the base twice")
    os.makedirs(local, exist_ok=True)
    for sub in (("var", "lib", "pacman", "sync"), ("var", "cache", "pacman", "pkg")):
        os.makedirs(os.path.join(dest, *sub), exist_ok=True)
    with open(os.path.join(local, "ALPM_DB_VERSION"), "w") as f:
        f.write(ALPM_DB_VERSION + "\n")

    if getattr(a, "assume_verified_cache", False):
        paths = [(p, os.path.join(a.cache, p["filename"])) for p in sorted(m.pkgs, key=lambda d: d["name"])]
        if any(not os.path.exists(path) for _, path in paths):
            paths = do_fetch(a, m)
    else:
        paths = do_fetch(a, m)
    roots = set(m.roots)
    installed = {}
    vlog(f"registering {len(paths)} base packages in {local}")
    bar = ProgressBar("Registering base package DB", len(paths))
    for idx, (p, path) in enumerate(paths, 1):
        info, files, md5s, mtree, install = read_package(path)
        installed[write_local_entry(local, info, files, md5s, mtree, install, explicit=p["name"] in roots)] = info
        bar.update(idx, f"({idx}/{len(paths)})")
    bar.finish(f"{len(paths)} base pkgs")
    added = []
    if a.with_pacman:
        added = bootstrap_packages(a, m, dest, local, installed)
        adjust_pacman_conf(dest)
    if not QUIET_SUMMARY:
        print(f"overlay {dest}")
        print(f"base packages registered {len(paths)}")
        print(f"packages installed {len(added)}{': ' + ' '.join(added) if added else ''}")


# --------------------------------------------------------------------------- main

def main():
    global VERBOSE, QUIET_SUMMARY
    here = os.path.dirname(os.path.abspath(__file__))
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    xdg_cache = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p, fetch=True):
        p.add_argument("--manifest", default=os.path.join(here, "arch-x86-vk.manifest"))
        p.add_argument("-v", "--verbose", action="store_true", help="log every URL and file collision")
        p.add_argument("--quiet-summary", action="store_true", help="suppress machine summary lines on stdout")
        if fetch:
            p.add_argument("--cache", default=os.path.join(xdg_cache, "fex-emu", "arch-x86-pkgs"))
            p.add_argument("--mirror", action="append",
                           help="Arch mirror base URL (serves <URL>/<repo>/os/x86_64/<file>)")

    p = sub.add_parser("resolve")
    common(p)
    p.add_argument("--repos", default="core,extra,multilib")
    p.add_argument("--prefer", action="append", help="PROVIDE=PACKAGE to break provider ties")
    p.set_defaults(fn=cmd_resolve)

    p = sub.add_parser("fetch")
    common(p)
    p.add_argument("--no-verify-signatures", action="store_true")
    p.set_defaults(fn=cmd_fetch)

    p = sub.add_parser("extract")
    common(p)
    p.add_argument("--no-verify-signatures", action="store_true")
    p.add_argument("--dest", default=os.path.join(xdg_data, "fex-emu", "RootFS", "ArchLinux-x86_64-vk"))
    p.add_argument("--force", action="store_true")
    p.add_argument("--contents-out")
    p.set_defaults(fn=cmd_extract)

    p = sub.add_parser("hash")
    p.add_argument("root")
    p.add_argument("--contents-out")
    p.set_defaults(fn=cmd_hash)

    p = sub.add_parser("align")
    p.add_argument("root")
    p.set_defaults(fn=cmd_align)

    p = sub.add_parser("overlay-init")
    common(p)
    p.add_argument("--dest", required=True, help="the overlay directory (must exist)")
    p.add_argument("--base", default=os.path.join(xdg_data, "fex-emu", "RootFS", "ArchLinux-x86_64-vk"),
                   help="the base rootfs the overlay sits on (only read)")
    p.add_argument("--no-verify-signatures", action="store_true")
    p.add_argument("--with-pacman", action="store_true",
                   help="also install pacman's missing dependency closure")
    p.add_argument("--package", dest="packages", action="append",
                   help="closure root for --with-pacman (repeatable; default pacman, archlinux-keyring)")
    p.add_argument("--exclude", action="append", help="dependency to leave uninstalled (repeatable)")
    p.add_argument("--repos", default="core,extra,multilib")
    p.add_argument("--assume-verified-cache", action="store_true",
                   help="reuse cache files verified by an immediately preceding extract")
    p.set_defaults(fn=cmd_overlay_init)

    p = sub.add_parser("publish")
    common(p, fetch=False)
    p.add_argument("--cache", default=os.path.join(xdg_cache, "fex-emu", "arch-x86-pkgs"))
    p.add_argument("--remote", default=PUBLISH_REMOTE)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--allow-unsigned", action="store_true")
    p.set_defaults(fn=cmd_publish)

    a = ap.parse_args()
    VERBOSE = bool(getattr(a, "verbose", False))
    QUIET_SUMMARY = bool(getattr(a, "quiet_summary", False))
    if a.cmd == "resolve" and a.mirror:
        a.mirror = a.mirror[0]
    if a.cmd == "overlay-init" and not a.packages:
        a.packages = ["pacman", "archlinux-keyring"]
    a.fn(a)


if __name__ == "__main__":
    main()
