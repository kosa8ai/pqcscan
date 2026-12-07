# Copyright 2026 kosa8
# SPDX-License-Identifier: Apache-2.0
"""Walks a directory and applies the rules. Standard library only."""
import base64
import fnmatch
import os
import re

from . import rules as R

LANG_BY_EXT = {
    ".py": R.PY, ".pyi": R.PY,
    ".go": R.GO,
    ".js": R.JS, ".mjs": R.JS, ".cjs": R.JS, ".ts": R.JS, ".tsx": R.JS, ".jsx": R.JS, ".mts": R.JS, ".cts": R.JS,
    ".java": R.JAVA, ".kt": R.JAVA, ".kts": R.JAVA, ".scala": R.JAVA, ".groovy": R.JAVA,
    ".cs": R.CS,
    ".rs": R.RS,
    ".c": R.C, ".h": R.C, ".cc": R.C, ".cpp": R.C, ".cxx": R.C, ".hpp": R.C, ".hh": R.C, ".m": R.C, ".mm": R.C,
    ".rb": R.RB,
    ".php": R.PHP,
    ".swift": R.SWIFT,
}
CONFIG_EXT = {".conf", ".cfg", ".cnf", ".yaml", ".yml", ".toml", ".ini", ".json", ".tf", ".hcl", ".properties", ".env", ".xml", ".tfvars"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", "haproxy.cfg", "caddyfile", "httpd.conf", "openssl.cnf"}
PEM_EXT = {".pem", ".crt", ".cer", ".key", ".pub", ".csr"}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", "third-party", "dist", "build", "target",
    ".venv", "venv", "env", "__pycache__", ".next", ".nuxt", ".gradle", ".terraform", ".tox", ".mypy_cache",
    "bower_components", "Pods", ".idea", ".vscode", "site-packages", "coverage", ".cache",
}
TEST_DIR = re.compile(r"(^|/)(tests?|__tests__|spec|specs|testdata|test-data|fixtures?|testing)(/|$)", re.I)
TEST_FILE = re.compile(r"(^test_.*|.*_test\.\w+|.*\.(test|spec)\.\w+|.*Tests?\.(java|kt|cs|swift))$")
DEFAULT_MAX_BYTES = 1024 * 1024


class Finding:
    __slots__ = ("rule_id", "file", "line", "algorithm", "category", "severity", "why", "hint", "snippet", "count", "lines")

    def __init__(self, rule_id, file, line, algorithm, category, severity, why, hint, snippet="", count=1, lines=None):
        self.rule_id = rule_id
        self.file = file
        self.line = line
        self.algorithm = algorithm
        self.category = category
        self.severity = severity
        self.why = why
        self.hint = hint
        self.snippet = snippet
        self.count = count  # matching lines in this file for this rule
        self.lines = lines or [line]

    def as_dict(self):
        return {k: getattr(self, k) for k in self.__slots__}


class Result:
    def __init__(self, root):
        self.root = root
        self.files_scanned = 0
        self.files_skipped = 0
        self.findings = []

    def summary(self):
        by_cat, by_sev = {}, {}
        for f in self.findings:
            by_cat[f.category] = by_cat.get(f.category, 0) + 1
            if f.category == R.VULNERABLE:
                by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        return {"files_scanned": self.files_scanned, "findings": len(self.findings),
                "by_category": by_cat, "vulnerable_by_severity": by_sev}


# ---------------------------------------------------------------- .gitignore

class GitIgnore:
    """The common subset of .gitignore: names, globs, dir/ patterns, /anchored. Negation is ignored."""

    def __init__(self, root):
        self.rules = []
        p = os.path.join(root, ".gitignore")
        try:
            with open(p, "r", errors="ignore") as f:
                lines = f.read().splitlines()
        except OSError:
            return
        for raw in lines:
            s = raw.strip()
            if not s or s.startswith("#") or s.startswith("!"):
                continue
            dir_only = s.endswith("/")
            s = s.rstrip("/")
            anchored = s.startswith("/") or "/" in s
            s = s.lstrip("/")
            if s:
                self.rules.append((s, dir_only, anchored))

    def ignored(self, rel, is_dir):
        name = rel.rsplit("/", 1)[-1]
        for pat, dir_only, anchored in self.rules:
            if dir_only and not is_dir:
                continue
            if anchored:
                if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(rel, pat + "/*"):
                    return True
            elif fnmatch.fnmatch(name, pat):
                return True
        return False


# ---------------------------------------------------------------- DER (SubjectPublicKeyInfo only)

def _der_read(buf, i):
    tag = buf[i]
    i += 1
    ln = buf[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ValueError("bad length")
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + ln > len(buf):
        raise ValueError("truncated")
    return tag, i, i + ln  # tag, content start, content end


def _der_children(buf, start, end):
    out, i = [], start
    while i < end:
        tag, s, e = _der_read(buf, i)
        out.append((tag, s, e))
        i = e
    return out


def _oid(b):
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            parts.append(v)
            v = 0
    return ".".join(map(str, parts))


def spki_algorithm(der, is_cert):
    """Return (oid, rsa_bits or None) from a DER certificate or SubjectPublicKeyInfo."""
    tag, s, e = _der_read(der, 0)
    if is_cert:
        tbs_tag, ts, te = _der_children(der, s, e)[0]
        kids = _der_children(der, ts, te)
        if kids and kids[0][0] == 0xA0:  # [0] version
            kids = kids[1:]
        # serial, signature, issuer, validity, subject, subjectPublicKeyInfo
        _, s, e = kids[5]
    alg, bits = _der_children(der, s, e)[:2]
    oid_tag, os_, oe = _der_children(der, alg[1], alg[2])[0]
    oid = _oid(der[os_:oe])
    rsa_bits = None
    if oid == "1.2.840.113549.1.1.1":
        try:
            key = der[bits[1] + 1:bits[2]]  # skip the BIT STRING's unused-bits byte
            _, ks, ke = _der_read(key, 0)
            mod_tag, ms, me = _der_children(key, ks, ke)[0]
            modulus = key[ms:me].lstrip(b"\x00")
            rsa_bits = len(modulus) * 8 - (8 - modulus[0].bit_length()) if modulus else None
        except (IndexError, ValueError):
            pass
    return oid, rsa_bits


_PEM_BLOCK = re.compile(r"-----BEGIN (CERTIFICATE|PUBLIC KEY)-----\s*([A-Za-z0-9+/=\s]+?)-----END \1-----")


# ---------------------------------------------------------------- scanning

def _is_binary(chunk):
    return b"\x00" in chunk


def _looks_minified(name, text):
    if ".min." in name:
        return True
    lines = text.count("\n") + 1
    return len(text) > 20000 and len(text) / lines > 500


def classify(name, ext):
    low = name.lower()
    if low in R.MANIFEST_FILES or name in R.MANIFEST_FILES:
        return R.MANIFEST, None
    if ext in LANG_BY_EXT:
        return R.CODE, LANG_BY_EXT[ext]
    if ext in PEM_EXT:
        return "pem", None
    if ext in CONFIG_EXT or low in CONFIG_NAMES or low.startswith(("sshd_config", "ssh_config")) or low.endswith(".conf"):
        return R.CONFIG, None
    return None, None


def _snippet(line):
    s = line.strip()
    return s[:160] + ("…" if len(s) > 160 else "")


COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--)")
IMPORT = re.compile(r"^\s*(import\b|from\s+\S+\s+import\b|use\s|using\s|#include\b|require\b|const\s+\w+\s*=\s*require\()|^\s*(\w+\s+)?\"[\w./-]+\"\s*$|^\s*\w+,?\s*$")
META_KEY = re.compile(r"""^\s*["']?(name|module|description|homepage|repository|documentation|source|url|email|authors?|maintainers?|keywords|packages|license|readme|classifiers|version|ci|changelog|issues|funding)["']?\s*[:=]""", re.I)
DEP_ARRAY = re.compile(r"""^\s*["']?[\w.-]*(dependencies|requires|require|install_requires|tests_require|extras_require)["']?\s*[:=]\s*[\[{(]\s*$""", re.I)
DEP_TABLE = re.compile(r"^\s*\[[^\]]*(dependencies|requires|dev-packages|packages)[^\]]*\]\s*$", re.I)


def manifest_lines(name, text):
    """(line number, line) pairs that list dependencies, leaving out package metadata."""
    low = name.lower()
    if low in ("requirements.txt", "requirements-dev.txt", "gemfile", "go.mod", "pom.xml", "build.gradle",
               "build.gradle.kts", "package.swift", "packages.config"):
        for n, line in enumerate(text.splitlines(), 1):
            if not COMMENT.match(line) and not META_KEY.match(line) and not line.lstrip().startswith("module "):
                yield n, line
        return
    # TOML / JSON / setup.py / setup.cfg / Pipfile: only inside dependency tables and arrays.
    table = False
    depth = 0
    for n, line in enumerate(text.splitlines(), 1):
        st = line.strip()
        if st.startswith("[") and st.endswith("]") and not st.startswith('["') and not st.startswith("['"):
            table = bool(DEP_TABLE.match(st))
            depth = 0
            continue
        if depth:
            depth += st.count("[") + st.count("{") + st.count("(") - st.count("]") - st.count("}") - st.count(")")
            if depth > 0 or st not in ("]", "}", ")", "],", "},", "),"):
                yield n, line
            depth = max(depth, 0)
            continue
        if DEP_ARRAY.match(line):
            depth = 1
            continue
        m = re.match(r"""^\s*["']?[\w.-]*(dependencies|requires|install_requires)["']?\s*[:=]\s*[\[(](.*)[\])]""", line, re.I)
        if m:
            yield n, line
            continue
        if table and not META_KEY.match(line):
            yield n, line


def scan_text(rel, kind, lang, text, out, include_pq=True):
    """Apply line rules to one file's text, appending one Finding per rule to out."""
    if kind == R.MANIFEST:
        name = rel.rsplit("/", 1)[-1]
        for n, line in manifest_lines(name, text):
            if len(line) > 500:
                continue
            if R.RX_LIB_PQ.search(line):
                if include_pq:
                    out.append(Finding("dep-pq-library", rel, n, "PQ library", R.PQ, "info",
                                       "Post-quantum crypto library dependency.", R.HINT_PQ, _snippet(line)))
            elif R.RX_LIB_CLASSICAL.search(line):
                out.append(Finding("dep-crypto-library", rel, n, "Crypto library", R.UNKNOWN, "low",
                                   "Classical crypto library dependency.", R.HINT_LIB, _snippet(line)))
        return
    rules = [r for r in R.RULES if kind in r.kinds and (r.langs is None or lang in r.langs)]
    if not include_pq:
        rules = [r for r in rules if r.category == R.VULNERABLE]
    found = {}  # rule id -> [rule, lines, first non-import line or None, its text]
    for n, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        comment = kind == R.CODE and COMMENT.match(line)
        for r in rules:
            if comment and r.category == R.VULNERABLE:
                continue
            if r.rx.search(line):
                e = found.get(r.id)
                if e is None:
                    e = found[r.id] = [r, [], None, line]
                e[1].append(n)
                if e[2] is None and not IMPORT.match(line):
                    e[2], e[3] = n, line
    hybrid_file = any(k in found for k in ("pq-hybrid-name", "pq-mlkem"))
    for r, lines, best, text_line in found.values():
        if hybrid_file and r.category == R.VULNERABLE and r.hint is R.HINT_KEX:
            line = best if best is not None else lines[0]
            out.append(Finding(r.id, rel, line, r.algorithm, R.HYBRID, "info",
                               "Classical part of a hybrid key exchange (this file also uses ML-KEM).", R.HINT_HYBRID,
                               _snippet(text_line), count=len(lines), lines=lines))
            continue
        line = best if best is not None else lines[0]
        out.append(Finding(r.id, rel, line, r.algorithm, r.category, r.severity, r.why, r.hint,
                           _snippet(text_line), count=len(lines), lines=lines))


def scan_pem(rel, text, out):
    """PEM blocks: report private keys by their header only; read public keys' algorithm OIDs."""
    for m in R.RX_PRIVATE_KEY.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        kind = (m.group(2) or "").upper()
        alg = {"RSA": "RSA", "EC": "EC", "DSA": "DSA"}.get(kind, "unknown")
        cat = R.VULNERABLE if alg != "unknown" else R.UNKNOWN
        out.append(Finding("pem-private-key", rel, line, alg + " private key", cat, "high",
                           "A private key is committed to the repository.", R.HINT_PRIVKEY,
                           "-----BEGIN %sPRIVATE KEY-----" % (m.group(1) or "")))
    for m in _PEM_BLOCK.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        is_cert = m.group(1) == "CERTIFICATE"
        try:
            der = base64.b64decode("".join(m.group(2).split()), validate=False)
            oid, bits = spki_algorithm(der, is_cert)
        except Exception:
            continue
        name, cat = R.OIDS.get(oid, ("OID " + oid, R.UNKNOWN))
        what = "X.509 certificate" if is_cert else "public key"
        if cat == R.PQ:
            out.append(Finding("pem-pq-key", rel, line, name, R.PQ, "info",
                               "%s with a post-quantum key." % what.capitalize(), R.HINT_PQ, "-----BEGIN %s-----" % m.group(1)))
            continue
        if bits and bits < 2048:
            out.append(Finding("pem-small-rsa", rel, line, "RSA-%d" % bits, R.VULNERABLE, "high",
                               "%s with an RSA key under 2048 bits." % what.capitalize(), R.HINT_SMALL, "-----BEGIN %s-----" % m.group(1)))
            continue
        label = name + ("-%d" % bits if bits else "")
        kex = name in ("X25519", "X448")
        out.append(Finding("pem-classical-key", rel, line, label, cat, "high" if kex else ("medium" if cat == R.VULNERABLE else "low"),
                           "%s with a classical (%s) key." % (what.capitalize(), name),
                           R.HINT_KEX if kex else R.HINT_SIG, "-----BEGIN %s-----" % m.group(1)))


def scan(root, skip_tests=False, max_bytes=DEFAULT_MAX_BYTES, include_pq=True, use_gitignore=True, exclude=()):
    root = os.path.abspath(root)
    res = Result(root)
    gi = GitIgnore(root) if use_gitignore else None
    if os.path.isfile(root):
        entries = [(os.path.dirname(root), os.path.basename(root))]
        base = os.path.dirname(root)
    else:
        entries = None
        base = root

    def handle(path, rel):
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        kind, lang = classify(name, ext)
        if kind is None:
            return
        if skip_tests and (TEST_DIR.search(rel) or TEST_FILE.match(name)):
            res.files_skipped += 1
            return
        if any(fnmatch.fnmatch(rel, pat) for pat in exclude):
            res.files_skipped += 1
            return
        try:
            if os.path.islink(path) or os.path.getsize(path) > max_bytes:
                res.files_skipped += 1
                return
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            return
        if _is_binary(data[:8192]):
            res.files_skipped += 1
            return
        text = data.decode("utf-8", errors="ignore")
        if kind == R.CODE and _looks_minified(name, text):
            res.files_skipped += 1
            return
        res.files_scanned += 1
        if "-----BEGIN " in text:
            scan_pem(rel, text, res.findings)
        if kind != "pem":
            scan_text(rel, kind, lang, text, res.findings, include_pq)

    if entries is not None:
        for d, n in entries:
            handle(os.path.join(d, n), n)
        return res
    for dp, dns, fns in os.walk(root):
        rel_dir = os.path.relpath(dp, base).replace(os.sep, "/")
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        keep = []
        for d in sorted(dns):
            if d in SKIP_DIRS or d.startswith(".") and d not in (".github", ".circleci", ".gitlab"):
                continue
            if gi and gi.ignored(rel_dir + d, True):
                continue
            keep.append(d)
        dns[:] = keep
        for fn in sorted(fns):
            rel = rel_dir + fn
            if gi and gi.ignored(rel, False):
                continue
            handle(os.path.join(dp, fn), rel)
    res.findings.sort(key=lambda f: (R.SEVERITIES.index(f.severity), f.file, f.line))
    return res
