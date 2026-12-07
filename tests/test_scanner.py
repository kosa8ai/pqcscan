# SPDX-License-Identifier: Apache-2.0
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
sys.path.insert(0, SRC)

from pqcscan import cli, scanner  # noqa: E402

FIX = os.path.join(HERE, "fixtures")


def hits(sub):
    """{(line, rule_id)} for one fixture file."""
    res = scanner.scan(os.path.join(FIX, sub))
    return {(f.line, f.rule_id) for f in res.findings}, res


class Languages(unittest.TestCase):
    def test_python(self):
        h, _ = hits("py/app.py")
        for want in [(2, "py-rsa-generate"), (3, "py-small-rsa"), (4, "py-rsa-oaep"), (5, "py-ecdsa"),
                     (6, "py-ecdh"), (7, "py-x25519"), (8, "py-ed25519"), (9, "jwt-alg")]:
            self.assertIn(want, h)
        self.assertFalse(any(line == 10 for line, _ in h), "a comment mentioning RSA must not match")

    def test_python_pq(self):
        h, _ = hits("py/pq.py")
        self.assertEqual(h, {(2, "pq-mlkem"), (3, "pq-mldsa"), (4, "pq-prestandard")})

    def test_go(self):
        h, _ = hits("go/main.go")
        for want in [(14, "go-rsa"), (15, "go-rsa-enc"), (16, "go-ecdsa"), (17, "go-ed25519"), (18, "go-ecdh"),
                     (19, "pq-hybrid-name"), (20, "pq-mlkem")]:
            self.assertIn(want, h)
        self.assertNotIn((19, "go-tls-curves"), h, "a classical fallback next to a hybrid is fine")

    def test_js(self):
        h, _ = hits("js/index.ts")
        for want in [(2, "js-small-rsa"), (2, "js-keypair-sig"), (3, "js-ecdh"), (4, "js-keypair-kex"),
                     (5, "js-rsa-enc"), (6, "js-webcrypto-sig"), (7, "jwt-alg")]:
            self.assertIn(want, h)
        self.assertFalse(any(line == 8 for line, _ in h), "HS256 is symmetric and not flagged")

    def test_java(self):
        h, _ = hits("java/Keys.java")
        for want in [(5, "java-keypair-sig"), (6, "java-small-rsa"), (7, "java-keyagreement"),
                     (8, "java-signature"), (9, "java-rsa-cipher")]:
            self.assertIn(want, h)
        self.assertFalse(any(line == 10 for line, _ in h), "AES is not flagged")

    def test_csharp(self):
        h, _ = hits("cs/Crypto.cs")
        self.assertEqual({r for _, r in h}, {"cs-rsa", "cs-ecdsa", "cs-ecdh"})

    def test_rust(self):
        h, _ = hits("rs/main.rs")
        for want in [(4, "rs-rsa"), (5, "rs-ed25519"), (6, "rs-x25519")]:
            self.assertIn(want, h)

    def test_c(self):
        h, _ = hits("c/tls.c")
        self.assertEqual({r for _, r in h}, {"c-rsa", "c-ecdh", "c-dh"})

    def test_ruby_php_swift(self):
        self.assertEqual({r for _, r in hits("rb/keys.rb")[0]}, {"rb-rsa", "rb-dh"})
        self.assertEqual({r for _, r in hits("php/keys.php")[0]}, {"php-pkey", "php-sodium-kex"})
        self.assertEqual({r for _, r in hits("swift/Keys.swift")[0]}, {"swift-kex", "swift-sig"})


class Configs(unittest.TestCase):
    def test_sshd(self):
        h, _ = hits("config/sshd_config")
        self.assertEqual(h, {(1, "ssh-kex"), (1, "ssh-legacy-kex"), (2, "ssh-legacy-hostkey")})

    def test_ssh_pq(self):
        h, _ = hits("config/ssh_config_pq")
        self.assertEqual(h, {(1, "pq-hybrid-name")})

    def test_nginx(self):
        h, _ = hits("config/nginx.conf")
        self.assertEqual(h, {(2, "tls-groups"), (5, "pq-hybrid-name")})

    def test_yaml(self):
        h, _ = hits("config/auth.yaml")
        self.assertEqual(h, {(2, "cfg-jwt-alg"), (6, "cfg-kms-spec")}, "'groups:' with team names must not match")


class Manifests(unittest.TestCase):
    def test_requirements(self):
        h, _ = hits("manifests/requirements.txt")
        self.assertEqual(h, {(1, "dep-crypto-library"), (3, "dep-pq-library")})

    def test_package_json(self):
        h, _ = hits("manifests/package.json")
        self.assertEqual(h, {(3, "dep-crypto-library"), (4, "dep-pq-library")})


class Pem(unittest.TestCase):
    def test_certs_and_keys(self):
        res = scanner.scan(os.path.join(FIX, "pem"))
        by_file = {f.file: f for f in res.findings}
        self.assertEqual(by_file["rsa1024.crt"].algorithm, "RSA-1024")
        self.assertEqual(by_file["rsa1024.crt"].rule_id, "pem-small-rsa")
        self.assertEqual(by_file["ec.crt"].algorithm, "EC")
        self.assertEqual(by_file["ed25519.pub.pem"].algorithm, "Ed25519")
        self.assertEqual(by_file["mldsa65.pub.pem"].algorithm, "ML-DSA-65")
        self.assertEqual(by_file["mldsa65.pub.pem"].category, "pq")
        self.assertEqual(by_file["leaked.key"].rule_id, "pem-private-key")

    def test_never_prints_key_material(self):
        res = scanner.scan(os.path.join(FIX, "pem"))
        for f in res.findings:
            self.assertTrue(f.snippet.startswith("-----BEGIN "), f.snippet)
            self.assertNotIn("TEST-FIXTURE", f.snippet)


class Noise(unittest.TestCase):
    def test_skips(self):
        res = scanner.scan(FIX)
        files = {f.file for f in res.findings}
        self.assertFalse(any(p.startswith("ignored/") for p in files), ".gitignore applies")
        self.assertFalse(any(p.startswith("node_modules/") for p in files), "vendored dirs are skipped")
        self.assertNotIn("js/bundle.min.js", files, "minified files are skipped")

    def test_no_gitignore(self):
        res = scanner.scan(FIX, use_gitignore=False)
        self.assertIn("ignored/should_not_scan.py", {f.file for f in res.findings})

    def test_skip_tests_and_binary_and_size(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "tests"))
            line = "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            for p in ("tests/a.py", "b_test.py", "app.py"):
                with open(os.path.join(d, p), "w") as f:
                    f.write(line)
            with open(os.path.join(d, "blob.py"), "wb") as f:
                f.write(b"\x00\x01" + line.encode())
            with open(os.path.join(d, "big.py"), "w") as f:
                f.write(line + "#" * 2000000)
            files = {f.file for f in scanner.scan(d, skip_tests=True).findings}
            self.assertEqual(files, {"app.py"})
            files = {f.file for f in scanner.scan(d).findings}
            self.assertEqual(files, {"app.py", "b_test.py", "tests/a.py"})

    def test_exclude(self):
        res = scanner.scan(FIX, exclude=["py/*"])
        self.assertFalse(any(f.file.startswith("py/") for f in res.findings))


class Manifest_metadata(unittest.TestCase):
    def test_pyproject_only_dependencies(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "pyproject.toml"), "w") as f:
                f.write('[project]\nname = "paramiko"\nauthors = [{name = "Jose Padilla"}]\n'
                        'classifiers = ["Topic :: Security :: Cryptography"]\n'
                        'dependencies = [\n  "cryptography>=42",\n  "requests",\n]\n'
                        '[project.urls]\nSource = "https://github.com/paramiko/paramiko"\n'
                        '[tool.setuptools]\npackages = ["jwt"]\n')
            res = scanner.scan(d)
            self.assertEqual([(f.line, f.rule_id) for f in res.findings], [(6, "dep-crypto-library")])

    def test_go_mod_module_line(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "go.mod"), "w") as f:
                f.write("module github.com/golang-jwt/jwt/v5\n\nrequire golang.org/x/crypto v0.30.0\n")
            self.assertEqual([f.line for f in scanner.scan(d).findings], [3])


class Aggregation(unittest.TestCase):
    def test_one_finding_per_rule_per_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.py"), "w") as f:
                f.write("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
                        "# Ed25519PrivateKey in a comment\n"
                        "def f(k: Ed25519PrivateKey):\n    return Ed25519PrivateKey.generate()\n")
            fs = scanner.scan(d).findings
            self.assertEqual(len(fs), 1)
            self.assertEqual((fs[0].line, fs[0].count, fs[0].lines), (3, 3, [1, 3, 4]))


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli.main(list(args))
        return code, buf.getvalue()

    def test_json(self):
        code, out = self.run_cli(os.path.join(FIX, "py"), "--json")
        self.assertEqual(code, 0)
        doc = json.loads(out)
        f = doc["scans"][0]["findings"][0]
        for k in ("file", "line", "algorithm", "category", "severity", "why", "hint", "rule_id"):
            self.assertIn(k, f)

    def test_fail_on(self):
        self.assertEqual(self.run_cli(os.path.join(FIX, "py"), "--fail-on", "high")[0], 1)
        self.assertEqual(self.run_cli(os.path.join(FIX, "py", "pq.py"), "--fail-on", "low")[0], 0)
        self.assertEqual(self.run_cli(os.path.join(FIX, "rb"), "--fail-on", "never")[0], 0)

    def test_no_pq(self):
        code, out = self.run_cli(os.path.join(FIX, "py", "pq.py"), "--no-pq", "--no-color")
        self.assertIn("No quantum-vulnerable", out)

    def test_sarif(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.sarif")
            self.run_cli(FIX, "--sarif", out)
            with open(out) as f:
                doc = json.load(f)
        self.assertEqual(doc["version"], "2.1.0")
        run = doc["runs"][0]
        ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertTrue(run["results"])
        for r in run["results"]:
            self.assertIn(r["ruleId"], ids)
            self.assertIn(r["level"], ("error", "warning", "note"))
            self.assertGreaterEqual(r["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


class EndToEnd(unittest.TestCase):
    def test_module_entrypoint(self):
        env = dict(os.environ, PYTHONPATH=SRC, NO_COLOR="1")
        p = subprocess.run([sys.executable, "-m", "pqcscan", FIX, "--fail-on", "high"],
                           capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 1, p.stderr)
        self.assertIn("quantum-vulnerable", p.stdout)
        self.assertIn("docs.kosa8.com/guides/post-quantum-migration", p.stdout)
        self.assertNotIn("TEST-FIXTURE", p.stdout)


if __name__ == "__main__":
    unittest.main()
