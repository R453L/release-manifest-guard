import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from release_manifest import build_manifest

TOOL = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "release_manifest.py")


def tree(files):
    td = tempfile.mkdtemp()
    for rel, content in files.items():
        path = os.path.join(td, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        with open(path, mode) as fh:
            fh.write(content)
    return td


class ManifestTests(unittest.TestCase):
    def test_ship_exclude_negation(self):
        td = tree({".gitignore": "*.log\n!important.log\nbuild/\n",
                   "a.py": "x=1\n", "x.log": "l", "important.log": "k",
                   "build/out.py": "y", "sub/y.log": "l"})
        m = build_manifest(td)
        paths = [e["path"] for e in m["ship"]]
        self.assertIn("a.py", paths)
        self.assertIn("important.log", paths)
        self.assertNotIn("x.log", paths)
        self.assertNotIn("build/out.py", paths)
        self.assertNotIn("sub/y.log", paths)
        self.assertEqual(m["verdict"], "PASS")

    def test_deterministic_digest(self):
        td = tree({"a.txt": "hello", "b.txt": "world"})
        self.assertEqual(build_manifest(td)["manifest_sha256"],
                         build_manifest(td)["manifest_sha256"])

    def test_env_and_risky_names_fail(self):
        td = tree({".env": "A=1", "key.pem": "x", "q.jsonl": "{}"})
        m = build_manifest(td)
        self.assertEqual(m["verdict"], "FAIL")
        kinds = {(f["path"], f["kind"]) for f in m["findings"]}
        self.assertIn((".env", "risky_name"), kinds)
        self.assertIn(("key.pem", "risky_name"), kinds)

    def test_env_example_allowed_but_scanned(self):
        td = tree({".gitignore": ".env.*\n!.env.example\n",
                   ".env.example": "TOKEN=your-token-here-123456\n"})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")
        td2 = tree({".env.example": "TOKEN=ghp_" + "A" * 36 + "\n"})
        m = build_manifest(td2)
        self.assertEqual(m["verdict"], "FAIL")
        self.assertNotIn("ghp_", json.dumps(m))

    def test_secret_assignment_and_placeholder(self):
        td = tree({"c.py": "API_KEY = 'livevalue1234567890abcd'\n"})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td2 = tree({"c.py": "API_KEY = 'test-token-not-real-123'\n"})
        self.assertEqual(build_manifest(td2)["verdict"], "PASS")

    def test_symlink_escape_excluded_and_flagged(self):
        td = tree({"a.txt": "hi"})
        outside = tree({"secret.txt": "nope"})
        os.symlink(os.path.join(outside, "secret.txt"),
                   os.path.join(td, "link.txt"))
        os.symlink(outside, os.path.join(td, "linkdir"))
        m = build_manifest(td)
        paths = [e["path"] for e in m["ship"]]
        self.assertNotIn("link.txt", paths)
        self.assertEqual(m["verdict"], "FAIL")

    def test_large_file_flagged(self):
        td = tree({"big.bin": b"x" * 2000})
        m = build_manifest(td, max_bytes=1000)
        self.assertEqual(m["verdict"], "FAIL")
        self.assertEqual(m["findings"][0]["kind"], "large_file")

    def test_git_dir_always_excluded(self):
        td = tree({".git/config": "x", "a.txt": "hi"})
        m = build_manifest(td)
        self.assertNotIn(".git/config", [e["path"] for e in m["ship"]])

    def test_cli_exit_codes(self):
        td = tree({"a.txt": "hi"})
        r = subprocess.run([sys.executable, TOOL, td],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["verdict"], "PASS")
        td2 = tree({".env": "A=1"})
        r2 = subprocess.run([sys.executable, TOOL, td2],
                            capture_output=True, text=True)
        self.assertEqual(r2.returncode, 1)
        r3 = subprocess.run([sys.executable, TOOL, "/nonexistent-xyz"],
                            capture_output=True, text=True)
        self.assertEqual(r3.returncode, 2)


if __name__ == "__main__":
    unittest.main()


class CheckerFixTests(unittest.TestCase):
    def test_unquoted_and_prefixed_assignments(self):
        for body in ("TWILIO_AUTH_TOKEN=livevalue1234567890\n",
                     "MY_API_KEY = 'livevalue1234567890'\n",
                     '{"client_secret": "livevalue1234567890"}\n',
                     "token: `livevalue1234567890`\n",
                     "API_KEY = 'latestlivevalue123456'\n"):
            td = tree({".env.example": body} if body.startswith("TWILIO")
                      else {"c.py": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", body)

    def test_secret_shapes(self):
        for body in ("sk_live_" + "A" * 24, "SK" + "a" * 32,
                     "xoxb-" + "1" * 12,
                     "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
                     "-----BEGIN ENCRYPTED PRIVATE KEY-----"):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", body[:12])

    def test_utf16_secret(self):
        td = tree({"c.txt": ("ghp_" + "A" * 36).encode("utf-16le")})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")

    def test_anchored_star_no_cross_slash(self):
        td = tree({".gitignore": "src/*.py\n", "src/a.py": "x",
                   "src/sub/b.py": "y"})
        paths = [e["path"] for e in build_manifest(td)["ship"]]
        self.assertNotIn("src/a.py", paths)
        self.assertIn("src/sub/b.py", paths)

    def test_escaped_and_bom_and_nested_gitignore(self):
        td = tree({".gitignore": "﻿*.log\n\\#hash.txt\n",
                   "a.log": "x", "#hash.txt": "y", "keep.txt": "z",
                   "sub/.gitignore": "inner.txt\n",
                   "sub/inner.txt": "i", "sub/keep.txt": "k"})
        paths = [e["path"] for e in build_manifest(td)["ship"]]
        self.assertNotIn("a.log", paths)
        self.assertNotIn("#hash.txt", paths)
        self.assertNotIn("sub/inner.txt", paths)
        self.assertIn("sub/keep.txt", paths)

    def test_risky_case_and_names(self):
        td = tree({".ENV": "x", "KEY.PEM": "x", ".envrc": "x",
                   "wallet.json": "{}", "a.txt": "hi"})
        m = build_manifest(td)
        self.assertEqual(m["verdict"], "FAIL")
        risky = {f["path"] for f in m["findings"]
                 if f["kind"] == "risky_name"}
        self.assertTrue({".ENV", "KEY.PEM", ".envrc",
                         "wallet.json"} <= risky)

    def test_empty_and_fifo_and_hardlink(self):
        td = tree({".gitignore": "*\n", "a.txt": "hi"})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td2 = tree({"a.txt": "hi"})
        os.mkfifo(os.path.join(td2, "pipe"))
        m2 = build_manifest(td2)
        self.assertIn("special_file",
                      {f["kind"] for f in m2["findings"]})
        td3 = tree({"a.txt": "hi"})
        os.link(os.path.join(td3, "a.txt"), os.path.join(td3, "b.txt"))
        self.assertIn("hardlink",
                      {f["kind"] for f in build_manifest(td3)["findings"]})

    def test_digest_no_collision_and_exec_bit(self):
        td = tree({"a\t1\t" + "0" * 64 + "\nb": "x"})
        td2 = tree({"a": "x"})
        self.assertNotEqual(build_manifest(td)["manifest_sha256"],
                            build_manifest(td2)["manifest_sha256"])
        td3 = tree({"run.sh": "echo hi"})
        before = build_manifest(td3)["manifest_sha256"]
        os.chmod(os.path.join(td3, "run.sh"), 0o755)
        self.assertNotEqual(before,
                            build_manifest(td3)["manifest_sha256"])

    def test_secret_filename_redacted(self):
        name = "ghp_" + "A" * 36 + ".txt"
        td = tree({name: "hi"})
        m = build_manifest(td)
        self.assertEqual(m["verdict"], "FAIL")
        self.assertNotIn("ghp_", json.dumps(m))

    def test_excluded_count_counts_files(self):
        td = tree({".gitignore": "build/\n*.log\n",
                   "build/a.py": "x", "build/sub/b.py": "y",
                   "x.log": "l", "keep.txt": "k"})
        self.assertEqual(build_manifest(td)["excluded_count"], 3)


class CheckerFix2Tests(unittest.TestCase):
    def test_more_secret_forms(self):
        bodies = [
            "API_KEY = 'os.environ-livevalue1234'\n",
            "password = 'correct horse battery staple'\n",
            "privateKey: 'livevalue1234567890'\n",
            "DATABASE_URL=postgres://u:livepass123@host/db\n",
            "token := 'livevalue1234567890'\n",
            "<token>livevalue1234567890</token>\n",
            "AIza" + "A" * 35, "glpat-" + "A" * 20,
            "npm_" + "A" * 36, "123456789:" + "A" * 35,
            "-----BEGIN PGP PRIVATE KEY BLOCK-----",
            "xghp_" + "A" * 36,
            "'ghp_' + '" + "A" * 36 + "'",
        ]
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:30])

    def test_utf32_and_odd_utf16(self):
        td = tree({"c.txt": ("ghp_" + "A" * 36).encode("utf-32le")})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td2 = tree({"c.txt": b"x" + ("ghp_" + "A" * 36).encode("utf-16le")})
        self.assertEqual(build_manifest(td2)["verdict"], "FAIL")

    def test_more_risky_names(self):
        td = tree({".pypirc": "x", "auth.json": "{}", "id_dsa": "x",
                   "seed.txt": "x", "verified_facts.json": "{}",
                   ".env-backup": "x", "a.txt": "hi"})
        m = build_manifest(td)
        risky = {f["path"] for f in m["findings"]
                 if f["kind"] == "risky_name"}
        self.assertTrue({".pypirc", "auth.json", "id_dsa", "seed.txt",
                         "verified_facts.json", ".env-backup"} <= risky)

    def test_escaped_star_and_exclude_file(self):
        td = tree({".gitignore": "literal\\*.txt\n",
                   "literal*.txt": "x", "literalX.txt": "y",
                   ".git/info/exclude": "excluded.txt\n",
                   "excluded.txt": "z", "keep.txt": "k"})
        paths = [e["path"] for e in build_manifest(td)["ship"]]
        self.assertNotIn("literal*.txt", paths)
        self.assertIn("literalX.txt", paths)
        self.assertNotIn("excluded.txt", paths)

    def test_assignment_filename_redacted(self):
        td = tree({"token=livevalue1234567890.txt": "hi"})
        m = build_manifest(td)
        self.assertNotIn("livevalue1234567890", json.dumps(m))


class CheckerFix3Tests(unittest.TestCase):
    def test_more_secret_forms2(self):
        bodies = [
            "token = environlivevalue123456\n",
            "password = correct horse battery staple\n",
            "postgres://user:livepass123@host/db\n",
            "token = 'abc123' + 'def456ghi789'\n",
            "password = 'short1'\n",
            'config["api_key"] = "livevalue1234567890"\n',
            "const token: string = 'livevalue1234567890'\n",
            "ENV API_TOKEN livevalue1234567890\n",
            "setToken('livevalue1234567890')\n",
            "Authorization: Basic dXNlcjpsaXZlcGFzc3dvcmQ=\n",
            "AccountKey=livevalue1234567890abcd\n",
            'token: !!str livevalue1234567890\n',
            '{"\\u0074oken": "livevalue1234567890"}\n',
            "dop_v1_" + "A" * 40,
            "xsk_live_" + "A" * 24,
            "Bearer abc+def/ghi1234567890ABCD",
        ]
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])

    def test_zip_archive_secret(self):
        import zipfile
        td = tree({"a.txt": "hi"})
        with zipfile.ZipFile(os.path.join(td, "bundle.zip"), "w") as zf:
            zf.writestr(".env", "TOKEN=livevalue1234567890")
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")

    def test_gitignore_class_and_mid_doublestar(self):
        td = tree({".gitignore": "[abc].txt\na**b.txt\n",
                   "a.txt": "x", "d.txt": "y", "axb.txt": "z",
                   "a/e.txt": "w"})
        paths = [e["path"] for e in build_manifest(td)["ship"]]
        self.assertNotIn("a.txt", paths)
        self.assertIn("d.txt", paths)
        self.assertNotIn("axb.txt", paths)
        self.assertIn("a/e.txt", paths)

    def test_case_collision_and_author_ok(self):
        td = tree({"README.md": "x", "Readme.md": "y",
                   "author.txt": "z"})
        m = build_manifest(td)
        self.assertIn("case_collision",
                      {f["kind"] for f in m["findings"]})
        self.assertNotIn("author.txt",
                         {f["path"] for f in m["findings"]})

    def test_more_risky2(self):
        td = tree({".netrc": "x", "x.tfstate": "x", "passwords.txt": "x",
                   "env.json": "{}", "a.txt": "hi"})
        m = build_manifest(td)
        risky = {f["path"] for f in m["findings"]
                 if f["kind"] == "risky_name"}
        self.assertTrue({".netrc", "x.tfstate", "passwords.txt",
                         "env.json"} <= risky)


class CheckerFix4Tests(unittest.TestCase):
    def test_more_secret_forms3(self):
        bodies = [
            "token = os.environ.get('API_TOKEN', 'livevalue123456')\n",
            "token = wrap('livevalue1234567890')\n",
            "ENCRYPTION_KEY = 'livevalue1234567890'\n",
            "api.key = 'livevalue1234567890'\n",
            "var token string = 'livevalue1234567890'\n",
            "ARG API_TOKEN livevalue1234567890\n",
            "https://user:livepass123@host/x\n",
            "SharedAccessSignature=livevalue1234567890\n",
            "- name: API_TOKEN\n  value: livevalue1234567890\n",
            "token = ('abc123' 'def456ghi789')\n",
            "hf_" + "A" * 34,
        ]
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])

    def test_tar_gzip_archive(self):
        import tarfile, io
        td = tree({"a.txt": "hi"})
        with tarfile.open(os.path.join(td, "b.tar.gz"), "w:gz") as tf:
            data = b"TOKEN=livevalue1234567890"
            info = tarfile.TarInfo(".env")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")

    def test_long_run_fast_and_png_ok(self):
        import time
        td = tree({"a.txt": "A" * 32000,
                   "b.html": "data:image/png;base64," + "Ab1+" * 2000})
        start = time.time()
        m = build_manifest(td)
        self.assertLess(time.time() - start, 10)
        self.assertEqual(m["verdict"], "PASS")

    def test_gitignore_reversed_range_no_crash(self):
        td = tree({".gitignore": "[z-a].txt\n", "m.txt": "x",
                   "keep.txt": "y"})
        m = build_manifest(td)
        self.assertIn("keep.txt", [e["path"] for e in m["ship"]])


class CheckerFix5Tests(unittest.TestCase):
    def test_more_secret_forms4(self):
        bodies = [
            "token = os.environ.get('API_TOKEN') or 'livevalue123456'\n",
            "encryptionKey = 'livevalue1234567890'\n",
            "tokens = ['livevalue1234567890']\n",
            "api_key = 'abc12345'\n",
            "token = (\n 'livevalue1234567890')\n",
            "ENV ENCRYPTION_KEY livevalue1234567890\n",
            "token += 'livevalue1234567890'\n",
            "xai-" + "A" * 34,
            "process_env_token = process.env.API_TOKEN\n",
        ]
        for body in bodies[:-1]:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])
        td = tree({"c.js": bodies[-1]})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")

    def test_nested_zip_depth3(self):
        import zipfile, io
        def make(inner_name, data):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(inner_name, data)
            return buf.getvalue()
        lvl = make(".env", "TOKEN=livevalue1234567890")
        lvl = make("inner.zip", lvl)
        lvl = make("inner2.zip", lvl)
        td = tree({"a.txt": "hi", "bundle.zip": lvl})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")

    def test_key_repeat_fast(self):
        import time
        td = tree({"a.txt": "a_key_" * 10000})
        start = time.time()
        build_manifest(td)
        self.assertLess(time.time() - start, 10)


class CheckerFix6Tests(unittest.TestCase):
    LIVE = "Live9xK2mQ7pR4sT8vW"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_exemption_rename_bypasses_fail(self):
        for name in ("public_token", "token_public", "publishable_secret",
                     "secret_santa_token", "tokenizer_api_key",
                     "token_count_value", "count_token", "api_keys",
                     "salt", "pepper"):
            self.assertEqual(
                self.verdict(f'{name} = "{self.LIVE}"\n'), "FAIL", name)
        self.assertEqual(self.verdict("token = 123456789012\n"), "FAIL")
        self.assertEqual(self.verdict(f"token = {self.LIVE}_x9\n"), "FAIL")
        self.assertEqual(
            self.verdict(f'token = "{self.LIVE} extra"\n'), "FAIL")
        self.assertEqual(self.verdict(f"token = {{{self.LIVE}}}\n"), "FAIL")
        self.assertEqual(
            self.verdict(f'token = config.get("token", "{self.LIVE}")\n'),
            "FAIL")
        self.assertEqual(
            self.verdict(f'token = headers.get("A", "{self.LIVE}")\n'),
            "FAIL")
        self.assertEqual(
            self.verdict(f'const token = x ?? "{self.LIVE}";\n'), "FAIL")
        self.assertEqual(
            self.verdict(f'const token = x ? y : "{self.LIVE}";\n'), "FAIL")
        self.assertEqual(
            self.verdict(f'let token: string | null = "{self.LIVE}"\n'),
            "FAIL")
        self.assertEqual(self.verdict('api_key = "Ab3xY"\n'), "FAIL")

    def test_safe_exact_names_pass(self):
        for body in ("token_count = 42\n", 'secret_santa = "alice"\n',
                     'tokenizer = "bert-base"\n',
                     'public_key = "ssh-rsa AAAAB3"\n',
                     'auth_url = "https://example.com/login"\n',
                     'password_hint = "your pet"\n',
                     'token = config.get("token")\n',
                     'token = os.environ.get("TOKEN")\n'):
            self.assertEqual(self.verdict(body), "PASS", body)

    def test_archive_formats_and_risky(self):
        import io, lzma, tarfile, zipfile
        td = tree({"a.xz": lzma.compress(
            f'TOKEN="{self.LIVE}"'.encode())})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        for magic in (b"\x28\xb5\x2f\xfdxx", b"7z\xbc\xaf'\x1cxx",
                      b"Rar!\x1a\x07\x00xx"):
            td = tree({"a.bin": magic})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(".env", "x=1")
        td = tree({"a.sh": b"#!/bin/sh\n" + buf.getvalue()})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo(".env")
            info.size = 3
            tf.addfile(info, io.BytesIO(b"x=1"))
        td = tree({"a.tar": buf.getvalue()})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(".env.example", "TOKEN=your-token-here")
        td = tree({"a.zip": buf.getvalue()})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")

    def test_posix_class_gitignore(self):
        td = tree({".gitignore": "[[:alpha:]]ecret.txt\n[[:digit:]]ata\n",
                   "secret.txt": "x", "1ata": "x", "ok.txt": "x"})
        m = build_manifest(td)
        paths = [e["path"] for e in m["ship"]]
        self.assertNotIn("secret.txt", paths)
        self.assertNotIn("1ata", paths)
        self.assertIn("ok.txt", paths)

    def test_risky_variants_and_nested_git(self):
        td = tree({"client_secret.json": "x", "prod.env": "x",
                   ".pgpass": "x", "sub/.git/config": "x",
                   "ok.txt": "x"})
        m = build_manifest(td)
        self.assertEqual(m["verdict"], "FAIL")
        kinds = {f["kind"] for f in m["findings"]}
        self.assertIn("risky_name", kinds)
        self.assertIn("nested_git_dir", kinds)

    def test_non_utf8_filename_no_crash(self):
        td = tempfile.mkdtemp()
        fd = os.open(os.path.join(os.fsencode(td), b"bad\xff.txt"),
                     os.O_CREAT | os.O_WRONLY)
        os.write(fd, b"hello")
        os.close(fd)
        m = build_manifest(td)
        self.assertEqual(m["ship_count"], 1)

    def test_scan_truncation_is_finding(self):
        td = tree({"big.txt": b"a " * 4500000 +
                   f'\ntoken = "{self.LIVE}"\n'.encode()})
        m = build_manifest(td, max_bytes=100_000_000)
        self.assertEqual(m["verdict"], "FAIL")
        self.assertIn("secret_scan_truncated",
                      {f["kind"] for f in m["findings"]})

    def test_collection_starts_fast(self):
        import time
        td = tree({"a.txt": "tokens = [\n" * 2000})
        start = time.time()
        build_manifest(td)
        self.assertLess(time.time() - start, 10)


class CheckerFix7Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW"

    def test_empty_file_passes(self):
        td = tree({"__init__.py": "", "a.txt": "hi"})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")

    def test_fallback_and_long_name_forms(self):
        for body in (f'const token = x || `{self.LIVE}9`;\n',
                     f'const token = x ? "{self.LIVE}9" : y;\n',
                     f'let token: string | number = "{self.LIVE}9"\n',
                     "a" * 121 + f'token = "{self.LIVE}9"\n',
                     'token' + 'a' * 61 + f' = "{self.LIVE}9"\n',
                     f'token = config.get("token", "{self.LIVE}")\n'):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])
        td = tree({"c.py": 'key = headers.get("sec-websocket-key", "")\n'})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")


class CheckerFix8Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_long_names_and_ts_unions(self):
        for body in ("a" * 400 + f'token = "{self.LIVE}"\n',
                     'token' + 'a' * 250 + f' = "{self.LIVE}"\n',
                     f'let token: string | number | null = "{self.LIVE}"\n',
                     f'let token: undefined | number = "{self.LIVE}"\n'):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])

    def test_risky_and_container_variants(self):
        for name in ("dev.env", "config.secret.yaml", "api_key.txt",
                     "passwd.txt", "shadow.bak"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        for magic in (b"MSCFxx", b"\x04\x22\x4d\x18xx"):
            td = tree({"a.bin": magic})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL")


class CheckerFix9Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_residual_secret_forms(self):
        bodies = [
            " ".join(["abandon"] * 15) + "\n",
            "- " + " ".join(["abandon"] * 18) + "\n",
            "https://abcdefghijklmnop@example.com/x\n",
            f'-define(API_TOKEN, <<"{self.LIVE}">>).\n',
            f"set -gx API_TOKEN {self.LIVE}\n",
            f"set --export API_TOKEN {self.LIVE}\n",
            "token = abcdefghijklmnop\n",
            f'token = config.get(\n"API_TOKEN",\n"{self.LIVE}")\n',
            'api_key="Ab12"\n', "token=Abc123\n",
            'setToken("Abc1234")\n', "<token>Abc1234</token>\n",
            "ENV API_TOKEN Abc123\n",
        ]
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])
        for body in ('token=config.get("X","API_TOKEN_VALUE")\n',
                     'token=headers.get("Accept","text/html")\n',
                     'secret_name = "prod-2026-01-01"\n'):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "PASS",
                             body[:40])

    def test_encoding_containers_risky(self):
        import base64 as b64
        import gzip as gz
        tok = "ghp_" + "A" * 36
        enc = lambda s: b64.b64encode(s.encode()).decode()
        for body in (enc("token=" + enc(tok)), enc(enc(enc(tok)))):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        blob = b64.b64encode(bytes(range(256)) * 2).decode()
        td = tree({"c.txt": "data: " + blob})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td = tree({"c.txt": "data:image/png;base64," + blob})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")
        td = tree({"a.bin": bytes([0x50, 0x2a, 0x4d, 0x18]) + bytes(8)})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td = tree({"a.gz": gz.compress(b"\0" * (2 * 1024 * 1024))})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")
        for name in ("private.yaml", "key.json", "values.yaml",
                     "test.env", "local.env", "refresh_token.yaml"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)


class CheckerFix10Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_risky_token_names(self):
        for name in ("api-key.txt", "password.txt", "access_token.yaml",
                     "client_secret.txt", "webhook_secret.txt",
                     "auth.yaml", "session.yaml", "backup.zip"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        td = tree({"session.py": "x = 1\n"})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")

    def test_encoding_depth_and_assignment(self):
        import base64 as b64
        enc = lambda s: b64.b64encode(s.encode()).decode()
        x = "ghp_" + "A" * 36
        for _ in range(5):
            x = enc(x)
        for body in (x, enc(f'token = "{self.LIVE}"'),
                     "data:image/png;base64," +
                     enc(f'token = "{self.LIVE}"')):
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL")

    def test_more_forms(self):
        bodies = [f'let token: string[] = "{self.LIVE}"\n',
                  ", ".join(["abandon"] * 12) + "\n",
                  "1. " + " ".join(["abandon"] * 12) + "\n",
                  f"INSERT INTO t (api_token) VALUES ('{self.LIVE}');\n",
                  f"set $api_token {self.LIVE};\n",
                  f"SetEnv API_TOKEN {self.LIVE}\n",
                  f"api_token: &tok {self.LIVE}\n"]
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])


class CheckerFix11Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_risky_and_benign_names(self):
        for name in ("bearer.txt", "jwt.txt", "oauth.yaml",
                     "ssh_key.txt", "signing_key.txt", "cookie.txt",
                     "encryption_key.txt", "master_key.yaml",
                     "deploy_key.txt", "vault.yaml", "login.json",
                     "db.sql", "my_secret.py", "access-key.txt",
                     "recovery_phrase.txt", "passphrase.txt", "otp.txt"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        for name in ("secret_rotation_guide.md", "token_utils.py",
                     "session.py"):
            td = tree({name: "x = 1\n"})
            self.assertEqual(build_manifest(td)["verdict"], "PASS", name)

    def test_more_forms(self):
        bodies = ["; ".join(["abandon"] * 12) + "\n",
                  " ".join(f"{i+1}. abandon" for i in range(12)) + "\n",
                  "\n".join(["abandon"] * 12) + "\n",
                  f'let token: string & Brand = "{self.LIVE}"\n',
                  f'let token: (string|null)[] = "{self.LIVE}"\n',
                  f'let token: &str = "{self.LIVE}";\n',
                  'token = ["LivexKm", "QpRsTvW9"]\n']
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])


class CheckerFix12Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_keyword_dense_fast(self):
        import time
        import release_manifest as rm
        unit = ("secret token password api_key bearer "
                "authorization credential ")
        start = time.time()
        self.assertEqual(rm.scan_bytes((unit * 500).encode()), [])
        self.assertLess(time.time() - start, 5)

    def test_risky_and_benign(self):
        for name in ("netrc", "htpasswd", ".pgpass", "dump.tar.gz",
                     ".kubeconfig", "local_settings.py", ".secrets",
                     "signingkey.txt", "verification_code.txt"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        for name in ("secretary.md", "tokenomics.md",
                     "key_features.md", "cookie_policy.md",
                     "login_page.tsx", "jwt_decoder.py"):
            td = tree({name: "x\n"})
            self.assertEqual(build_manifest(td)["verdict"], "PASS", name)

    def test_mnemonic_and_spaced_b64(self):
        import base64 as b64
        body = "\n".join(f"{i+1}. abandon" for i in range(12)) + "\n"
        td = tree({"c.txt": body})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        enc = b64.b64encode(
            f'token = "{self.LIVE}"'.encode()).decode()
        spaced = " ".join(enc[i:i+4] for i in range(0, len(enc), 4))
        td = tree({"c.txt": spaced})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")


class CheckerFix13Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_risky_benign(self):
        for name in ("cert.pfx.bak", "app.db3", "envrc", "gcp.json",
                     "known_hosts", "pass.txt", "totp.txt",
                     "secrets/config.txt", "private/data.txt"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        for name in ("seedling.md", "dump_truck.py", "shadow_dom.js",
                     "tokenizer.py", "wallet_ui.tsx"):
            td = tree({name: "x\n"})
            self.assertEqual(build_manifest(td)["verdict"], "PASS", name)

    def test_encoding_mnemonic_forms(self):
        import base64 as b64
        enc = b64.b64encode(
            f'token = "{self.LIVE}"'.encode()).decode()
        for sep in ("|", ":", ";"):
            body = sep.join(enc[i:i+4] for i in range(0, len(enc), 4))
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", sep)
        td = tree({"c.txt": "(" + ", ".join(["abandon"] * 12) + ")\n"})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        td = tree({"c.txt":
                   f"curl -u admin:{self.LIVE} https://example.com\n"})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")


class CheckerFix14Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def test_cache_and_risky(self):
        import release_manifest as rm
        for _ in range(5):
            pats = [(False, "a.txt", "")]
            self.assertTrue(rm.is_ignored(pats, "a.txt", False))
            pats2 = [(False, "b.txt", "")]
            self.assertFalse(rm.is_ignored(pats2, "a.txt", False))
        for name in (".dockerconfigjson", "dockerconfig.json",
                     "cert.p12.bak", "2fa.txt", "secret/data.txt",
                     ".secrets/data.txt"):
            td = tree({name: "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL", name)
        for name in ("token_economics.md", "password_strength.md",
                     "cookie_consent.js", "login_form.tsx",
                     "seed_funding.md", "backup_strategy.md",
                     "auth_flow.md"):
            td = tree({name: "x\n"})
            self.assertEqual(build_manifest(td)["verdict"], "PASS", name)

    def test_forms(self):
        bodies = [
            f"INSERT INTO public.users (api_token) VALUES ('{self.LIVE}');\n",
            f"redis://:{self.LIVE}@example.com:6379\n",
            "admin:$2b$12$abcdefghijklmnopqrstuv\n",
            'setToken("Abc123")\n', "<token>Abc123</token>\n",
            f'-define(API_TOKEN, "{self.LIVE}").\n']
        for body in bodies:
            td = tree({"c.txt": body})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             body[:40])


class CheckerFix15Tests(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_benign_and_risky_names(self):
        benign = """secret_santa.py token_count.json session_notes.txt
        mnemonic_device.md vault_architecture.md session_timeout.py
        otp_input.tsx bearer_format.md passwordless_login.md
        session_recap.md cookie_recipe.md login_design.md
        jwt_library.md bearer_bond.md wallet_design.md backup_plan.md
        oauth_flow.md password_manager_ui.md jwt_explained.md
        bearer_token_format.md wallet_connect_ui.md shadow_effects.md
        private_school.md private_key_format.md
        credential_management.md secret_sharing_theory.md
        vault_design.md mnemonic_technique.md application_design.md
        secret_recipe.md token_design.md session_design.md
        auth_design.md seed_science.md private_education.md
        key_concepts.md master_class.md bearer_bonds.md""".split()
        for name in benign:
            self.assertEqual(self.verdict("x\n", name), "PASS", name)
        risky = """appsettings.Production.json.bak data.db-journal
        cert.pfx.old authenticator.txt gcp-service-account.json
        kube/config refresh.json prod.tfvars.bak keys.zip""".split()
        for name in risky:
            self.assertEqual(self.verdict("x\n", name), "FAIL", name)

    def test_archive_full_path_components(self):
        import io, tarfile, zipfile
        for entry in ("secrets/readme.md", "secret/readme.md",
                      ".secrets/config.txt", "private/readme.md",
                      "keys/readme.md", "vault/readme.md",
                      "tokens/readme.md", "credentials/readme.md",
                      ".aws/config", "kube/config"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(entry, "hello\n")
            td = tree({"a.zip": buf.getvalue(), "keep.txt": "x"})
            self.assertEqual(build_manifest(td)["verdict"], "FAIL",
                             entry)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            data = b"hello\n"
            info = tarfile.TarInfo("secrets/readme.md")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        td = tree({"a.tar": buf.getvalue(), "keep.txt": "x"})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("docs/readme.md", "hello\n")
        td = tree({"a.zip": buf.getvalue(), "keep.txt": "x"})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")

    def test_encoding_live_paths(self):
        import base64 as b64, zlib
        plain = f'token = "{self.LIVE}"'
        raw = plain.encode()
        enc = b64.b64encode(raw).decode()
        bodies = [
            b64.b32encode(raw).decode(),
            b64.b32encode(raw).decode().lower(),
            b64.b32encode(raw).decode().rstrip("="),
            'x = "' + b64.b85encode(raw).decode() + '"',
            b64.a85encode(raw).decode(),
            "<~" + b64.a85encode(raw).decode() + "~>", 
            enc[::-1],
            b64.b64encode(plain[::-1].encode()).decode(),
            b64.b64encode(plain.encode("utf-16le")).decode(),
            b64.b64encode(plain.encode("utf-16be")).decode(),
            b64.b64encode(plain.encode("utf-32le")).decode(),
            "-".join(raw.hex()[i:i+2]
                     for i in range(0, len(raw.hex()), 2)),
            "_".join(raw.hex()[i:i+2]
                     for i in range(0, len(raw.hex()), 2)),
            ".".join(raw.hex()[i:i+2]
                     for i in range(0, len(raw.hex()), 2)),
            "".join("\\%03o" % b for b in raw),
            str(list(raw)),
            "String.fromCharCode(" +
            ",".join(str(b) for b in raw) + ")",
            "x = ''.join([" +
            ",".join(f"chr({b})" for b in raw) + "])",
            f"x = '{enc[:12]}' + '{enc[12:]}'",
            f"x = '{enc[:12]}' '{enc[12:]}'",
            f"x = ['{enc[:12]}', '{enc[12:]}']",
            " ".join(enc[::-1][i:i+4]
                     for i in range(0, len(enc), 4)),
            bytes(b ^ 0x5A for b in raw).hex(),
            b64.b64encode(zlib.compress(raw)).decode(),
            "x = bytes(" + str(list(raw)) + ")",
            "x = bytearray(" + str(list(raw)) + ")",
            f'setattr(cfg, "api_" + "key", "{self.LIVE}")',
        ]
        # caesar shift by one
        bodies.append("".join(
            chr((ord(c) - 97 + 1) % 26 + 97) if "a" <= c <= "z" else
            chr((ord(c) - 65 + 1) % 26 + 65) if "A" <= c <= "Z" else c
            for c in plain))
        for body in bodies:
            self.assertEqual(self.verdict(body + "\n"), "FAIL",
                             body[:40])

    def test_mnemonic_variants_and_prose(self):
        words = ["abandon"] * 12
        bodies = [
            "\n".join(f"({w})" for w in words),
            "\n".join(f"* {w}" for w in words),
            "\n".join(f"[{i+1}] {w}" for i, w in enumerate(words)),
            "\n".join(f"{i+1}: {w}" for i, w in enumerate(words)),
            "\n".join(f"{i+1}- {w}" for i, w in enumerate(words)),
            "\n".join(f"- [ ] {w}" for w in words),
            "\n".join(f"- [x] {w}" for w in words),
            "\n".join(f"{i+1}\t{w}" for i, w in enumerate(words)),
            "\n".join(f"{r}. {w}" for r, w in zip(
                ["i", "ii", "iii", "iv", "v", "vi", "vii", "viii",
                 "ix", "x", "xi", "xii"], words)),
            "\n".join(f"-> {w}" for w in words),
            "\n".join(f"> {w}" for w in words),
            "\n".join(f"#{i+1} {w}" for i, w in enumerate(words)),
            "\n".join(f"word{i+1}: {w}" for i, w in enumerate(words)),
            "{" + ", ".join(f'"w{i+1}": "{w}"'
                             for i, w in enumerate(words)) + "}",
            "words:\n" + "\n".join(f"  - {w}" for w in words),
        ]
        for body in bodies:
            self.assertEqual(self.verdict(body + "\n"), "FAIL",
                             body[:40])
        for body in (
                "the quick brown fox jumps over the lazy dog near "
                "river bank\n",
                "We went to the market in the morning and bought "
                "fresh bread today.\n"):
            self.assertEqual(self.verdict(body), "PASS", body[:40])

    def test_secret_forms_and_placeholders(self):
        fail_bodies = [
            f'api_key <- "{self.LIVE}"\n',
            f'assign("api_key", "{self.LIVE}")\n',
            f"db.realhost.com:5432:app:admin:{self.LIVE}\n",
            f"*:*:*:*:{self.LIVE}\n",
            f"The password is {self.LIVE} for the server\n",
            "postgres://admin:secret@db.realhost.com/app\n",
            'setToken("Abc12")\n', "<token>Abc12</token>\n",
            f"curl -u admin:{self.LIVE} https://example.com/x\n",
            f"redis://:{self.LIVE}@example.com:6379\n",
        ]
        for body in fail_bodies:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        pass_bodies = [
            'api_key = "example-api-key-1234"\n',
            'api_key = "TODO"\n', 'api_key = "test"\n',
            'token = "sample-token-123456789"\n',
            'token = "dummy-token-123456789"\n',
            'token = "fake-token-123456789"\n',
            'token = "xxxxxxxxxxxxxxxx"\n',
            'token = "********"\n', 'token = "00000000"\n',
            'token = "<YOUR_TOKEN>"\n',
            'token = "[insert token]"\n', 'token = "none"\n',
            'secret_question = "What is your pet name"\n',
            "Authorization: Bearer YOUR_TOKEN_HERE\n",
            "Bearer example-token\n",
            "postgres://admin:password@example.com/app\n",
            "postgres://admin:password@localhost/app\n",
            "curl -u admin:password https://example.com/x\n",
            "redis://:password@localhost:6379\n",
            "The password is required for the server\n",
        ]
        for body in pass_bodies:
            self.assertEqual(self.verdict(body), "PASS", body[:40])

    def test_performance_budgets(self):
        import random, time
        import release_manifest as rm
        shapes = [
            ("binary", random.Random(1).randbytes(1024 * 1024)),
            ("quotes", b'"abcdef ghij" ' * 36000),
            ("token_count", b"token_count = 42\n" * 100000),
            ("long_line", b"token secret password api_key " * 17000),
            ("plain", b"the quick brown fox jumps over the lazy "
                      b"dog. " * 23000),
        ]
        for name, data in shapes:
            start = time.perf_counter()
            rm.scan_bytes(data)
            self.assertLess(time.perf_counter() - start, 5, name)
        pats = [(False, f"*.ext{i}", "") for i in range(2000)]
        start = time.perf_counter()
        for i in range(2000):
            rm.is_ignored(pats, f"file{i}.txt", False)
        self.assertLess(time.perf_counter() - start, 5, "gitignore")
        pats = [(False, f"dir{i}/*.txt", "") for i in range(2000)]
        start = time.perf_counter()
        for i in range(2000):
            rm.is_ignored(pats, f"other{i}/file.txt", False)
        self.assertLess(time.perf_counter() - start, 5,
                        "gitignore anchored")


class CheckerFix15GitignoreTests(unittest.TestCase):
    def run_case(self, files, env_extra=None):
        import contextlib
        td = tempfile.mkdtemp()
        home = os.path.join(td, "home")
        repo = os.path.join(td, "repo")
        os.makedirs(home)
        os.makedirs(repo)
        for rel, content in files.items():
            path = os.path.join(td, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as fh:
                fh.write(content.replace("{TD}", td)
                         .replace("{HOME}", home)
                         .replace("{REPO}", repo))
        old = dict(os.environ)
        for key in list(os.environ):
            if key.startswith("GIT_CONFIG") or \
                    key == "XDG_CONFIG_HOME":
                del os.environ[key]
        os.environ.update(
            HOME=home, XDG_CONFIG_HOME=os.path.join(home, "xdg"),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_CONFIG_GLOBAL=os.path.join(home, ".gitconfig"))
        if env_extra:
            for key, val in env_extra.items():
                os.environ[key] = val.replace("{TD}", td) \
                    .replace("{HOME}", home).replace("{REPO}", repo)
        try:
            m = build_manifest(repo)
        finally:
            os.environ.clear()
            os.environ.update(old)
        return m, [e["path"] for e in m["ship"]]

    BASE = {"repo/a.log": "x", "repo/keep.txt": "y"}
    INC = {"home/inc": "[core]\n excludesFile={TD}/home/i1\n",
           "home/i1": "*.log\n"}

    def test_nested_include_and_order(self):
        m, ship = self.run_case({
            **self.BASE,
            "home/.gitconfig": "[include]\n path={TD}/home/inc1\n",
            "home/inc1": "[include]\n path={TD}/home/inc2\n",
            "home/inc2": "[core]\n excludesFile={TD}/home/i1\n",
            "home/i1": "*.log\n"})
        self.assertNotIn("a.log", ship)
        m, ship = self.run_case({
            **self.BASE, **self.INC, "home/i2": "keep.txt\n",
            "home/.gitconfig": "[include]\n path={TD}/home/inc\n"
                               "[core]\n excludesFile={TD}/home/i2\n"})
        self.assertIn("a.log", ship)
        self.assertNotIn("keep.txt", ship)
        m, ship = self.run_case({
            **self.BASE, **self.INC, "home/i2": "keep.txt\n",
            "home/.gitconfig": "[core]\n excludesFile={TD}/home/i2\n"
                               "[include]\n path={TD}/home/inc\n"})
        self.assertNotIn("a.log", ship)
        self.assertIn("keep.txt", ship)

    def test_includeif(self):
        for cond, excluded in (
                ("gitdir:{TD}/repo/.git", True),
                ("gitdir:{TD}/repo/", True),
                ("gitdir:**/repo/**", True),
                ("gitdir/i:{TD}/REPO/**", True),
                ("gitdir:repo/", True),
                ("gitdir:{TD}/other/**", False),
                ("onbranch:master", True),
                ("onbranch:main", False)):
            files = {**self.BASE, **self.INC,
                     "repo/.git/HEAD": "ref: refs/heads/master\n",
                     "home/.gitconfig":
                     f'[includeIf "{cond}"]\n path={{TD}}/home/inc\n'}
            m, ship = self.run_case(files)
            self.assertEqual("a.log" not in ship, excluded, cond)

    def test_empty_and_system_global(self):
        for cfg in ("[core]\n excludesFile =\n",
                    '[core]\n excludesFile = ""\n'):
            m, ship = self.run_case({
                **self.BASE, "home/.gitconfig": cfg,
                "home/xdg/git/ignore": "*.log\n"})
            self.assertIn("a.log", ship, cfg)
        # SYSTEM alongside GLOBAL, and GLOBAL=/dev/null
        files = {**self.BASE, "home/sys":
                 "[core]\n excludesFile={TD}/home/i1\n",
                 "home/i1": "*.log\n", "home/g": "[user]\n name=x\n"}
        m, ship = self.run_case(files, {
            "GIT_CONFIG_SYSTEM": "{TD}/home/sys",
            "GIT_CONFIG_NOSYSTEM": "0",
            "GIT_CONFIG_GLOBAL": "{TD}/home/g"})
        self.assertNotIn("a.log", ship)
        m, ship = self.run_case(files, {
            "GIT_CONFIG_SYSTEM": "{TD}/home/sys",
            "GIT_CONFIG_NOSYSTEM": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null"})
        self.assertNotIn("a.log", ship)
        # NOSYSTEM wins over SYSTEM
        m, ship = self.run_case(files, {
            "GIT_CONFIG_SYSTEM": "{TD}/home/sys",
            "GIT_CONFIG_GLOBAL": "/dev/null"})
        self.assertIn("a.log", ship)
        # empty GLOBAL skips home config, XDG ignore still applies
        m, ship = self.run_case({
            **self.BASE,
            "home/.gitconfig": "[core]\n excludesFile={TD}/home/i1\n",
            "home/i1": "keep.txt\n",
            "home/xdg/git/ignore": "*.log\n"},
            {"GIT_CONFIG_GLOBAL": ""})
        self.assertNotIn("a.log", ship)
        self.assertIn("keep.txt", ship)

    def test_quoted_paths_and_invalid(self):
        for dirname in ("a#b", "a;b"):
            m, ship = self.run_case({
                **self.BASE,
                "home/.gitconfig":
                f'[core]\n excludesFile = "{{TD}}/home/{dirname}/ign"\n',
                f"home/{dirname}/ign": "*.log\n"})
            self.assertNotIn("a.log", ship, dirname)
        m, ship = self.run_case({
            **self.BASE,
            "home/.gitconfig": "[include]\n path={TD}/home/inc\n",
            "home/inc": "[include]\n path={TD}/home/.gitconfig\n"})
        self.assertEqual(m["verdict"], "FAIL")
        self.assertIn("invalid_git_config",
                      {f["kind"] for f in m["findings"]})
        m, ship = self.run_case({**self.BASE},
                                {"GIT_CONFIG_COUNT": "abc"})
        self.assertEqual(m["verdict"], "FAIL")
        m, ship = self.run_case({
            **self.BASE, "home/.gitconfig": "[core]\n excludesFile\n",
            "home/xdg/git/ignore": "*.log\n"})
        self.assertEqual(m["verdict"], "FAIL")
        m, ship = self.run_case(
            {**self.BASE, "home/xdg/git/ignore": "*.log\n"},
            {"GIT_CONFIG_COUNT": "1",
             "GIT_CONFIG_KEY_0": "core.excludesFile",
             "GIT_CONFIG_VALUE_0": ""})
        self.assertIn("a.log", ship)
        m, ship = self.run_case(
            {**self.BASE, "home/xdg/git/ignore": "*.log\n"},
            {"GIT_CONFIG_COUNT": ""})
        self.assertNotIn("a.log", ship)

    def test_relative_and_tilde(self):
        m, ship = self.run_case({
            **self.BASE, "repo/ign.txt": "*.log\n",
            "home/.gitconfig": "[core]\n excludesFile = ign.txt\n"})
        self.assertNotIn("a.log", ship)
        m, ship = self.run_case({
            **self.BASE, **self.INC,
            "home/.gitconfig": "[include]\n path=inc\n"})
        self.assertNotIn("a.log", ship)
        m, ship = self.run_case({
            **self.BASE, "home/i1": "*.log\n",
            "home/.gitconfig": "[core]\n excludesFile=~/i1\n"})
        self.assertNotIn("a.log", ship)


class CheckerRecheck14Tests(unittest.TestCase):
    LIVE = "Live9xK2mQ7pR4sT8vW"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_tar_family_full_path_components(self):
        import io, tarfile
        formats = [("w", ["a.tar"]), ("w:gz", ["a.tar.gz", "a.tgz"]),
                   ("w:bz2", ["a.tar.bz2"]), ("w:xz", ["a.tar.xz"])]
        risky = ("secrets/readme.md", "secret/readme.md",
                 ".secrets/config.txt", "private/readme.md",
                 "keys/readme.md", "vault/readme.md",
                 "tokens/readme.md", "credentials/readme.md",
                 ".aws/config", "config/.env")
        for mode, names in formats:
            for entry in risky + ("ok.txt", "docs/readme.md"):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode=mode) as tf:
                    data = b"hello\n"
                    info = tarfile.TarInfo(entry)
                    info.size = len(data)
                    tf.addfile(info, io.BytesIO(data))
                for name in names:
                    td = tree({name: buf.getvalue(),
                               "keep.txt": "x"})
                    expect = "PASS" if entry in (
                        "ok.txt", "docs/readme.md") else "FAIL"
                    self.assertEqual(
                        build_manifest(td)["verdict"], expect,
                        f"{name} {entry}")

    def test_benign_compounds_and_risky_counterparts(self):
        for name in ("tokenizer_config.json",
                     "session_music_playlist.md",
                     "master_bedroom.md", "secret_garden.md",
                     "cookie_baking_tips.md",
                     "tokenizer_vocab.json",
                     "master_bedroom_design.md",
                     "secret_garden_party.md",
                     "cookie_baking_guide.md", "data.tar",
                     "bundle.tgz"):
            self.assertEqual(self.verdict("hello\n", name), "PASS",
                             name)
        for name in ("secret_config.json", "token_config.json",
                     "session_token.json", "master_key.txt",
                     "tokenizer_api_key.json", "backup.tar",
                     "secrets.tgz"):
            self.assertEqual(self.verdict("hello\n", name), "FAIL",
                             name)

    def test_caesar_xor_api_key_keyword(self):
        for plain in (f'api_key = "{self.LIVE}"',
                      f'api-key = "{self.LIVE}"',
                      f'API_KEY = "{self.LIVE}"'):
            for shift in (1, 3, 13, 25):
                body = "".join(
                    chr((ord(c) - 97 + shift) % 26 + 97)
                    if "a" <= c <= "z" else
                    chr((ord(c) - 65 + shift) % 26 + 65)
                    if "A" <= c <= "Z" else c for c in plain)
                self.assertEqual(self.verdict(body + "\n"), "FAIL",
                                 f"caesar {plain[:7]} {shift}")
            for key in (0x01, 0x20, 0x5A, 0xFF):
                body = bytes(b ^ key for b in plain.encode()).hex()
                self.assertEqual(self.verdict(body + "\n"), "FAIL",
                                 f"xor {plain[:7]} {key:#x}")

    def test_mnemonic_underscore_dash_joins(self):
        words = ["abandon"] * 12
        bodies = [
            "_".join(words), "-".join(words),
            "_".join(["abandon"] * 24),
            "-".join(["abandon"] * 18),
            f'phrase = "{"-".join(words)}"',
            f"seed: {'_'.join(words)}",
        ]
        for body in bodies:
            self.assertEqual(self.verdict(body + "\n"), "FAIL",
                             body[:40])
        for body in (
                "the quick brown fox jumps over the lazy dog near "
                "river bank\n",
                "We went to the market in the morning and bought "
                "fresh bread today.\n",
                "one-two-three-four-five-six\n",
                "https://example.com/one-two-three-four-five-six-"
                "seven-eight-nine-ten-eleven-twelve\n"):
            self.assertEqual(self.verdict(body), "PASS", body[:40])


class CheckerRound41SecretNameTests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    @staticmethod
    def caesar(text, shift):
        return "".join(
            chr((ord(c) - 97 + shift) % 26 + 97)
            if "a" <= c <= "z" else
            chr((ord(c) - 65 + shift) % 26 + 65)
            if "A" <= c <= "Z" else c for c in text)

    def test_secret_names_plain_and_encoded(self):
        import base64, json
        risky = []
        for name, val in (("pin", "4821"), ("pin_code", "4821"),
                          ("pan_number", "4111111111111111"),
                          ("swift", "DEUTDEFF"),
                          ("copperNbr", "12345678"),
                          ("willow_nbr", "12345678"),
                          ("card_cvv", "123")):
            risky += [f'{name} = "{val}"\n',
                      json.dumps({name: val}) + "\n",
                      f"{name}: {val}\n",
                      f'{name} = ["{val}"]\n']
        pin = 'pin = "4821"'
        layers = [pin[::-1],
                  base64.b64encode(pin.encode()).decode(),
                  self.caesar(pin, 3), pin.encode().hex(),
                  base64.b64encode(pin[::-1].encode()).decode(),
                  self.caesar(base64.b64encode(
                      pin[::-1].encode()).decode(), 5)]
        layers.append(self.caesar(layers[-1], 0).encode().hex())
        for payload in layers:
            risky += [f'data = "{payload}"\n',
                      json.dumps({"data": payload}) + "\n",
                      f"data: {payload}\n"]
        for form in ('pan_number = "4111111111111111"',
                     "pan_number: 4111111111111111",
                     'pan_number = ["4111111111111111"]'):
            risky.append(self.caesar(form, 7) + "\n")
        for name, val in (("swift", "DEUTDEFF"),
                          ("copperNbr", "12345678"),
                          ("willow_nbr", "12345678")):
            risky.append(self.caesar(f'{name} = "{val}"', 4) + "\n")
        for body in risky:
            self.assertEqual(self.verdict(body), "FAIL", body[:60])

    def test_benign_compounds_stay_pass(self):
        import base64, json
        for name in ("pinstripe_suit", "pinboard_notes",
                     "pincushion_box", "onyx_table", "swift_bird",
                     "pan_fried", "copper_wire", "willow_tree"):
            bodies = [f'{name} = "blue cotton"\n',
                      f'{name} = ["blue", "cotton"]\n',
                      json.dumps({name: ["blue"]}) + "\n",
                      f"{name}: blue-cotton\n",
                      self.caesar(f'{name} = "blue cotton"', 7)
                      + "\n",
                      'data = "%s"\n' % base64.b64encode(
                          f'{name} = "blue"'.encode()).decode()]
            for body in bodies:
                self.assertEqual(self.verdict(body), "PASS",
                                 body[:60])


class CheckerRound42SecretNameTests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    @staticmethod
    def caesar(text, shift):
        return "".join(
            chr((ord(c) - 97 + shift) % 26 + 97)
            if "a" <= c <= "z" else
            chr((ord(c) - 65 + shift) % 26 + 65)
            if "A" <= c <= "Z" else c for c in text)

    def test_prefixed_suffixed_and_forms(self):
        import base64, json
        risky = []
        for name in ("my_account_number", "account_number_backup",
                     "credit_card", "mypincode", "accountnumber",
                     "pin_hash", "ccDigits", "signing_key",
                     "vault_code", "seed_phrase"):
            risky += [
                f'{name} = "X7K9P2Q8R4"\n',
                json.dumps({name: "X7K9P2Q8R4"}) + "\n",
                f'{name} = ["X7K9P2Q8R4"]\n',
                f'{name}:\n  - X7K9P2Q8R4\n',
                f'{name}:\n  value: X7K9P2Q8R4\n',
                f'set_{name}("X7K9P2Q8R4")\n',
                f'<{name}>X7K9P2Q8R4</{name}>\n',
                f'<x {name}="X7K9P2Q8R4"/>\n',
            ]
        risky += [
            'setSigningKey("X7K9P2Q8R4")\n',
            'setCcNumber("X7K9P2Q8R4")\n',
            'x = {"name": "cc_number", "value": "X7K9P2Q8R4"}\n',
            "- name: cc_number\n  value: X7K9P2Q8R4\n",
            'x = ["cc", "_number", "X7K9P2Q8R4"]\n',
            'x = {"cc" + "_number": "X7K9P2Q8R4"}\n',
            'note = "DE89 3704 0044 0532 0130 00"\n',
        ]
        for form in ('cc_number = "X7K9P2Q8R4"',
                     'mypincode = "X7K9P2Q8R4"',
                     'panNumber = "X7K9P2Q8R4"'):
            risky += [
                self.caesar(form, 3) + "\n",
                self.caesar(form, 13) + "\n",
                form[::-1] + "\n",
                self.caesar(form, 3)[::-1] + "\n",
                self.caesar(form[::-1], 3) + "\n",
                'payload = "%s"\n' % base64.b64encode(
                    form[::-1].encode()).decode(),
                'payload = "%s"\n' % self.caesar(
                    form.encode().hex(), 3),
            ]
        for body in risky:
            self.assertEqual(self.verdict(body), "FAIL", body[:60])

    def test_benign_labels_stay_pass(self):
        import base64, json
        for name in ("pin_label", "card_number_label",
                     "account_number_hint", "credit_card_label",
                     "swift_code_label", "pincushion_box",
                     "pinboard_notes", "pancake_recipe",
                     "bicycle_lane", "account_holder_name",
                     "card_last_four"):
            bodies = [
                f'{name} = "blue cotton"\n',
                json.dumps({name: "blue"}) + "\n",
                f'{name} = ["blue"]\n',
                self.caesar(f'{name} = "blue cotton"', 7) + "\n",
                'data = "%s"\n' % base64.b64encode(
                    f'{name} = "blue"'.encode()).decode(),
            ]
            for body in bodies:
                self.assertEqual(self.verdict(body), "PASS",
                                 body[:60])
        blob = base64.b64encode(
            b"pin_label hint length count title descriptor >>>"
        ).decode()
        self.assertEqual(self.verdict(f'data = "{blob}"\n'),
                         "PASS")

class CheckerRound43Tests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_digit_version_and_exp_date(self):
        import base64, gzip, json
        for name in ("pin2", "cvv2", "cvc2", "iban2", "my_pin_2",
                     "pin_v2", "cvv_value_v2", "exp_date",
                     "card_number2", "account_number_v3"):
            bodies = [f'{name} = "X7K9P2Q8R4"\n',
                      json.dumps({name: "X7K9P2Q8R4"}) + "\n",
                      'data = "%s"\n' % base64.b64encode(
                          gzip.compress(
                              f'{name} = "X7K9P2Q8R4"'.encode())
                          ).decode()]
            for body in bodies:
                self.assertEqual(self.verdict(body), "FAIL", body[:60])

    def test_benign_date_environ_and_gzip_label(self):
        import base64, gzip, json
        for name in ("signing_date", "pin_label2", "token_count2",
                     "api_key_label2", "seed_date"):
            bodies = [f'{name} = "blue cotton"\n',
                      json.dumps({name: "blue cotton"}) + "\n",
                      'data = "%s"\n' % base64.b64encode(
                          gzip.compress(
                              f'{name} = "blue cotton"'.encode())
                          ).decode()]
            for body in bodies:
                self.assertEqual(self.verdict(body), "PASS", body[:60])
        self.assertEqual(
            self.verdict('pin = os.environ.get("PIN")\n'), "PASS")
        self.assertEqual(
            self.verdict('pin = process.env.PIN\n'), "PASS")
        self.assertEqual(
            self.verdict('pin = os.environ.get("PIN", "4821")\n'),
            "FAIL")


class CheckerRound44Tests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_fused_version_backup_synonyms(self):
        for name in ("pincodev2", "accountnumberbackup",
                     "expdatev2", "expirydatebackup",
                     "security_code", "access_code", "pass_word",
                     "verification_code", "one_time_code",
                     "two_factor_code", "acct_number", "bank_acct",
                     "card_exp", "expiry", "exp_month", "atm_code"):
            self.assertEqual(
                self.verdict(f'{name} = "123456"\n'), "FAIL", name)

    def test_forms_and_environ_defaults(self):
        for body in ('x = ("pin_code", "123456")\n',
                     'obj["pin_code"] = "123456"\n',
                     'os.environ["PIN_CODE"] = "123456"\n',
                     '`pin_code` = "123456"\n',
                     'x = process.env.PIN_CODE || "123456"\n',
                     'x = process.env.PIN_CODE ?? "123456"\n',
                     'x = ${PIN_CODE:-123456}\n',
                     'os.environ.setdefault("PIN_CODE", "123456")\n'):
            self.assertEqual(self.verdict(body), "FAIL", body)

    def test_benign_signingdate_placeholder_filename(self):
        import zlib
        for body in ('signingdate = "2026-12-30"\n',
                     'signingdate2 = "2026-12-30"\n',
                     'pin_code = os.environ.get("PIN_CODE", "example")\n',
                     'pin_code = os.environ.get("PIN_CODE", "changeme")\n'):
            self.assertEqual(self.verdict(body), "PASS", body)
        self.assertEqual(
            self.verdict("hello\n", "signing_date.txt"), "PASS")
        self.assertEqual(
            self.verdict(zlib.compress(b'pin_code = "123456"'),
                         "c.bin"), "FAIL")
        self.assertEqual(
            self.verdict(zlib.compress(
                b'signing_date = "2026-12-30"'), "c.bin"), "PASS")


class CheckerRound45Tests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_fused_camel_synonyms(self):
        for name in ("pinv3", "otpv3", "cvvv3", "swiftbackup",
                     "mnemonic_version_3", "atmpin", "onetimecode",
                     "oneTimeCode", "twofactorcode", "twoFactorCode",
                     "authenticator_code", "totp_code", "mfa_code",
                     "login_code", "session_cookie", "private_seed",
                     "wallet_phrase", "aba_number", "transit_number",
                     "national_insurance_number", "cardholder_number",
                     "driving_license", "licence_number", "seed_words",
                     "recovery_words", "backup_phrase", "cookie_value",
                     "card_valid_thru", "valid_thru", "access_token",
                     "license_key"):
            self.assertEqual(
                self.verdict(f'{name} = "482910"\n'), "FAIL", name)

    def test_forms_environ_chunk_archive(self):
        import base64, io, tarfile, zipfile
        for body in ('ENV PIN_CODE 482910\n',
                     '#define PIN_CODE "482910"\n',
                     'variable "pin_code" { default = "482910" }\n',
                     'pin_code =\n"482910"\n',
                     'x = os.environ["PIN_CODE"] or "482910"\n',
                     'x = os.environ.get("PIN_CODE") or "482910"\n',
                     'data[f"pin_{kind}"] = "482910"\n'):
            self.assertEqual(self.verdict(body), "FAIL", body)
        enc = base64.b64encode(b'pin_code = "482910"').decode()
        chunked = " ".join(enc[i:i + 8]
                           for i in range(0, len(enc), 8))
        self.assertEqual(self.verdict(chunked + "\n"), "FAIL")
        for arc_name in ("../evil.txt", "/evil.txt"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr(arc_name, "hello\n")
            self.assertEqual(
                self.verdict(buf.getvalue(), "a.zip"), "FAIL", arc_name)
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as tf:
                data = b"hello\n"
                info = tarfile.TarInfo(arc_name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
            self.assertEqual(
                self.verdict(buf.getvalue(), "a.tar"), "FAIL", arc_name)

    def test_benign_descriptors(self):
        for body in ('auth_provider = "google-oauth"\n',
                     'password_hint = "first-pet-name"\n',
                     'password_policy = "strong-policy"\n',
                     'token_count = 482910\n'):
            self.assertEqual(self.verdict(body), "PASS", body)
        for name in ("encryption_algorithm.md", "recovery_time.md",
                     "otp_method.md"):
            self.assertEqual(
                self.verdict("hello\n", name), "PASS", name)


class CheckerRound46Tests(unittest.TestCase):
    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_synonyms_and_core_names(self):
        live = "Ab3dEf6hIjKlMnOpQrStUvWxYz12"
        for name in ("connection_string", "dbPass", "watchword",
                     "countersign", "magic_word", "open_sesame",
                     "sesame", "entry_code", "unlock_code",
                     "shared_phrase", "otp_seed", "psk_value",
                     "confirmation_code", "reset_code", "invite_code",
                     "code_word", "codeword", "dek_value", "kek_value",
                     "asymmetric_private", "rsa_private",
                     "ed25519_seed", "bip39_phrase", "webhook_signing"):
            self.assertEqual(
                self.verdict(f'{name} = "{live}"\n'), "FAIL", name)

    def test_forms_environ_transforms(self):
        live = "Ab3dEf6hIjKlMnOpQrStUvWxYz12"
        for body in (f'<add key="api_key" value="{live}" />\n',
                     f'api_key: >\n  {live}\n',
                     f'api_key: |\n  {live}\n',
                     f'API_KEY {live}\n',
                     f'x = os.environ.get("API_KEY", default="{live}")\n',
                     'x = ${API_KEY-' + live + '}\n',
                     'environment:\n  API_KEY: ${API_KEY:-'
                     + live + '}\n',
                     f'os.environ.setdefault("API_KEY", "{live}")\n',
                     f's\u0435cret = "{live}"\n',
                     f'4p1_k3y = "{live}"\n',
                     f'p455w0rd = "{live}"\n',
                     f'a p i _ k e y = "{live}"\n',
                     f'a.p.i._.k.e.y = "{live}"\n'):
            self.assertEqual(self.verdict(body), "FAIL", body[:40])

    def test_benign_names_placeholders_filenames(self):
        live = "Ab3dEf6hIjKlMnOpQrStUvWxYz12"
        for name in ("secret_recipe_title", "keyboard_layout",
                     "donkey_kong", "hockey_team", "turkey_day",
                     "secretarial_pool", "secret_level"):
            self.assertEqual(
                self.verdict(f'{name} = "{live}"\n'), "PASS", name)
        for body in ('api_key = os.environ.get("API_KEY", "changeme")\n',
                     'api_key = "${API_KEY:?required}"\n',
                     'api_key = os.environ.get("API_KEY", '
                     '"your-api-key-here")\n'):
            self.assertEqual(self.verdict(body), "PASS", body)
        for name in ("keys_to_success.md", "public_key.txt"):
            self.assertEqual(
                self.verdict("hello\n", name), "PASS", name)

    def test_archive_special_comment_scan_bytes(self):
        import io, tarfile, zipfile
        import release_manifest as rm
        live = "Ab3dEf6hIjKlMnOpQrStUvWxYz12"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            info = tarfile.TarInfo("pipe")
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)
        self.assertEqual(
            self.verdict(buf.getvalue(), "a.tar"), "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("link")
            info.external_attr = 0o120777 << 16
            info.create_system = 3
            zf.writestr(info, "/etc/passwd")
        self.assertEqual(
            self.verdict(buf.getvalue(), "a.zip"), "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", "hello\n")
            zf.comment = f'api_key = "{live}"'.encode()
        self.assertEqual(
            self.verdict(buf.getvalue(), "a.zip"), "FAIL")
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", f'api_key = "{live}"\n')
        self.assertTrue(rm.scan_bytes(buf.getvalue()))


class Round47CheckerCaps(unittest.TestCase):
    def verdict(self, body, name="a.txt"):
        import tempfile, os
        import release_manifest as rm
        with tempfile.TemporaryDirectory() as td:
            mode = "wb" if isinstance(body, bytes) else "w"
            with open(os.path.join(td, name), mode) as f:
                f.write(body)
            return rm.build_manifest(td)["verdict"]

    def test_round47_caps(self):
        import base64
        live = "Ab3dEf6hIjKlMnOpQrStUvWxYz12"
        bad = [
            f'passw0rd = "{live}"\n', f'p@ssword = "{live}"\n',
            f't0ken_value = "{live}"\n',
            'pass\u200bword = "' + live + '"\n',
            f'bcrypt_hash = "{live}"\n',
            f'key_material = "{live}"\n',
            f'snmp_community = "{live}"\n',
            f'community_string = "{live}"\n',
            f'keystore_json = "{live}"\n',
            "ABIA1234567890ABCDEF\n", "4111 1111 1111 1111\n",
            "078-05-1120\n", f"<api.key>{live}</api.key>\n",
            "user:$6$rounds=5000$saltstring$"
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
            "0123456789./abcd\n",
            '"' + base64.b85encode(
                f'api_key = "{live}"'.encode()).decode() + '"\n',
            f'a.p.i.k.e.y = "{live}"\n',
            f'a_p_i_k_e_y = "{live}"\n',
            f'parser.add_argument("--password", default="{live}")\n',
            f'@click.option("--token", default="{live}")\n',
            f"<note>password {live}</note>\n",
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        good = [
            "password = config.db_password\n",
            'api_key = "....1234"\n',
            'db_password = "{{ vault_db_password }}"\n',
            "db_password: {{ vault_db_password }}\n",
            "password = var.db_password\n",
            'password = "${var.password}"\n',
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])
        for name in ("database.dump", "wp-config.php",
                     "password_list.csv"):
            self.assertEqual(self.verdict("hello\n", name), "FAIL", name)
        for name in ("id_rsa.pub", "certificate.pem"):
            self.assertEqual(self.verdict("hello\n", name), "PASS", name)


class Round48CheckerCaps(unittest.TestCase):
    LIVE = "LivexKmQpRsTvW9xQ7zK2"

    def verdict(self, body, name="a.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_secret_names_and_shapes(self):
        live = self.LIVE
        bad = [
            f'bearer = "{live}"\n',
            f'authorization = "{live}"\n',
            f'security_answer = "{live}"\n',
            f'mongo_uri = "{live}"\n',
            f'mongo_url = "{live}"\n',
            f'mongodb_uri = "{live}"\n',
            f'database_uri = "{live}"\n',
            f'db_url = "{live}"\n',
            "notes pypi-AgEIcHlwaS5vcmcCJ" + "Ab3xY9kQ" * 12 + "\n",
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
            "e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2\n",
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        self.assertEqual(
            self.verdict("hello\n", ".dockercfg"), "FAIL")
        good = [
            'bearer_format = "JWT"\n',
            'authorization_header = "Authorization"\n',
            'authorization_url = "https://example.com/oauth"\n',
            'security_question = "first pet"\n',
            'mongo_uri = "mongodb://localhost:27017/app"\n',
            'database_url = "postgres://localhost:5432/app"\n',
            "sha256: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
            "e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2\n",
            '"sha256": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'
            'e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"\n',
            "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6"
            "e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2  app.tar.gz\n",
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])

    def test_transforms_and_environ(self):
        import base64
        live = self.LIVE
        bad = [
            'data = "%s"\n' % base64.b64encode(
                live.encode()).decode(),
            "data = %s\n" % base64.b64encode(
                live.encode()).decode(),
            'data = "%s"\n' % live.encode().hex(),
            base64.b85encode(
                f'token = "{live}"'.encode()).decode() + "\n",
            base64.b85encode(
                f"api_key={live}".encode()).decode() + "\n",
            "x=" + base64.b85encode(
                f"api_key={live}".encode()).decode() + "\n",
            f'"api key" = "{live}"\n',
            '{"api key": "%s"}\n' % live,
            f'x = os.getenv("SETTING", "{live}")\n',
            f'x = os.environ.get("FEATURE", "{live}")\n',
            f'x = process.env.FEATURE || "{live}"\n',
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        good = [
            'data = "%s"\n' % base64.b64encode(
                b"hello world this is fine").decode(),
            'data = "%s"\n' % base64.b64encode(
                b"HomepageBanner2026").decode(),
            'x = os.getenv("REGION", "us-east-1")\n',
            'x = os.getenv("MODE", "production")\n',
            'x = os.getenv("HOST", "localhost")\n',
            'x = os.getenv("BASE", "https://api.example.com")\n',
            '"api key" = "required"\n',
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])

    def test_benign_key_compounds_and_durations(self):
        good = [
            "primary_key = 'user_id'\n",
            "foreign_key = 'order_id'\n",
            "sort_key = 'created_at'\n",
            "cache_key = 'homepage_v3'\n",
            "partition_key = 'tenant_id'\n",
            "token_expiry_seconds = 3600\n",
            "token_ttl = 3600\n",
            'token_expiry = "2027-01-01"\n',
            "password_length = 12\n",
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])
        self.assertEqual(
            self.verdict(f'cache_key = "{self.LIVE}"\n'), "FAIL")

    def test_large_text_performance(self):
        import time
        import release_manifest as rm
        prose = (b"The quick brown fox jumps over the lazy dog "
                 b"and runs through the green field near the "
                 b"river bank. ")
        start = time.perf_counter()
        self.assertEqual(rm.scan_bytes(prose * 55000), [])
        self.assertLess(time.perf_counter() - start, 5,
                        "5MB prose")
        start = time.perf_counter()
        self.assertEqual(
            rm.scan_bytes(b"token_count = 42\n" * 100000), [])
        self.assertLess(time.perf_counter() - start, 5,
                        "token_count")
        td = tree({"big.txt": prose * 230000})
        start = time.perf_counter()
        manifest = build_manifest(td)
        self.assertLess(time.perf_counter() - start, 15,
                        "21MB ordinary text")
        self.assertEqual(manifest["verdict"], "FAIL")


class Round49CheckerCaps(unittest.TestCase):
    LIVE = "Xk9mQ2wZ8pL4nR7tV3s"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_secret_names_and_token_formats(self):
        bad = [
            f'smtp_pass = "{self.LIVE}"\n',
            "ya29.AHES6ZR" + "x" * 28 + "\n",
            "key-0123456789abcdef0123456789abcdef\n",
            "AbCdEfGhIjKlMnOpQrStUvWx.AbCdEf."
            "abcdefghijklmnopqrstuvwxyzA\n",
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        self.assertEqual(
            self.verdict('bus_pass = "monthly-card-value"\n'),
            "PASS")

    def test_forms_and_transforms(self):
        raw = bytes(b ^ 0x5A for b in
                    b"API_KEY=Xk9mQ2wZ8pL4nR7t")
        bad = [
            f'API_KEY, OTHER = "{self.LIVE}", "x"\n',
            f'setattr(cfg, "api_key", "{self.LIVE}")\n',
            'API_KEY = "{}{}{}".format("Xk9mQ2", "wZ8pL4", '
            '"nR7tV3s")\n',
            f"DATA = bytes(b ^ 0x5A for b in {raw!r})\n",
            'A = "Xk9mQ2wZ8p"\nB = "L4nR7tV3sY6"\n'
            "API_KEY = A + B\n",
            'let k = std::env::var("API_KEY")'
            f'.unwrap_or_else(|_| "{self.LIVE}".to_string());\n',
            f'my $k = $ENV{{API_KEY}} // "{self.LIVE}";\n',
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])
        good = [
            'NAME, OTHER = "hello world value", "x"\n',
            'setattr(cfg, "theme", "dark-mode-value")\n',
            'GREETING = "{}{}".format("hello ", "world")\n',
            'A = "hello wor"\nB = "ld value"\n'
            "GREETING = A + B\n",
            'let k = std::env::var("REGION")'
            '.unwrap_or_else(|_| "us-east-1".to_string());\n',
            'my $k = $ENV{REGION} // "us-east-1";\n',
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])

    def test_benign_false_positives(self):
        import base64
        body = base64.encodebytes(bytes(range(256)) * 2).decode()
        good = [
            "MAX_TOKENS = 4096\nTOKEN_LIMIT = 128000\n",
            'STRIPE_PUBLISHABLE_KEY = "pk_live_51H7value123456"\n',
            "-----BEGIN PUBLIC KEY-----\n" + body +
            "-----END PUBLIC KEY-----\n",
            '<script src="x.js" integrity="sha384-' +
            base64.b64encode(bytes(range(48))).decode() +
            '"></script>\n',
        ]
        for item in good:
            self.assertEqual(self.verdict(item), "PASS", item[:40])
        self.assertEqual(
            self.verdict("-----BEGIN PRIVATE KEY-----\n" + body +
                         "-----END PRIVATE KEY-----\n"), "FAIL")
        td = tree({"config.json":
                   '{"api_key": null, "host": "", "debug": false}'})
        self.assertEqual(build_manifest(td)["verdict"], "PASS")
        td = tree({"config.json":
                   '{"api_key": "' + self.LIVE + '"}'})
        self.assertEqual(build_manifest(td)["verdict"], "FAIL")


class Round50CheckerCaps(unittest.TestCase):
    LIVE = "Xk9mQ2wZ8pL4nR7tV3bY6sD1"

    def verdict(self, body, name="c.txt"):
        td = tree({name: body})
        return build_manifest(td)["verdict"]

    def test_round49_misses(self):
        codes = ",".join(str(ord(c)) for c in self.LIVE[:16])
        chars = ",".join("'%s'" % c for c in self.LIVE[:16])
        bad = [
            "Our key is `%s` do not share\n" % self.LIVE,
            "name,api_key\nsvc,%s\n" % self.LIVE,
            "-----BEGIN OpenVPN Static key V1-----\nabc\n"
            "-----END OpenVPN Static key V1-----\n",
            "const k = `%s${''}%s`;\n" % (self.LIVE[:8],
                                           self.LIVE[8:]),
            "const k=String.fromCharCode(%s);\n" % codes,
            "k=bytes([%s])\n" % codes,
            "api_key = %s\n" % " ".join(self.LIVE[:16]),
            "ＡＰＩ＿ＫＥＹ＝%s\n" % self.LIVE,
            "API_KEY\t%s\n" % self.LIVE,
            "api_key=[%s]\n" % chars,
            'k:=os.Getenv("API_KEY")\nif k=="" { k="%s" }\n'
            % self.LIVE,
            "print(os.environ)\n",
            "print(json.dumps(dict(os.environ)))\n",
            "console.log(process.env);\n",
            "- run: echo ${{ secrets.API_KEY }}\n",
            "env:\n  API_KEY: ${{ secrets.API_KEY }}\n"
            "steps:\n- run: printenv\n",
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])

    def test_round49_benign(self):
        good = [
            "password = testpassword123\n",
            "DATABASE_URL=postgres://localhost:5432/app\n",
            "AKIAIOSFODNN7EXAMPLE\n",
            "sk_test_51H7value1234567890abcd\n",
            "password = 123456\n",
            "name,city\nsvc,Dhaka12345\n",
            "const s = `Hello ${name} welcome to the page`;\n",
            "print(os.environ.get('HOME'))\n"
            "console.log(process.env.NODE_ENV);\n",
            "- run: echo hello\n",
        ]
        for body in good:
            self.assertEqual(self.verdict(body), "PASS", body[:40])
        self.assertEqual(
            self.verdict("API_KEY=\nDATABASE_URL="
                         "postgres://localhost:5432/app\n",
                         ".env.example"), "PASS")
        self.assertEqual(
            self.verdict("API_KEY=\n", ".env.template"), "PASS")
        self.assertEqual(
            self.verdict("sk_live_51H7value1234567890abcd\n"),
            "FAIL")
        self.assertEqual(
            self.verdict("AKIA1234567890ABCDEF\n"), "FAIL")
        self.assertEqual(
            self.verdict('pin_code = "123456"\n'), "FAIL")


class Round51CheckerCaps(unittest.TestCase):
    LIVE = "Xk9mQ2wZ8pL4nR7tV3bY6sD1fG5hJ8"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_round50_misses(self):
        for name in ("keyfile.json", "keyfile", "keyfile.txt",
                     "prod-keyfile.pem.txt"):
            self.assertEqual(self.verdict("hello\n", name), "FAIL", name)
        bad = [
            "Use token %s to deploy.\n" % self.LIVE,
            "Deploy secret %s now\n" % self.LIVE,
            " ".join("api_key=" + self.LIVE[:20]) + "\n",
            " ".join("password=" + self.LIVE[:16]) + "\n",
        ]
        for body in bad:
            self.assertEqual(self.verdict(body), "FAIL", body[:40])

    def test_round50_benign(self):
        import base64
        body = base64.encodebytes(bytes(range(256)) * 2).decode()
        blob = base64.b64encode(bytes(range(64)) * 2).decode()
        good = [
            ("-----BEGIN CERTIFICATE-----\n" + body +
             "-----END CERTIFICATE-----\n", "notes.txt"),
            ("-----BEGIN CERTIFICATE-----\n" + body +
             "-----END CERTIFICATE-----\n", "cert.crt"),
            ("ssh-rsa " + blob + " user@host\n", "id_rsa.pub"),
            ("ssh-ed25519 " + blob + " user@host\n",
             "id_ed25519.pub"),
            ('{"integrity": "sha512-' + blob + '"}\n',
             "package-lock.json"),
            ("integrity sha512-" + blob + "\n", "yarn.lock"),
            ("Use token authentication to deploy the service.\n",
             "README.md"),
            ("The secret garden path leads to the river bank.\n",
             "README.md"),
        ]
        for item, name in good:
            self.assertEqual(self.verdict(item, name), "PASS", name)
        self.assertEqual(
            self.verdict("-----BEGIN PRIVATE KEY-----\n" + body +
                         "-----END PRIVATE KEY-----\n"), "FAIL")


class Round52CheckerCaps(unittest.TestCase):
    TOK = "ghp_" + "Xk9mQ2wZ8pL4nR7tV3bY6sD1fG5hJ8kM2nP4"

    def verdict(self, body, name="c.txt"):
        return build_manifest(tree({name: body}))["verdict"]

    def test_bare_spaced_dashed_token(self):
        self.assertEqual(
            self.verdict(" ".join(self.TOK) + "\n"), "FAIL")
        dashed = "-".join(self.TOK[i:i + 4]
                          for i in range(0, len(self.TOK), 4))
        self.assertEqual(self.verdict(dashed + "\n"), "FAIL")

    def test_java_set_property(self):
        self.assertEqual(self.verdict(
            'System.setProperty("api.key", "%s");\n' % self.TOK,
            "App.java"), "FAIL")
        self.assertEqual(self.verdict(
            'System.setProperty("db.password", '
            '"hunter2secret99");\n', "App.java"), "FAIL")
        self.assertEqual(self.verdict(
            'System.setProperty("app.name", "demo");\n',
            "App.java"), "PASS")

    def test_publishable_key_benign(self):
        self.assertEqual(self.verdict(
            'const stripeKey = "pk_live_51H7examplevalue123";\n',
            "app.js"), "PASS")
        self.assertEqual(self.verdict(
            'const stripeKey = "sk_live_51H7examplevalue123";\n',
            "app.js"), "FAIL")

    def test_zip_member_name_token(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr(self.TOK + ".txt", "hello\n")
        root = tree({"a.zip": buf.getvalue()})
        self.assertEqual(build_manifest(root)["verdict"], "FAIL")

    def test_long_line_and_near_miss_perf(self):
        import time
        cases = [
            "a" * 2000000 + ' password = "hunter2secretvalue123"',
            "password" + " " * 100000 + "a" * 1000000 +
            "password" + "=" * 100000,
        ]
        for body in cases:
            start = time.time()
            self.assertEqual(self.verdict(body), "FAIL")
            self.assertLess(time.time() - start, 20)
