#!/usr/bin/env python3
"""Deterministic release manifest and ship gate for a project tree.

Walks a tree without following symlinks, applies root and nested
.gitignore patterns (comments, escaped hash and bang, negation,
directory patterns, basename patterns, anchored patterns, **),
lists exactly what would ship with size, sha256 and exec bit per
file, and fails on findings: symlink, special file, hardlink,
risky file name, large file, empty ship set, unreadable entry,
or a likely secret value or secret shaped name in a shipped file.

Exit 0 verdict PASS, exit 1 findings, exit 2 bad input.
No absolute paths and no secret values are printed; secret shaped
path text is redacted in output.
"""
import argparse
import fnmatch
import hashlib
import json
import os
import re
import stat
import sys
import zipfile
import base64
import binascii
import gzip
import zlib
import io
import tarfile
import unicodedata
import functools
import math
import zlib

ALWAYS_EXCLUDE_DIRS = {".git"}
RISKY_BASENAME = [
    ".env", ".env.*", ".envrc", "*.pem", "*.key", "*.p12", "*.pfx",
    "id_rsa*", "id_ed25519*",  
     ".npmrc", ".pypirc", ".dockercfg", ".dockercfg.*", "dockercfg", "service-account*", "*.jsonl",
    "auth.json","auth_token*","auth-*",".auth*", "id_dsa*", "id_ecdsa*", "*.pem.*", "*credentials*",
     "verified_facts.json", "*.keystore", ".env*",
    "*.jsonl.lock", "*.bak-*", "queue*.json*", "status*.json*",
    "sessions*.json*", ".git", ".netrc", ".htpasswd", "*.tfstate*",
    "*.tfvars", "*.ppk", "*.kdbx", "*.ovpn", "*.gpg", "passwords*",
    "mnemonic*", "keystore*", "env.json", "con", "con.*", "nul",
    "nul.*", "prn", "prn.*", "aux", "aux.*", "com[1-9]*", "lpt[1-9]*",
    "*.asc", "*.pgp", "*.jks", "*.keytab", "*.p8", "kubeconfig",
    "cookies*", "session.json", "auth.txt", "dump.sql", "*.sqlite*",
    "service_account*.json", "*.tfvars.json", "backup.sql", "*.db",
    "*vault*token*", "values-secret*", ".yarnrc*", "local.properties",
    "gradle.properties", "authorized_keys", ".terraformrc", "pip.conf",
    ".condarc", "dump.rdb", "*.pcap", "history.txt", "private.json",
    "gcp-key*.json", "*firebase*adminsdk*.json", "env.local",
    "*.env.local",
    "*_history", "*.har",
    "*.tfvars.backup", "*.tfvars.json.bak", "*backup.sql.gz",
    "*.sql.gz", "*.db-wal", "*.db-shm", "values.*.yaml",
    "values.*.yml", "application.properties", "authorized_keys2",
    ".npmrc.bak", "kubeconfig.yaml", "kubeconfig.yml", "*.key.txt",
    "private_key.json", "private-key.json", "client_secret.json",
    "client-secret.json", "oauth_token.json", "oauth-token.json",
    "refresh_token.txt", "refresh_token.json", "session_store.json",
    "login data", "keychain-db", "backup.tar.gz", "dump.sql.gz",
    "prod.env", "*.env.production", "env.production",
    "config.secret.json", "appsettings.*.json", "web.config",
    ".htpasswd.bak", "shadow", "passwd.bak", ".pgpass", ".my.cnf",
    "*secret*.json", "*token*.json", "*token*.txt",
    "staging.env", "production.env", "*.env.staging",
    "*.env.production", "passwd", "private_key.txt",
    "client_secret.yaml", "client_secret.yml", "appsettings.json",
    "appsettings.*.json", "*.env.*", "env.*", "*.env", "*.sql",
    "*secret*.yaml", "*secret*.yml", "*private_key*", "*.env",
    "private.*", "key.json", "key.yaml", "key.yml", "key.txt",
    "values.yaml", "values.yml", "*.secret.*", "*refresh_token*",
    "*session_store*", "db_backup*", "backup.db*", "kubeconfig.*",
    ".pgpass*", "shadow.*", ".npmrc.*", "apikey.*", "private_key.*",
    "*api_key*", "*apikey*", "passwd*", "shadow*",
    "database.dump", "*.dump", "wp-config.php", "wp-config*.php",
    "password_list*", "passwords_list*", "password-list*",
    "keyfile", "keyfile.*", "*keyfile*",
]
RISKY_COMPONENTS = {".aws", "credentials", ".gnupg", ".ssh", ".kube", ".docker",
                    "secrets", ".secrets", "secret", "private", "keys", "vault",
                    "tokens", "kube", ".azure", ".gcloud"}
RISKY_ALLOW = {".env.example", ".env.template", ".env.sample", ".env.dist", "id_rsa.pub", "id_ed25519.pub",
               "id_dsa.pub", "id_ecdsa.pub", "certificate.pem",
               "cert.pem", "ca.pem", "ca-bundle.pem", "chain.pem",
               "fullchain.pem"}
SECRET_PATTERNS = [
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{30,}")),
    ("openai_key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{30,}\b")),
    ("stripe_key", re.compile(r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("twilio_key", re.compile(r"SK[0-9a-fA-F]{32}\b")),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|ASCA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("google_key", re.compile(r"AIza[A-Za-z0-9_-]{30,}")),
    ("gitlab_token", re.compile(r"glpat-[A-Za-z0-9_-]{16,}")),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{30,}")),
    ("pypi_token", re.compile(r"\bpypi-[A-Za-z0-9_-]{30,}\b")),
    ("sendgrid_key", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}")),
    ("shopify_token", re.compile(r"shp(?:at|pa|ss|ca)_[A-Za-z0-9]{16,}")),
    ("telegram_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,}\b")),
    ("private_key", re.compile(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----")),
    ("openvpn_static_key", re.compile(
        r"-----BEGIN OpenVPN Static key V1-----")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._+/=-]{16,}")),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/]{16,}={0,2}\b")),
    ("credential_url", re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?|ftp|ssh|wss)://"
        r"[^:/@\s]+:[^@\s]{4,}@")),
    ("discord_token", re.compile(
        r"\b[A-Za-z0-9_-]{24,28}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}\b")),
    ("google_oauth", re.compile(r"\bya29\.[A-Za-z0-9_-]{20,}\b")),
    ("mailgun_key", re.compile(r"\bkey-[0-9a-fA-F]{32}\b")),
    ("digitalocean_token", re.compile(r"dop_v1_[A-Za-z0-9]{32,}")),
    ("linear_key", re.compile(r"lin_api_[A-Za-z0-9]{32,}")),
    ("hf_token", re.compile(r"hf_[A-Za-z0-9]{30,}")),
    ("groq_key", re.compile(r"gsk_[A-Za-z0-9]{30,}")),
    ("replicate_token", re.compile(r"r8_[A-Za-z0-9]{30,}")),
    ("supabase_token", re.compile(r"sbp_[A-Za-z0-9]{30,}")),
    ("aws_temp_key", re.compile(r"ASIA[0-9A-Z]{16}")),
    ("xai_key", re.compile(r"xai-[A-Za-z0-9]{30,}")),
    ("perplexity_key", re.compile(r"pplx-[A-Za-z0-9]{30,}")),
    ("resend_key", re.compile(r"re_[A-Za-z0-9]{24,}")),
    ("age_secret", re.compile(r"AGE-SECRET-KEY-1[A-Z0-9]{40,}")),
    ("hex_private_key", re.compile(r"0x[0-9a-fA-F]{64}\b")),
    ("twilio_sid", re.compile(r"AC[0-9a-fA-F]{32}\b")),
    ("auth_token_scheme", re.compile(r"(?i)authorization:?\s*token\s+\S{12,}")),
    ("cookie_session", re.compile(r"(?i)cookie:[^\n]*session(?:id)?=\S{12,}")),
    ("query_secret", re.compile(
        r"[?&](?:key|sig|api_key|access_token|auth_token|client_secret|token)"
        r"=[A-Za-z0-9_.\-]{12,}")),
    ("token_user_url", re.compile(
        r"\bhttps?://[A-Za-z0-9_\-]{12,}@")),
    ("bare_mnemonic", re.compile(
        r"(?m)^[ \t]*(?:[-*][ \t]+)?[\"\']?\[?"
        r"(?:(?:\d+[.)][ \t]*)?[a-z]{3,8}"
        r"(?:[ \t]+|,[ \t]*|;[ \t]*|\|[ \t]*|/[ \t]*|"
        r"-[ \t]*|_[ \t]*)){11,23}"
        r"(?:\d+[.)][ \t]*)?[a-z]{3,8}[\"\']?\]?[ \t]*$|"
        r"^(?:[a-z]{3,8}\n){11,23}[a-z]{3,8}$")),
]
ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])[\"']?[A-Za-z0-9_.-]{0,64}?"
    r"(?:api[._-]?key|secret(?![a-z]{1,12}(?![a-z]))|token(?![a-z]{1,12}(?![a-z]))|"
    r"password(?![a-z]{1,12}(?![a-z]))|passwd|passcode|pwd|"
    r"credential|private[._-]?key|signing[_-]?key|authorization|bearer|security[_-]?answer|auth(?![a-z]{1,12}(?![a-z]))|"
    r"access[_-]?key|mnemonic|(?:mongo(?:db)?|database|db|redis|postgres(?:ql)?|mysql|amqp|connection)[_-]?(?:uri|url|dsn)|dsn|accountkey|"
    r"connection[_-]?string|db[_-]?pass|watchword|countersign|"
    r"magic[_-]?word|open[_-]?sesame|sesame|entry[_-]?code|"
    r"unlock[_-]?code|shared[_-]?phrase|otp[_-]?seed|psk|"
    r"confirmation[_-]?code|reset[_-]?code|invite[_-]?code|"
    r"code[_-]?word|codeword|dek|kek|asymmetric[_-]?private|"
    r"rsa[_-]?private|ed25519[_-]?seed|bip39|webhook[_-]?signing|"
    r"sharedaccesssignature|sharedaccesskey|bcrypt[_-]?hash|key[_-]?material|"
    r"snmp[_-]?community|community[_-]?string|keystore|[_-]key|(?-i:Key)(?![a-z])|salt|pepper)"
    r"[A-Za-z0-9_-]{0,64}[\"']?\]?[ \t]*"
    r"(?:(?:\:[ \t]*(?:readonly[ \t]+)?[&A-Za-z_(][A-Za-z0-9_<>,.\[\]()& ]*?(?:[ \t]*[|&][ \t]*[&A-Za-z_(][A-Za-z0-9_<>,.\[\]()&]*)*[ \t]*)?(?:=(?!=)|:(?!=)|:=|=>|\+=|\|=|\|\|=|\?\?=|<<-|<-)[ \t]*|"
    r"[ \t]+(?:string|str|String|number|boolean|bool|int|float)[ \t]*=|"
    r":[ \t]*!!\w+)[ \t]*"
    r"(?:[\"'`]([^\"'`\n]{5,})[\"'`]|([^\s,;]{6,}))")
SETTER_RE = re.compile(
    r"(?i)\b(?:set|with)[A-Za-z0-9_-]*"
    r"(?:token|secret|api[_-]?key|password|credential)"
    r"[A-Za-z0-9_-]*\s*\(\s*[\"'`]([^\"'`\n]{5,})[\"'`]")
ENV_SPACE_RE = re.compile(
    r"(?im)^\s*(?:ENV|ARG)\s+[A-Za-z0-9_-]*"
    r"(?:token|secret|api[_-]?key|password|credential|[_-]key|Key)"
    r"[A-Za-z0-9_-]*\s+(\S{5,})")
PASSPHRASE_RE = re.compile(
    r"(?im)^[^\n]{0,80}?\b(?:password|passphrase|mnemonic)\b[^\n]{0,80}?"
    r"(?:[:=]=?|=>)\s*([A-Za-z]+(?:\s+[A-Za-z]+){2,})\s*$")
TF_DEFAULT_RE = re.compile(
    r"(?is)variable\s+\"[^\"]*(?:token|secret|password|api[_-]?key|key)"
    r"[^\"]*\"\s*\{.{0,2000}?default\s*=\s*\"([^\"]{8,})\"")
XML_RE = re.compile(
    r"(?i)<[A-Za-z0-9_-]*(?:secret|token|password|api[_-]?key|credential|Key)"
    r"[A-Za-z0-9_-]*>\s*([^<\s]{5,})\s*<")
# Exact known local fixture values only. A placeholder word inside a
# value never whitelists it, and test files get no blanket pass.
ALLOW_VALUES = {
    "test-token-not-real", "test-token-not-real-123", "judge-demo-token",
    "http-test-token-123456", "test-token", "your-token-here-123456",
    "your-token-here", "changeme", "placeholder", "redacted", "<redacted>",
    "your_api_key", "your-api-key", "example", "sample", "dummy",
    "not-a-real-secret", "insert-token-here", "fake", "todo",
    "********", "00000000", "example.com", "dummy-token",
    "sample-token", "fake-token", "test1234",
}


_PLACEHOLDER_TOKENS = {
    "example", "dummy", "sample", "fake", "placeholder", "todo",
    "changeme", "insert", "replace", "your", "xxx", "xxxx", "redacted",
    "none", "null", "undefined", "testing", "here",
    "inserted", "replaceme", "required",
}


@functools.lru_cache(maxsize=8192)
def _is_placeholder(value):
    """Placeholder by shape, not exact allowlist: example, dummy,
    sample, fake, test, todo, insert, your, xxx, stars, zeros and
    angle or bracket wrapped values, as whole tokens. A live value
    that merely contains those letters inside a token (latest...)
    is not a placeholder."""
    if value is None:
        return True
    v = str(value).strip().strip("\"'`").strip().rstrip("),;]")
    if not v:
        return True
    low = v.lower()
    if low in ALLOW_VALUES:
        return True
    if re.fullmatch(r"[x\*0\-_. ]{3,}", low) and \
            len(set(low) - set("-_. ")) <= 1:
        return True
    if re.fullmatch(r"[x\*\.\u2022]{2,}[- ]?\d{2,4}", low):
        return True
    if (v.startswith("<") and v.endswith(">")) or \
            (v.startswith("[") and v.endswith("]")):
        return True
    if re.fullmatch(r"(?i)(?:test|example|sample|dummy|fake|demo|todo|"
                    r"changeme|placeholder|redacted|none|null|undefined|"
                    r"insert|replace|your)[-_ ]?\d*", v):
        return True
    toks = [t for t in re.split(r"[^a-z0-9]+", low) if t]
    if len(toks) == 1 and re.search(r"[A-Z]", v):
        toks = [t.lower() for t in
                re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|\d+", v)]
    strong = _PLACEHOLDER_TOKENS - {"here"}
    if any(t in strong for t in toks):
        return True
    if "here" in toks and len(toks) <= 4:
        return True
    # Reversed-layer scan must not turn a placeholder into a
    # live value: changeme reversed is still a placeholder.
    rev = low[::-1]
    if rev in ALLOW_VALUES:
        return True
    rev_toks = [t for t in re.split(r"[^a-z0-9]+", rev) if t]
    if any(t in strong for t in rev_toks):
        return True
    return False


def load_patterns(dirpath, base):
    """Patterns from one .gitignore, scoped to base ('' for root)."""
    path = os.path.join(dirpath, ".gitignore")
    patterns, findings = [], []
    if os.path.isdir(path) and not os.path.islink(path):
        findings.append({"path": redact((base + "/.gitignore").lstrip("/")),
                         "kind": "gitignore_is_directory"})
        return patterns, findings
    if os.path.isfile(path) and not os.path.islink(path):
        try:
            with open(path, encoding="utf-8-sig", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            findings.append({"path": redact((base + "/.gitignore").lstrip("/")),
                             "kind": "unreadable"})
            return patterns, findings
        patterns = _parse_ignore_lines(lines, base)
    return patterns, findings


def _parse_ignore_lines(lines, base):
    patterns = []
    for raw in lines:
        line = raw.rstrip()
        if not line.strip():
            continue
        if line.startswith("#"):
            continue
        neg = False
        if line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]
        elif line.startswith("!"):
            neg = True
            line = line[1:]
        line = line.rstrip()
        if not line.startswith(" "):
            line = line.strip()
        if raw.rstrip("\n").endswith("\\ "):
            line = line + " "
        if line:
            patterns.append((neg, line, base))
    return patterns


@functools.lru_cache(maxsize=4096)
def _pat_regex(pat):
    """Gitignore glob to regex: * and ? never cross a slash."""
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if c == "\\" and i + 1 < len(pat):
            out.append(re.escape(pat[i + 1]))
            i += 2
        elif c == "*":
            if pat[i:i + 2] == "**":
                before_ok = i == 0 or pat[i - 1] == "/"
                after = pat[i + 2:i + 3]
                if before_ok and after == "/":
                    out.append(r"(?:.*/)?")
                    i += 3
                elif before_ok and after == "":
                    out.append(r".*")
                    i += 2
                else:
                    out.append(r"[^/]*")
                    i += 2
            else:
                out.append(r"[^/]*")
                i += 1
        elif c == "?":
            out.append(r"[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < len(pat) and pat[j] in "!^":
                j += 1
            if j < len(pat) and pat[j] == "]":
                j += 1
            while j < len(pat):
                if pat[j:j + 2] == "[:":
                    end = pat.find(":]", j + 2)
                    if end != -1:
                        j = end + 2
                        continue
                if pat[j] == "\\":
                    j += 2
                    continue
                if pat[j] == "]":
                    break
                j += 1
            if j >= len(pat):
                out.append(re.escape(c))
                i += 1
            else:
                stuff = pat[i + 1:j]
                neg = stuff.startswith(("!", "^"))
                if neg:
                    stuff = stuff[1:]
                posix_map = {"alpha": "A-Za-z", "digit": "0-9",
                             "alnum": "A-Za-z0-9", "space": " \\t",
                             "upper": "A-Z", "lower": "a-z",
                             "xdigit": "A-Fa-f0-9",
                             "punct": "!-/:-@\\[-`{-~",
                             "blank": " \\t", "cntrl": "\\x00-\\x1f\\x7f",
                             "graph": "!-~", "print": " -~"}
                # tokenise: posix class, escaped char, or plain char
                toks, k = [], 0
                while k < len(stuff):
                    if stuff[k:k + 2] == "[:":
                        end = stuff.find(":]", k + 2)
                        if end != -1 and stuff[k + 2:end] in posix_map:
                            toks.append(("posix", posix_map[stuff[k + 2:end]]))
                            k = end + 2
                            continue
                    if stuff[k] == "\\" and k + 1 < len(stuff):
                        toks.append(("esc", stuff[k + 1]))
                        k += 2
                    else:
                        toks.append(("char", stuff[k]))
                        k += 1
                body, k = [], 0
                while k < len(toks):
                    if (k + 2 < len(toks) and toks[k][0] == "char"
                            and toks[k + 1] == ("char", "-")
                            and toks[k + 2][0] == "char"):
                        lo, hi = toks[k][1], toks[k + 2][1]
                        if ord(lo) <= ord(hi):
                            body.append(re.escape(lo) + "-" + re.escape(hi))
                        else:
                            # git: reversed range matches only the
                            # first endpoint
                            body.append(re.escape(lo))
                        k += 3
                    elif toks[k][0] == "posix":
                        body.append(toks[k][1])
                        k += 1
                    else:
                        body.append(re.escape(toks[k][1]))
                        k += 1
                out.append("[" + ("^" if neg else "") + "".join(body) + "]")
                i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def _match_one(pattern, rel, is_dir):
    pat = pattern
    dir_only = pat.endswith("/")
    if dir_only:
        pat = pat[:-1]
    anchored = pat.startswith("/") or "/" in pat.strip("/")
    pat = pat.lstrip("/")
    parts = rel.split("/")
    if dir_only:
        for i in range(1, len(parts) + (1 if is_dir else 0)):
            cand = "/".join(parts[:i])
            if anchored:
                if _pat_regex(pat).match(cand):
                    return True
            elif _pat_regex(pat).match(parts[i - 1]):
                return True
        return False
    if anchored:
        rx = _pat_regex(pat)
        if rx.match(rel):
            return True
        # a matched parent directory excludes everything under it
        for i in range(1, len(parts)):
            if rx.match("/".join(parts[:i])):
                return True
        return False
    rx = _pat_regex(pat)
    return any(rx.match(part) for part in parts)


_IGNORED_CACHE = {}


def _ignored_index(patterns):
    literal = {}
    buckets = {}
    general = []
    for idx, (neg, pat, base) in enumerate(patterns):
        core = pat.rstrip("/")
        if not base and not pat.endswith("/") and "/" not in core \
                and not any(c in core for c in "*?[\\"):
            literal[core] = (idx, neg)
            continue
        token = None
        for m in re.finditer(r"[A-Za-z0-9]{2,}", pat):
            before = pat[m.start() - 1] if m.start() else ""
            after = pat[m.end()] if m.end() < len(pat) else ""
            if before in ("", "/", ".", "-", "_") and \
                    after in ("", "/", ".", "-", "_"):
                if token is None or len(m.group(0)) > len(token):
                    token = m.group(0)
        entry = (idx, neg, pat, base)
        if token:
            buckets.setdefault(token, []).append(entry)
        else:
            general.append(entry)
    return literal, buckets, general


def is_ignored(patterns, rel, is_dir):
    """Last matching pattern wins. Patterns are indexed by a
    boundary delimited literal token they must contain, so a file
    only tests patterns sharing one of its own tokens instead of
    every pattern. The cache is keyed by list identity and verified
    against a snapshot, so in place mutation is honoured and the
    pattern tuple is never rebuilt per file."""
    cached = _IGNORED_CACHE.get(id(patterns))
    if cached is not None and cached[0] == patterns:
        literal, buckets, general = cached[1]
    else:
        index = _ignored_index(patterns)
        if len(_IGNORED_CACHE) > 64:
            _IGNORED_CACHE.clear()
        _IGNORED_CACHE[id(patterns)] = (list(patterns), index, patterns)
        literal, buckets, general = index
    best_idx, ignored = -1, False
    parts = rel.split("/")
    for part in parts:
        hit = literal.get(part)
        if hit and hit[0] > best_idx:
            best_idx, ignored = hit[0], not hit[1]
    candidates = list(general)
    seen_idx = set()
    for token in re.split(r"[^A-Za-z0-9]+", rel):
        if len(token) < 2:
            continue
        for entry in buckets.get(token, ()):
            if entry[0] not in seen_idx:
                seen_idx.add(entry[0])
                candidates.append(entry)
    for idx, neg, pat, base in candidates:
        if idx < best_idx:
            continue
        if base:
            if rel == base or not rel.startswith(base + "/"):
                continue
            scoped = rel[len(base) + 1:]
        else:
            scoped = rel
        if _match_one(pat, scoped, is_dir) and idx > best_idx:
            best_idx, ignored = idx, not neg
    return ignored


def _base64_blob(text):
    for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", text):
        blob = m.group(0)
        before = text[max(0, m.start() - 80):m.start()].lower()
        if re.search(r"data:[a-z0-9.+-]+/[a-z0-9.+-]+"
                     r"(?:;[a-z0-9=._-]+)*;base64,$", before):
            continue
        if re.search(r"integrity[\"']?\s*[:=]?\s*[\"']?sha(?:256|384|512)-$",
                     before):
            continue
        if ("+" in blob or "/" in blob) and any(c.isdigit() for c in blob) \
                and any(c.islower() for c in blob) \
                and any(c.isupper() for c in blob):
            try:
                raw = base64.b64decode(blob + "=" * (-len(blob) % 4))
            except Exception:
                raw = b""
            dec = raw.decode("utf-8", "ignore")
            if dec and sum(c.isprintable() or c in "\r\n\t"
                           for c in dec) / len(dec) > 0.95 and \
                    any(w in dec.lower() for w in (
                        "label", "hint", "length", "count",
                        "title", "descriptor")) and \
                    not _secret_name_hit(dec):
                continue
            for opener in (gzip.decompress, zlib.decompress):
                try:
                    inner = opener(raw).decode("utf-8")
                except Exception:
                    continue
                if inner and sum(c.isprintable() or c in "\r\n\t" for c in inner) / len(inner) > 0.95 and not scan_text(inner, 1):
                    break
            else:
                return True
            continue
    return False



_PATTERN_NEEDLES = {
    "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    "github_pat": ("github_pat_",), "openai_key": ("sk-",),
    "stripe_key": ("sk_live", "sk_test", "rk_live", "rk_test"),
    "slack_token": ("xox",), "aws_key": ("akia","asia","abia","acca","agpa","aida","aipa","anpa","anva","aroa","asca"),
    "jwt": ("eyj",), "google_key": ("aiza",),
    "gitlab_token": ("glpat-",), "npm_token": ("npm_",),
    "sendgrid_key": ("sg.",), "shopify_token": ("shp",),
    "private_key": ("-----begin",), "bearer": ("bearer",),
    "basic_auth": ("basic",), "credential_url": ("://",),
    "digitalocean_token": ("dop_v1_",), "linear_key": ("lin_api_",),
    "hf_token": ("hf_",), "groq_key": ("gsk_",),
    "replicate_token": ("r8_",), "supabase_token": ("sbp_",),
    "aws_temp_key": ("asia",), "xai_key": ("xai-",),
    "perplexity_key": ("pplx-",), "age_secret": ("age-secret",),
    "hex_private_key": ("0x",), "auth_token_scheme": ("authorization",),
    "cookie_session": ("cookie:",), "query_secret": ("?", "&"),
    "token_user_url": ("://",),
    "twilio_key": ("sk",), "telegram_token": (":",),
    "discord_token": (".",), "resend_key": ("re_",),
    "google_oauth": ("ya29.",), "mailgun_key": ("key-",),
    "twilio_sid": ("ac",), "basic_auth": ("basic",),
    "pypi_token": ("pypi-",), "openvpn_static_key": ("openvpn static",),
}

# Needles checked case sensitively against the original text,
# because their patterns are case sensitive. Checking them in
# the lowercased text made ordinary prose pay for regex scans
# that could never match, such as AC or SK inside words.
_PATTERN_NEEDLES_CS = {
    "github_token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    "github_pat": ("github_pat_",), "openai_key": ("sk-",),
    "stripe_key": ("sk_live", "sk_test", "rk_live", "rk_test"),
    "twilio_key": ("SK",), "slack_token": ("xox",),
    "aws_key": ("AKIA", "ASIA", "ABIA", "ACCA", "AGPA", "AIDA",
                "AIPA", "ANPA", "ANVA", "AROA", "ASCA"),
    "jwt": ("eyJ",), "google_key": ("AIza",),
    "gitlab_token": ("glpat-",), "npm_token": ("npm_",),
    "pypi_token": ("pypi-",), "sendgrid_key": ("SG.",),
    "shopify_token": ("shp",), "private_key": ("-----BEGIN",),
    "digitalocean_token": ("dop_v1_",),
    "linear_key": ("lin_api_",), "hf_token": ("hf_",),
    "groq_key": ("gsk_",), "replicate_token": ("r8_",),
    "supabase_token": ("sbp_",), "aws_temp_key": ("ASIA",),
    "xai_key": ("xai-",), "perplexity_key": ("pplx-",),
    "resend_key": ("re_",), "age_secret": ("AGE-SECRET",),
    "hex_private_key": ("0x",), "twilio_sid": ("AC",),
}


def _doc_host(host):
    host = (host or "").lower().strip("[]").split(":")[0]
    return host in ("localhost", "127.0.0.1", "::1", "example.com",
                    "example.org", "example.net", "example") or \
        host.endswith((".example", ".example.com", ".example.org",
                       ".example.net", ".test", ".invalid", ".localhost"))


def _pattern_hits(text):
    """Secret shape patterns with literal prefilter and placeholder
    or documentation host filtering. Host matters: a weak password
    on a real host fails, doc credentials on example or localhost
    pass."""
    hits = []
    lower = text.lower()
    for name, rx in SECRET_PATTERNS:
        if name == "bare_mnemonic":
            continue
        cs_needles = _PATTERN_NEEDLES_CS.get(name)
        if cs_needles is not None:
            if not any(n in text for n in cs_needles):
                continue
        else:
            needles = _PATTERN_NEEDLES.get(name)
            if needles and not any(n in lower for n in needles):
                continue
        if rx.search(text):
            hits.append(name)
    if "aws_key" in hits:
        vals = re.findall(r"\b(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|AROA|ASCA)[0-9A-Z]{16}\b", text)
        if vals and all(v == "AKIAIOSFODNN7EXAMPLE" for v in vals):
            hits.remove("aws_key")
    if "stripe_key" in hits:
        vals = re.findall(r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b", text)
        if vals and all("_test_" in v for v in vals):
            hits.remove("stripe_key")
    if "credential_url" in hits:
        urls = re.findall(
            r"://([^:/@\s]+):([^@\s]{4,})@([^\s/:?#\"',;)\]}]+)", text)
        if urls and all(
                (_is_placeholder(pw) and pw.lower() not in
                 ("secret", "password", "pass", "passwd")) or
                (_doc_host(h) and pw.lower() in
                 ("secret", "password", "pass", "passwd", "admin",
                  "postgres", "redis", "root", "user", "changeme",
                  "example"))
                for _u, pw, h in urls):
            hits.remove("credential_url")
    if "bearer" in hits:
        toks = re.findall(r"(?i)\bbearer\s+([A-Za-z0-9._+/=-]{8,})", text)
        if toks and all(_is_placeholder(t) for t in toks):
            hits.remove("bearer")
    if "basic_auth" in hits:
        toks = re.findall(r"(?i)\bbasic\s+([A-Za-z0-9+/]{8,}={0,2})\b",
                          text)
        def _basic_doc(t):
            try:
                dec = base64.b64decode(
                    t + "=" * (-len(t) % 4)).decode("utf-8", "ignore")
            except Exception:
                return False
            if ":" not in dec:
                return _is_placeholder(dec)
            user, pw = dec.split(":", 1)
            return _is_placeholder(pw) or _is_placeholder(user) or \
                _doc_host(user)
        if toks and all(_basic_doc(t) for t in toks):
            hits.remove("basic_auth")
    if "query_secret" in hits:
        vals = re.findall(
            r"[?&](?:key|sig|api_key|access_token|auth_token|"
            r"client_secret|token)=([A-Za-z0-9_.\-]{8,})", text)
        if vals and all(_is_placeholder(v) for v in vals):
            hits.remove("query_secret")
    # Bare shaped values: Luhn valid card numbers and SSN shape
    for m in (re.finditer(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", text)
              if re.search(r"\d{13,}|\d{4}[ -]\d{4}", text) else []):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and \
                True:
            total = 0
            for i, ch in enumerate(reversed(digits)):
                d = int(ch)
                if i % 2:
                    d = d * 2 - 9 if d * 2 > 9 else d * 2
                total += d
            if total % 10 == 0:
                hits.append("credit_card")
                break
    for m in (re.finditer(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)", text)
              if re.search(r"\d{3}-\d{2}-\d{4}", text) else []):
        area, group, serial = (int(x) for x in m.groups())
        if area not in (0, 666) and area < 900 and group and serial:
            hits.append("ssn")
            break
    if "token_user_url" in hits:
        urls = re.findall(r"\bhttps?://([A-Za-z0-9_\-]{12,})@"
                          r"([^/\s:?#]+)", text)
        if urls and all(_is_placeholder(t) for t, h in urls):
            hits.remove("token_user_url")
    # Bare 64 character hex standing alone is a private key or
    # secret shape. The same value labelled as a checksum,
    # digest, hash, fingerprint, integrity value or etag on
    # its own line, or in a checksums listing line with a file
    # name, is a digest and passes.
    if len(text) >= 64 and any(d in text for d in "0123456789"):
        for m in re.finditer(
                r"(?<![0-9A-Za-z_])[0-9a-fA-F]{64}"
                r"(?![0-9A-Za-z_])", text):
            value = m.group(0)
            if len(set(value.lower())) < 8:
                continue
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_end = text.find("\n", m.end())
            line = text[line_start:
                        line_end if line_end != -1 else len(text)]
            context = line.lower().replace(value.lower(), " ")
            if any(k in context for k in (
                    "sha256", "sha-256", "checksum", "digest",
                    "fingerprint", "integrity", "etag", "hash",
                    "sha512", "sha-512")):
                continue
            # checksums file listing form: hex, spaces, filename
            if re.fullmatch(
                    r"\s*[0-9a-fA-F]{64}\s+\*?[\w./-]+\s*",
                    line):
                continue
            hits.append("bare_hex64")
            break
    return hits


_PROSE_WORDS = {
    "the", "and", "for", "with", "from", "this", "that", "over",
    "under", "near", "into", "onto", "upon", "about", "after",
    "before", "between", "through", "during", "while", "when",
    "where", "which", "there", "their", "they", "them", "then",
    "than", "but", "not", "are", "was", "were", "has", "have",
    "had", "will", "would", "could", "should", "very", "just",
    "more", "most", "some", "each", "other", "our", "your", "his",
    "her", "its", "went", "came", "saw", "got", "get", "put",
    "morning", "evening", "today", "yesterday", "because", "again",
}


def _mnemonic_word(word):
    return bool(re.fullmatch(r"[a-z]{3,8}", word))


_MNEMONIC_MARKERS = [re.compile(pat) for pat in (
    r"^(?:[-*+\u2022\u00b7>]\s*)?\[[ xX]\]\s*",
    r"^(?:->|=>|>)\s*",
    r"^[-*+\u2022\u00b7>]\s+",
    r"^#\s*\d+\s*[.):\-]?\s+",
    r"^[\[({]\s*\d+\s*[\])}]\s*",
    r"^\d+\s*[.):\-]\s*",
    r"^\d+\t\s*",
    r"^\d+\s+",
    r"(?i)^(?:x{0,2}(?:ix|iv|v?i{0,3}))\s*[.):\-]\s+",
    r"(?i)^[\"']?w(?:ord)?_?\d*[\"']?\s*[:=]\s*",
)]


def _mnemonic_hit(text):
    """Mnemonic phrase in structured or bare form. Structured forms
    (numbered, bullet, checklist, arrow, hash, roman, tab, bracket,
    colon, dash, parenthesised, quoted, JSON, YAML) fail on word
    shape alone. Bare inline words must not read as ordinary prose:
    sentence punctuation or several prose function words pass.
    Lines are classified once and cached within the call, so
    repeated ordinary text costs one classification per distinct
    line, and a bare sentence line skips tokenisation entirely
    because the sentence rule already passes it."""
    if len(text) < 47:
        return False
    # JSON object w1..w12 and similar sequential keys
    if '"w' in text or "'w" in text:
        vals = re.findall(
            r"""["']w(?:ord)?_?\d+["']\s*:\s*["']([a-z]{3,8})["']""",
            text)
        if len(vals) >= 12:
            return True

    def classify(line):
        if len(line) > 320:
            return "reset"
        # tight underscore or dash joined phrase, bare, quoted or
        # assigned; slash excluded so URL and path slugs pass
        if line.count("_") + line.count("-") >= 11 and re.search(
                r"(?<![a-z0-9_/-])[a-z]{3,8}"
                r"(?:[_-][a-z]{3,8}){11,23}(?![a-z0-9_/-])", line):
            return "hit"
        if ("=" in line or "_" in line) and not re.match(
                r"(?i)[\"']?w(?:ord)?_?\d*\s*[:=]", line):
            return "reset"
        # inline separated sequence on one line: the line must
        # consist of the words and their separators only, so code
        # lines and sentences inside strings never count
        inner = line
        if inner[0].isdigit() or inner[0] in "-*\u2022\u00b7>#":
            inner = re.sub(
                r"^(?:\d+[.)]\s*|[-*\u2022\u00b7>]\s+|#\s*)",
                "", inner)
        if len(inner) >= 2 and inner[0] in "([{" and \
                inner[-1] in ")]}":
            inner = inner[1:-1].strip()
        structured = inner != line or '"' in line or \
            "'" in line or any(c in inner for c in ",;|/+")
        sentence = line[0].isupper() or \
            line.endswith((".", "!", "?"))
        if len(inner) >= 47 and (structured or not sentence):
            tokens = [t.strip().strip("\"'`") for t in
                      re.split(r"[,;|/+\s]+", inner) if t.strip()] \
                if inner.count(" ") + inner.count(",") + \
                inner.count(";") + inner.count("|") + \
                inner.count("/") + inner.count("+") + \
                inner.count("\t") >= 11 else []
            tokens = [t for t in tokens
                      if not (t.rstrip(".)").isdigit())]
            if 12 <= len(tokens) <= 24 and all(
                    3 <= len(t) <= 8 and t.isascii() and
                    t.isalpha() and t.islower() for t in tokens):
                prose = sum(1 for w in tokens
                            if w in _PROSE_WORDS)
                if structured or (prose < 2 and not sentence):
                    return "hit"
        # one word per line, with any marker shape
        if len(line) > 32:
            return "reset"
        if "_" in line and not re.match(
                r"(?i)[\"']?w(?:ord)?_\d+\s*[:=]", line):
            return "reset"
        if "=" in line and not re.match(
                r"(?i)[\"']?w(?:ord)?_?\d*\s*=", line):
            return "reset"
        if any(c.isdigit() for c in line) and not re.match(
                r"(?:#\s*\d+|[\[({]\s*\d+|\d+\s*[.):\-\t ]|"
                r"[wW](?:ord)?_?\d+\s*[:=])", line):
            return "reset"
        cand = line
        for marker in _MNEMONIC_MARKERS:
            cand = marker.sub("", cand)
        cand = cand.strip().rstrip(",;")
        cand = re.sub(r"\s*(?:->|=>)$", "", cand)
        if len(cand) >= 2 and cand[0] in "([{" + chr(34) + \
                chr(39) + "`" and \
                cand[-1] in ")]}`" + chr(34) + chr(39):
            cand = cand[1:-1].strip()
        cand = cand.rstrip(":").strip().strip("\"'`")
        if 3 <= len(cand) <= 8 and cand.isascii() and \
                cand.isalpha() and cand.islower():
            return "word"
        return "reset"

    run = 0
    cache = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        kind = cache.get(line)
        if kind is None:
            kind = classify(line)
            if len(cache) < 20000:
                cache[line] = kind
        if kind == "hit":
            return True
        if kind == "word":
            run += 1
            if run >= 12:
                return True
        else:
            run = 0
    return False


def _assign_text(text):
    """For large text, keep only lines that can carry an assignment
    plus two following lines (multiline defaults), and drop safe
    count and environ reference lines wholesale. This keeps the
    assignment regex off token_count and environ dense files."""
    if len(text) < 20000:
        return text
    lines = text.splitlines()
    keep = [False] * len(lines)
    kw = ("token", "secret", "password", "passwd", "passcode", "pwd",
          "credential", "api", "auth", "key", "mnemonic", "dsn",
          "salt", "pepper", "database", "accountkey", "sharedaccess",
          "bearer", "authorization", "mongo", "security",
          "db_url", "db_uri", "redis", "postgres", "mysql",
          "connection")
    kw_re = re.compile("|".join(kw))
    safe_line = re.compile(
        r"(?i)^\s*[\w.\-]+\s*[:=]\s*(?:os\.environ\.get|"
        r"os\.getenv|getenv|environ\.get)\(\s*[\"'][A-Z0-9_]+"
        r"[\"']\s*\)\s*$|^\s*[\w.\-]+\s*[:=]\s*"
        r"(?:process\.env|import\.meta\.env|os\.environ)"
        r"(?:\.[A-Za-z0-9_]+|\[[^]]*\])\s*$|"
        r"^\s*[\w.\-]*count\s*[:=]\s*\d+\s*$")
    # Per distinct line decision, cached: repeated ordinary
    # lines cost one dict lookup, and lines without an
    # assignment separator never pay for lowercasing or the
    # keyword regex.
    decision_cache = {}
    for i, line in enumerate(lines):
        decision = decision_cache.get(line)
        if decision is None:
            decision = False
            if "=" in line or ":" in line or "<-" in line:
                low = line.lower()
                if kw_re.search(low):
                    decision = True
                    if "count" in low and "=" in line:
                        name_part, _, val_part = \
                            low.partition("=")
                        if name_part.strip().endswith("count") \
                                and val_part.strip().isdigit():
                            decision = False
                    if decision and ("environ" in low or
                                     "getenv" in low or
                                     "process.env" in low) and \
                            safe_line.match(line):
                        decision = False
            if len(decision_cache) < 20000:
                decision_cache[line] = decision
        if decision:
            for j in range(i, min(len(lines), i + 3)):
                keep[j] = True
    out = "\n".join(line for line, k in zip(lines, keep) if k)
    # a single very long line: windows around keyword occurrences
    if len(out) > 200000 and "\n" not in out.strip():
        low = out.lower()
        spans = []
        for k in kw:
            start = 0
            while True:
                idx = low.find(k, start)
                if idx == -1 or len(spans) > 4000:
                    break
                spans.append((max(0, idx - 120), idx + 400))
                start = idx + len(k)
        spans.sort()
        merged = []
        for a, b in spans:
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))
        out = "\n".join(out[a:b] for a, b in merged[:2000])
    return out


_DECODED_KEYWORDS = (
    "token", "secret", "password", "passwd", "api_key", "apikey",
    "api-key", "credential", "mnemonic", "ghp_", "github_pat_",
    "sk-", "akia", "asia", "eyj", "bearer", "private key",
    "authorization", "xox", "glpat-", "npm_", "hf_", "akia",
    "pin", "pan", "swift", "bic", "iban", "cvv", "cvc",
    "ssn", "otp", "nbr", "cc", "card", "account", "routing",
    "passport", "nip", "tfiws", "nabi", "rebmun",
    "mongo", "security", "answer", "pypi-",
)


# Secret-bearing identifier names, judged by whole name tokens.
_SECRET_TOKENS = {"pin", "pan", "swift", "bic", "iban", "cvv",
                  "cvc", "ssn", "otp", "nbr", "pw", "mnemonic",
                  "psk", "dek", "kek", "sesame", "watchword",
                  "countersign", "codeword", "bip39"}
_SECRET_TAILS = {"code", "number", "num", "nbr", "no", "id",
                 "value", "digits", "key", "backup", "num", "hash",
                 "bic", "phrase", "seed", "signing", "string",
                 "word", "sesame", "private"}
_SECRET_HEADS = {"cc", "card", "account", "routing", "sort",
                 "tax", "national", "passport", "drivers",
                 "driver", "expiry", "exp", "expiration", "bank", "swift",
                 "credit", "debit", "signing", "vault", "seed",
                 "recovery", "security", "access", "pass",
                 "verification", "auth", "secret", "atm", "acct",
                 "one", "two", "authenticator", "totp", "mfa",
                 "login", "session", "cookie", "private", "wallet",
                 "aba", "transit", "cardholder", "driving",
                 "licence", "license", "valid", "backup",
                 "entry", "unlock", "shared", "confirmation",
                 "reset", "invite", "code", "webhook", "rsa",
                 "asymmetric", "magic", "open", "connection",
                 "db", "api", "private", "signing"}
_SECRET_PHRASE_TAILS = {"num", "number", "no", "nbr", "code",
                        "id", "license", "date", "account",
                        "expiry", "phrase", "card", "key",
                        "digits", "value", "hash", "bic", "word",
                        "exp", "month", "year", "acct", "time",
                        "factor", "cookie", "seed", "words",
                        "insurance", "thru", "license", "licence",
                        "pin", "string", "sesame", "signing",
                        "private", "pass", "key"}
_SECRET_BENIGN_DESCRIPTORS = {
    "label", "hint", "length", "count", "title", "name", "type",
    "country", "enabled", "disabled", "board", "masked", "holder",
    "last", "four", "format", "field", "header", "prompt",
    "question", "size", "recipe", "fox", "delivery", "days",
    "pen", "color", "lane", "wire", "tree", "items", "of",
    "notes", "suit", "box", "bird", "fried", "table",
    "policy", "provider", "method", "algorithm", "time",
    "guide", "flow", "manager", "handler", "service",
    "level", "pool", "layout", "kong", "team", "day", "santa",
    "bond", "bonds", "url", "endpoint", "scheme", "seconds",
    "second", "minutes", "minute", "hours", "hour", "ttl",
    "duration", "interval", "days", "limit", "limits",
    "maximum", "minimum", "budget", "quota",
}


@functools.lru_cache(maxsize=8192)
def _name_tokens_cached(name):
    toks = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        if part:
            toks.extend(t.lower() for t in re.findall(
                r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+",
                part))
    return tuple(toks)


def _name_tokens(name):
    return list(_name_tokens_cached(name))


_FUSED_ENDINGS = frozenset(
    [h + t for h in _SECRET_HEADS for t in _SECRET_PHRASE_TAILS
     if t != "date" or h in ("exp", "expiry", "expiration")] +
    [h + t for h in _SECRET_TOKENS for t in _SECRET_TAILS] +
    ["expiry", "expiration", "passcode", "password",
     "atmpin", "onetimecode", "twofactorcode",
     "authenticatorcode", "totpcode", "mfacode", "logincode",
     "sessioncookie", "cookievalue", "privateseed",
     "walletseed", "walletphrase", "seedwords",
     "recoverywords", "backupphrase", "abanumber",
     "transitnumber", "cardholdernumber", "drivinglicense",
     "drivinglicence", "licencenumber", "licensenumber",
     "validthru", "cardvalidthru",
     "nationalinsurancenumber"])
_FUSED_MAX = max(len(e) for e in _FUSED_ENDINGS)


def _fused_secret_name(tok):
    """Fused lowercase compounds: mypincode, accountnumber,
    ccnumber, routingnumber. Benign fused words stay benign
    because the tail must be a secret tail, so pincushion,
    pinboard, pinstripe, pancake and bicycle never match."""
    base = tok
    for _ in range(5):
        if base in _FUSED_ENDINGS or base in _SECRET_TOKENS:
            return True
        stripped = re.sub(r"(?:v\d+|backup|\d+|v)$", "", base)
        if stripped == base or len(stripped) < 2:
            break
        base = stripped
    if base in _FUSED_ENDINGS or base in _SECRET_TOKENS:
        return True
    for size in range(min(len(base), _FUSED_MAX), 4, -1):
        if base[-size:] in _FUSED_ENDINGS and \
                len(base) <= size + 10:
            return True
    return False


@functools.lru_cache(maxsize=8192)
def _is_secret_name(name):
    toks = _name_tokens(name)
    cleaned = []
    for i, tok in enumerate(toks):
        if tok.isdigit():
            continue
        if tok in ('v', 'ver', 'version') and i + 1 < len(toks) and toks[i + 1].isdigit():
            continue
        cleaned.append(tok)
    toks = cleaned
    if not toks:
        return False
    if len(toks) > 1 and (toks[-1] in _SECRET_BENIGN_DESCRIPTORS
                          or toks[-1][::-1] in
                          _SECRET_BENIGN_DESCRIPTORS):
        # A connection uri or url name is itself the secret
        # bearing name; a descriptor after it still labels it.
        if not (toks[-1] in ("url", "uri") and toks[-2] in (
                "mongo", "mongodb", "database", "db", "redis",
                "connection", "postgres", "postgresql", "mysql",
                "amqp")):
            return False
    if toks in (["public", "key"], ["publishable", "key"]):
        return False
    if "publishable" in toks and "key" in toks:
        return False
    if any(t in ("token", "tokens") for t in toks) and any(
            t in ("max", "min", "limit", "limits", "maximum",
                  "minimum", "budget", "quota", "cap", "count",
                  "length", "size") for t in toks) and not any(
            t in ("secret", "password", "credential", "auth",
                  "access", "bearer") for t in toks):
        return False
    if len(toks) >= 2 and toks[-1] == "pass" and toks[-2] in (
            "smtp", "mail", "email", "db", "database", "ftp",
            "ssh", "auth", "login", "admin", "app", "api",
            "user", "account", "server", "proxy", "wifi",
            "wireless", "network"):
        return True
    # Database and cache key compounds name a column or a cache
    # slot, not a credential: primary_key, foreign_key,
    # sort_key, cache_key, partition_key. A strong secret token
    # elsewhere in the name still wins.
    if len(toks) >= 2 and toks[-1] == "key" and toks[-2] in (
            "primary", "foreign", "sort", "cache", "partition",
            "row", "shard", "index", "lookup", "grouping",
            "cluster", "composite", "natural", "surrogate",
            "candidate", "alternate", "unique") and not any(
            t in ("token", "secret", "password", "passwd",
                  "credential", "api", "auth", "private",
                  "signing", "access", "bearer", "authorization")
            for t in toks[:-2]):
        return False
    # Token or session expiry is a lifetime, not a credential.
    # Card expiry stays secret through the head phrase rule.
    if toks[-1] in ("expiry", "expiration") and any(
            t in ("token", "password", "secret", "session",
                  "cookie", "auth") for t in toks) and not any(
            t in ("card", "cc", "credit", "debit") for t in toks):
        return False
    pairs = set(zip(toks, toks[1:]))
    if pairs & {("api", "key"), ("private", "key"),
                ("connection", "string"), ("db", "pass"),
                ("magic", "word"), ("open", "sesame"),
                ("shared", "phrase"), ("entry", "code"),
                ("unlock", "code"), ("confirmation", "code"),
                ("reset", "code"), ("invite", "code"),
                ("code", "word"), ("rsa", "private"),
                ("asymmetric", "private"),
                ("webhook", "signing"), ("otp", "seed"),
                ("bcrypt", "hash"), ("key", "material"),
                ("snmp", "community"), ("community", "string"),
                ("security", "answer"), ("recovery", "answer"),
                ("mongo", "uri"), ("mongo", "url"),
                ("mongodb", "uri"), ("mongodb", "url"),
                ("database", "uri"), ("database", "url"),
                ("db", "uri"), ("db", "url"),
                ("redis", "url"), ("redis", "uri"),
                ("connection", "uri"), ("connection", "url")}:
        return True
    if any(t in ("token", "secret", "password", "passwd",
                 "passcode", "pwd", "credential", "mnemonic",
                 "keystore", "bcrypt", "bearer", "authorization",
                 "watchword", "countersign", "codeword",
                 "sesame", "psk", "dek", "kek", "bip39")
           for t in toks):
        return True
    if "ed25519" in "".join(toks) and "seed" in toks:
        return True
    if len(toks) == 1:
        if len(toks[0]) >= 30 and toks[0].startswith(
                ("token", "secret", "password", "credential")):
            return True
        if toks[0] in ("bearer", "authorization", "mongouri",
                       "mongourl", "mongodburi", "mongodburl",
                       "databaseuri", "databaseurl", "dburi",
                       "dburl", "securityanswer"):
            return True
        return toks[0] in _SECRET_TOKENS or toks[0] in (
            "expiry", "expiration", "acct") or \
            _fused_secret_name(toks[0])
    for i in range(len(toks) - 2):
        if toks[i] in ("one", "two") and toks[i + 1] in (
                "time", "factor") and toks[i + 2] == "code":
            return True
    # Head phrase anywhere, prefixed or suffixed:
    # my_account_number, account_number_backup, ccNumber,
    # credit_card. A descriptor right after the phrase makes
    # it a label: account_number_label, credit_card_label.
    for i in range(len(toks) - 1):
        if toks[i] in _SECRET_HEADS and \
                toks[i + 1] in _SECRET_PHRASE_TAILS:
            if toks[i + 1] == "date" and toks[i] not in ("exp", "expiry", "expiration"):
                continue
            if toks[i] in ("one", "two"):
                continue
            if toks[i + 1] in ("month", "year") and toks[i] not in (
                    "exp", "expiry", "expiration"):
                continue
            if toks[i + 1] == "word" and toks[i] != "pass":
                continue
            if toks[i + 1] == "exp" and toks[i] != "card":
                continue
            if toks[i + 1] == "acct" and toks[i] != "bank":
                continue
            after = toks[i + 2] if i + 2 < len(toks) else None
            if after is None or after not in _SECRET_BENIGN_DESCRIPTORS:
                return True
    if toks[-1] in _SECRET_TOKENS:
        return True
    for i, tok in enumerate(toks):
        if tok in _SECRET_TOKENS and toks[i + 1:] and all(
                t in _SECRET_TAILS for t in toks[i + 1:]):
            return True
    return any(_fused_secret_name(t) for t in toks
               if len(t) >= 7)


def _code_like_value(value):
    v = (value or "").strip().strip("\"'`").strip().rstrip("),;]")
    if len(v) < 3 or _is_placeholder(v):
        return False
    if v.lower() in ("true", "false", "null", "none",
                     "undefined"):
        return False
    if " " in v:
        return bool(re.fullmatch(
                        r"(?i)(?:jan|feb|mar|apr|may|jun|jul|aug|"
                        r"sep|oct|nov|dec)[a-z]* \d{4}", v) or
                    re.fullmatch(r"\d{1,2} ?/ ?\d{2,4}", v) or
                    re.fullmatch(r"\d[\d ]{5,}\d", v) or
                    re.fullmatch(
                        r"[A-Za-z]{2}\d{2}(?: [A-Za-z0-9]{4}){2,}"
                        r"(?: [A-Za-z0-9]{1,4})?", v) or
                    re.fullmatch(
                        r"[A-Za-z0-9]{4}(?: [A-Za-z0-9]{4}){2,}", v)
                    or re.fullmatch(
                        r"[A-Za-z]{3,}(?: [A-Za-z]{3,})+", v))
    if len(v) == 3:
        return v.isdigit()
    return bool(re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._/+\-]{3,}", v))


def _high_entropy_value(value):
    """A hardcoded value that looks like a live secret on shape
    alone: long, mixed character classes, high entropy, and not
    a URL, path, uuid, identifier or placeholder. Used where
    the name gives no signal, such as a neutral environ default
    or a decoded secret value standing alone."""
    v = (value or "").strip().strip("\"'`").strip().rstrip("),;]")
    if len(v) < 14 or " " in v or _is_placeholder(v):
        return False
    if "://" in v or v.startswith(("/", "./", "../", "~")):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
        return False
    if re.fullmatch(r"[0-9a-fA-F]{32,}", v):
        return len(set(v.lower())) >= 8
    classes = (any(c.islower() for c in v) +
               any(c.isupper() for c in v) +
               any(c.isdigit() for c in v) +
               any(not c.isalnum() and c not in "_-" for c in v))
    if classes < 3:
        return False
    if re.fullmatch(r"[a-z][a-z0-9_]*", v):
        return False
    # Colon or slash separated lowercase identifier segments
    # are a cache slot or path name, not a secret.
    if re.fullmatch(r"[a-z0-9_]+(?:[:/][a-z0-9_]+)+", v):
        return False
    # CamelCase words with a year or version suffix read as a
    # name, not a secret: HomepageBanner2026.
    if re.fullmatch(r"(?:[A-Z][a-z]{2,})+(?:\d{2,4})?", v):
        return False
    counts = {}
    for c in v:
        counts[c] = counts.get(c, 0) + 1
    entropy = -sum((n / len(v)) * math.log2(n / len(v))
                   for n in counts.values())
    return entropy >= 3.5 and len(counts) >= 11


_SECRET_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])[\"']?([A-Za-z][A-Za-z0-9_.-]{1,60})"
    r"[\"']?[ \t]*(?:=|:|:=|=>)[ \t]*"
    r"(?:(?:[\[{]\s*|-\s+|[\"']?(?:value|values|data|item|"
    r"items|entry|code|number|text|content|secret)[\"']?\s*:\s*"
    r"|\n[ \t]*(?:-\s+|[\[{]\s*|[\"']?(?:value|values|data|"
    r"item|items|entry|code|number|text|content|secret)[\"']?"
    r"\s*:\s*))){0,6}"
    r"(?:[\"'`]([^\"'`\n]{2,})[\"'`]|(\d[\d ]{2,}\d|\d{2,})|"
    r"([A-Za-z0-9][A-Za-z0-9._/+\-]{3,}))")
_SECRET_SETTER_RE = re.compile(
    r"(?i)\b(?:set|with)(?:_|-)?([A-Za-z][A-Za-z0-9_]{1,40})"
    r"\s*\(\s*[\"'`]([^\"'`\n]{3,})[\"'`]")
_SECRET_XML_RE = re.compile(
    r"<([A-Za-z][A-Za-z0-9_.-]{1,60})>\s*([^<\s]{3,})\s*</\1>")
_SECRET_XML_ATTR_RE = re.compile(
    r"<([A-Za-z][A-Za-z0-9_.-]{1,60})\b[^>]*?\b\w+\s*=\s*"
    r"[\"']([^\"']{3,})[\"']")
_IBAN_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?: [A-Z0-9]{4}){3,}(?: [A-Z0-9]{1,4})?\b"
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")



def _weak_fixture_value(name, value):
    """Documented weak fixture passwords under a password name
    only. The same digits under pin or code names stay secret."""
    toks = _name_tokens(name)
    if not any(t in ("password", "passwd", "passphrase")
               for t in toks):
        return False
    v = str(value).strip().strip("\"'`").lower()
    return v in ("123456", "12345678", "123456789", "password",
                 "password123", "testpassword", "testpassword123",
                 "letmein", "admin123", "changeme123") or \
        bool(re.fullmatch(r"test[_-]?password\d*", v))


def _secret_pair_hit(text):
    """Name and value pair forms, both orders, json and yaml,
    plus list pairs. The name literal itself is judged by the
    token rule, so pin_label pairs stay benign."""
    pats = (
        r"[\"']?name[\"']?\s*[:=]\s*[\"']?([A-Za-z][\w.-]{1,60})"
        r"[\"']?\s*,?\s*\n?\s*-?\s*[\"']?value[\"']?\s*[:=]\s*"
        r"[\"']?([A-Za-z0-9][\w./+\-]{2,})",
        r"[\"']?value[\"']?\s*[:=]\s*[\"']"
        r"([A-Za-z0-9][\w./+\-]{2,})[\"']\s*,?\s*\n?\s*-?\s*"
        r"[\"']?name[\"']?\s*[:=]\s*[\"']?"
        r"([A-Za-z][\w.-]{1,60})[\"']?",
    )
    if "name" not in text or "value" not in text:
        pats = ()
    for idx, pat in enumerate(pats):
        for m in re.finditer(pat, text):
            name, value = (m.group(1), m.group(2)) if idx == 0 \
                else (m.group(2), m.group(1))
            if _is_secret_name(name) and _code_like_value(value):
                return True
    for m in re.finditer(
            r"[\[(]\s*[\"']([A-Za-z][\w.-]{1,60})[\"']\s*,\s*"
            r"[\"']([^\"'\n]{3,})[\"']\s*[\])]", text):
        if _is_secret_name(m.group(1)) and \
                _code_like_value(m.group(2)):
            return True
    return False


def _secret_concat_hit(text):
    """Name built by string concat or join list, with a code
    like value right after it."""
    if '"' not in text and "'" not in text:
        return False
    seq_re = re.compile(
        r"(?:[\"'][^\"'\n]{1,40}[\"']\s*(?:\+|,)\s*){1,6}"
        r"[\"'][^\"'\n]{1,40}[\"']")
    for idx, m in enumerate(seq_re.finditer(text)):
        if idx >= 200:
            break
        lits = re.findall(r"[\"']([^\"'\n]*)[\"']", m.group(0))
        if len(lits) < 2:
            continue
        candidates = ["".join(lits)]
        if len(lits) >= 3 and len(lits[0]) <= 2:
            candidates.append(lits[0].join(lits[1:]))
        for k in range(2, len(lits)):
            prefix = "".join(lits[:k])
            if _is_secret_name(prefix) and \
                    _code_like_value(lits[k]):
                return True
        if not any(_is_secret_name(c) for c in candidates):
            continue
        tail = text[m.end():m.end() + 240]
        vm = re.match(
            r"\s*[\]\)}]*\s*(?:[:=]|=>)\s*[\[{]?\s*"
            r"(?:[\"'`]([^\"'`\n]{3,})[\"'`]|(\d{3,}))", tail)
        if vm and _code_like_value(vm.group(1) or vm.group(2)):
            return True
        vm = re.match(r"\s*,\s*[\"']([^\"'\n]{3,})[\"']", tail)
        if vm and _code_like_value(vm.group(1)):
            return True
    return False


_SECRET_NAME_MEMO = {}


def _secret_name_hit(text):
    # Single entry memo: scan_text and _decoded_hits both ask
    # about the same large text. Equality on a large string is
    # a C memcmp, far cheaper than rescanning it.
    cached = _SECRET_NAME_MEMO.get("entry")
    if cached is not None and (cached[0] is text or
                               cached[0] == text):
        return cached[1]
    result = _secret_name_hit_inner(text)
    _SECRET_NAME_MEMO["entry"] = (text, result)
    return result


def _secret_name_hit_inner(text):
    low = text.lower()
    # Neutral environ default and spaced quoted names carry no
    # secret keyword in the name, so they are checked before
    # the keyword gate below, each behind a cheap substring
    # gate so ordinary text never pays for the regex.
    if "getenv" in low or "environ" in low or \
            "process.env" in low or "setdefault" in low or \
            "${" in text:
        for pat in (
                r"(?:os\.environ\.get|os\.getenv|getenv|"
                r"environ\.get|os\.environ\.setdefault|"
                r"environ\.setdefault|setdefault)\s*\(\s*"
                r"[\"'][A-Za-z][A-Za-z0-9_]*[\"']\s*,\s*"
                r"(?:default\s*=\s*)?[\"']([^\"']{14,})[\"']",
                r"(?:process\.env|import\.meta\.env)\."
                r"[A-Za-z][A-Za-z0-9_]*\s*(?:\|\||\?\?)\s*"
                r"[\"']([^\"']{14,})[\"']",
                r"\$\{[A-Za-z][A-Za-z0-9_]*\s*(?::- |:=|-|=)\s*"
                r"([^}\s\"']{14,})\}",
                r"(?:os\.environ\.get|os\.getenv|getenv|"
                r"environ\.get)\s*\(\s*[\"'][A-Za-z]"
                r"[A-Za-z0-9_]*[\"']\s*\)\s*(?:or|\|\|)\s*"
                r"[\"']([^\"']{14,})[\"']"):
            pat = pat.replace(":- ", ":-")
            for m in re.finditer(pat, text):
                if _high_entropy_value(m.group(1)):
                    return True
    if any(
            k in low for k in ("api key", "secret key",
                               "access token", "auth token",
                               "private key", "client secret",
                               "security answer", "mongo uri",
                               "mongo url", "database uri",
                               "database url")):
        for m in re.finditer(
                r"[\"']([A-Za-z][A-Za-z0-9]*(?: [A-Za-z0-9]+)+)"
                r"[\"']\s*[:=]\s*[\"']([^\"'\n]{3,})[\"']", text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)):
                return True
        for m in re.finditer(
                r"(?im)^[ \t]*(?:api key|secret key|access token|"
                r"auth token|private key|client secret|"
                r"security answer|mongo uri|mongo url|"
                r"database uri|database url)[ \t]*[:=][ \t]*"
                r"[\"']?([^\s\"']{8,})", text):
            if _high_entropy_value(m.group(1)) or (
                    len(m.group(1)) >= 16 and
                    any(c.isdigit() for c in m.group(1)) and
                    _code_like_value(m.group(1))):
                return True
    if any(d in text for d in "0123456789") and \
            _IBAN_RE.search(text):
        return True
    if not any(k in low for k in (
            "pin", "pan", "swift", "bic", "iban", "cvv", "cvc",
            "ssn", "otp", "nbr", "cc", "card", "account",
            "routing", "sort", "tax", "passport", "expiry", "exp",
            "bank", "credit", "debit", "national", "driver",
            "signing", "vault", "seed", "recovery", "pw",
            "security", "access", "pass", "verification",
            "auth", "secret", "atm", "acct", "expiry",
            "expiration", "environ", "process.env", "one_time",
            "two_factor", "time_code", "factor_code", "mnemonic",
            "onetime", "twofactor", "authenticator", "totp",
            "mfa", "cookie", "seed", "phrase", "aba", "transit",
            "insurance", "cardholder", "licence", "license",
            "valid", "login", "session", "private", "wallet",
            "backup", "words", "api_key", "apikey", "api-key",
            "api key", "bearer", "authorization", "mongo",
            "db_url", "db_uri", "redis_url", "connection_url",
            "<add", "setdefault", "connection", "dbpass",
            "watchword", "countersign", "sesame", "psk", "dek",
            "kek", "bip39", "webhook", "codeword", "environ",
            "bcrypt", "community", "keystore", "material",
            "add_argument", "click", "option")):
        return False
    if "=" in text or ":" in text:
        pos = 0
        while pos < len(text):
            m = _SECRET_ASSIGN_RE.search(text, pos)
            if not m:
                break
            value = m.group(2) or m.group(3) or m.group(4)
            if value and "{{" in text[max(0, m.start() - 4):
                                      m.end() + 4]:
                pos = m.start() + 1
                continue
            if value and re.match(
                    r"(?i)(?:os\.environ|os\.getenv|getenv|"
                    r"environ|process\.env|import\.meta\.env|"
                    r"system\.getenv)", value):
                if not _is_secret_name(m.group(1)):
                    pos = m.start() + 1
                    continue
                tail = text[m.end():m.end() + 160]
                dm = re.match(
                    r"\s*(?:\([^)]*?,|\]\s*(?:or|\|\|)|"
                    r"\(\s*[\"'][^\"']*[\"']\s*\)\s*"
                    r"(?:or|\|\|))\s*[\"']([^\"']{3,})[\"']",
                    tail)
                if not dm or _is_placeholder(dm.group(1)):
                    pos = m.start() + 1
                    continue
                return True
            if value and value.lower() in ("bearer", "basic"):
                pos = m.start() + 1
                continue
            if value and _weak_fixture_value(m.group(1), value):
                pos = m.start() + 1
                continue
            if value and re.match(r"(?i)pk_(?:live|test)_",
                                  value):
                pos = m.start() + 1
                continue
            if value and m.group(1).lower().endswith(
                    ("_url", "_uri", "_dsn")) and \
                    text[m.end():m.end() + 3] == "://":
                rest = text[m.end():m.end() + 300].split()[0] \
                    if text[m.end():m.end() + 300].split() else ""
                if "@" not in rest.split("/")[2] if \
                        len(rest.split("/")) > 2 else True:
                    pos = m.start() + 1
                    continue
            if not _code_like_value(value) and not (
                    value and value.isdigit() and
                    len(value) <= 4):
                pos = m.start() + 1
                continue
            if value and re.fullmatch(
                    r"(?i)(?:config|settings|self\.config|"
                    r"app\.config|var|local|module|data|"
                    r"vault_[A-Za-z0-9_]*|ansible_vault)"
                    r"(?:\.[A-Za-z_]\w*)+", value):
                pos = m.start() + 1
                continue
            if _name_tokens(m.group(1)) in (
                    ["expiry"], ["expiration"], ["acct"]) and \
                    not (value and any(c.isdigit()
                                       for c in value)):
                pos = m.start() + 1
                continue
            if value and text[m.end():m.end() + 1] in (".", "(") \
                    and not value[0].isdigit():
                pos = m.start() + 1
                continue
            if m.group(4) and re.fullmatch(r"[a-z_]{1,12}",
                                           value):
                pos = m.start() + 1
                continue
            if _is_secret_name(m.group(1)) and (
                    _code_like_value(value) or
                    (value and value.isdigit() and
                     len(value) <= 4 and any(
                         t in ("month", "year")
                         for t in _name_tokens(m.group(1))))):
                return True
            pos = m.start() + 1
    if "(" in text:
        for m in _SECRET_SETTER_RE.finditer(text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)):
                return True
    if "<" in text:
        for rx in (_SECRET_XML_RE, _SECRET_XML_ATTR_RE):
            for m in rx.finditer(text):
                if _is_secret_name(m.group(1)) and \
                        _code_like_value(m.group(2)):
                    return True
    if (("name" in text and "value" in text) or
            "[" in text or "(" in text) and \
            _secret_pair_hit(text):
        return True
    if ("\"" in text or "'" in text) and \
            ("+" in text or "," in text) and \
            _secret_concat_hit(text):
        return True
    if "[" in text and "=" in text:
        for m in re.finditer(
                r"\[\s*[\"']([A-Za-z][A-Za-z0-9_.-]{1,60})"
                r"[\"']\s*\]\s*=\s*[\"']([^\"'\n]{3,})[\"']",
                text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)):
                return True
    if "`" in text:
        for pat in (
                r"`([A-Za-z][A-Za-z0-9_.-]{1,60})`\s*[:=]\s*"
                r"[\"']?([^\"'`\n]{3,})",
                r"`([A-Za-z][A-Za-z0-9_.-]{1,60})\s*[:=]\s*"
                r"([^`\n]{3,})`"):
            for m in re.finditer(pat, text):
                if _is_secret_name(m.group(1)) and \
                        _code_like_value(m.group(2).strip()):
                    return True
    if 'f"' in text:
        for m in re.finditer(
                r"f\"([^\"\n]{1,80})\"\s*[:=]\s*"
                r"[\"']([^\"'\n]{3,})[\"']", text):
            name = ""
            for chunk in re.split(r"(\{[^}]*\})", m.group(1)):
                bm = re.fullmatch(
                    r"\{\s*[\"']([^\"']+)[\"']\s*\}", chunk)
                name += bm.group(1) if bm else chunk
            if _is_secret_name(name) and \
                    _code_like_value(m.group(2)):
                return True
    # Forms whose name is judged by the same token rule:
    # docker ENV space, C define, terraform default, multiline
    # value, f-string bracket name, environ or-default. Each
    # pattern sits behind a substring gate it cannot match
    # without, so large ordinary text skips the regex entirely.
    form_pats = (
        (("env" in low or "arg" in low),
         r"(?im)^[ \t]*(?:ENV|ARG)[ \t]+"
         r"([A-Za-z][A-Za-z0-9_-]*)[ \t]+[\"']?([^\s\"']{3,})"),
        ("#" in text and "define" in low,
         r"(?im)^[ \t]*#[ \t]*define[ \t]+"
         r"([A-Za-z][A-Za-z0-9_]*)[ \t]+[\"']?([^\s\"']{3,})"),
        ("variable" in low,
         r"(?is)variable[ \t]+[\"']([A-Za-z][A-Za-z0-9_-]*)"
         r"[\"']\s*\{.{0,2000}?default\s*=\s*"
         r"[\"']?([^\s\"'}]{3,})"),
        ("=" in text and "\n" in text,
         r"(?m)(?<![A-Za-z0-9_.-])[\"']?"
         r"([A-Za-z][A-Za-z0-9_.-]{1,60})[\"']?[ \t]*"
         r"(?:=|:=)[ \t]*\n[ \t]*"
         r"(?:[\"']([^\"'\n]{3,})[\"']|(\d{3,}))"),
        ('f"' in text,
         r"\[\s*f\"([^\"\n]{1,80})\"\s*\]\s*[:=]\s*"
         r"[\"']([^\"'\n]{3,})[\"']"),
        ("f'" in text,
         r"\[\s*f'([^'\n]{1,80})'\s*\]\s*[:=]\s*"
         r"[\"']([^\"'\n]{3,})[\"']"),
        ('f"' in text,
         r"(?<![A-Za-z0-9_])f\"([^\"\n]{1,80})\"\s*[:=]\s*"
         r"[\"']([^\"'\n]{3,})[\"']"),
        ("f'" in text,
         r"(?<![A-Za-z0-9_])f'([^'\n]{1,80})'\s*[:=]\s*"
         r"[\"']([^\"'\n]{3,})[\"']"),
        ("environ" in low,
         r"(?:os\.environ|environ)\s*\[\s*[\"']"
         r"([A-Za-z][A-Za-z0-9_]*)[\"']\s*\]\s*"
         r"(?:or|\|\|)\s*[\"']([^\"']{3,})[\"']"),
        ("getenv" in low or "environ" in low,
         r"(?:os\.environ\.get|os\.getenv|getenv|environ\.get)"
         r"\s*\(\s*[\"']([A-Za-z][A-Za-z0-9_]*)[\"']\s*\)\s*"
         r"(?:or|\|\|)\s*[\"']([^\"']{3,})[\"']"),
    )
    for gate, pat in form_pats:
        if not gate:
            continue
        for m in re.finditer(pat, text):
            name = m.group(1)
            if "{" in name:
                built = ""
                for chunk in re.split(r"(\{[^}]*\})", name):
                    bm = re.fullmatch(
                        r"\{\s*[\"']([^\"']+)[\"']\s*\}", chunk)
                    built += bm.group(1) if bm else (
                        "" if chunk.startswith("{") else chunk)
                name = built
            value = m.group(2) or (m.group(3)
                                   if m.lastindex and
                                   m.lastindex >= 3 else None)
            if _is_secret_name(name) and value and \
                    not _is_placeholder(value) and \
                    _code_like_value(value):
                return True
    # XML add key/value, YAML block scalars, bare space assign
    if "<add" in low:
        for pat, name_i, value_i in (
                (r"<add\b[^>]*\bkey\s*=\s*[\"']"
                 r"([A-Za-z][A-Za-z0-9_.-]{1,60})[\"'][^>]*"
                 r"\bvalue\s*=\s*[\"']([^\"']{3,})[\"']", 1, 2),
                (r"<add\b[^>]*\bvalue\s*=\s*[\"']([^\"']{3,})"
                 r"[\"'][^>]*\bkey\s*=\s*[\"']"
                 r"([A-Za-z][A-Za-z0-9_.-]{1,60})[\"']", 2, 1)):
            for m in re.finditer(pat, text):
                if _is_secret_name(m.group(name_i)) and \
                        _code_like_value(m.group(value_i)):
                    return True
    if ":" in text and (">" in text or "|" in text):
        for m in re.finditer(
                r"(?m)^[ \t]*[\"']?([A-Za-z][A-Za-z0-9_.-]{1,60})"
                r"[\"']?[ \t]*:[ \t]*[>|][+-]?[ \t]*\n"
                r"[ \t]+([^\s]{3,})", text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)):
                return True
    if " " in text and low != text:
        for m in re.finditer(
                r"(?m)^[ \t]*([A-Z][A-Z0-9_]{2,60})[ \t]+"
                r"[\"']?([A-Za-z0-9][A-Za-z0-9._/+\-]{7,})"
                r"[\"']?[ \t]*$", text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)):
                return True
    env_pats = (
        ("process.env" in low or "import.meta.env" in low,
         r"(?:process\.env|import\.meta\.env)\."
         r"([A-Za-z][A-Za-z0-9_]*)\s*(?:\|\||\?\?)\s*"
         r"[\"']([^\"']{3,})[\"']"),
        ("${" in text,
         r"\$\{([A-Za-z][A-Za-z0-9_]*)\s*:-\s*([^}\s]{3,})\}"),
        ("${" in text,
         r"\$\{([A-Za-z][A-Za-z0-9_]*)\s*:=\s*([^}\s]{3,})\}"),
        ("${" in text,
         r"\$\{([A-Za-z][A-Za-z0-9_]*)\s*[-=]\s*([^}\s]{3,})\}"),
        ("getenv" in low or "environ" in low,
         r"(?:os\.environ\.get|os\.getenv|getenv|environ\.get)"
         r"\(\s*[\"']([A-Za-z][A-Za-z0-9_]*)[\"']\s*,\s*"
         r"default\s*=\s*[\"']([^\"']{3,})[\"']"),
        ("setdefault" in low,
         r"(?:os\.environ\.setdefault|environ\.setdefault|"
         r"setdefault)\(\s*[\"']([A-Za-z][A-Za-z0-9_]*)"
         r"[\"']\s*,\s*[\"']([^\"']{3,})[\"']"),
        ("getenv" in low or "environ" in low,
         r"(?:os\.environ\.get|os\.getenv|getenv|environ\.get)"
         r"\(\s*[\"']([A-Za-z][A-Za-z0-9_]*)[\"']\s*,\s*"
         r"[\"']([^\"']{3,})[\"']"),
    )
    for gate, pat in env_pats:
        if not gate:
            continue
        for m in re.finditer(pat, text):
            if _is_secret_name(m.group(1)) and \
                    not _is_placeholder(m.group(2)) and \
                    _code_like_value(m.group(2)):
                return True
    return False


_CAESAR_TABLES = tuple(
    str.maketrans(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "".join(chr((i - shift) % 26 + 97) for i in range(26)) +
        "".join(chr((i - shift) % 26 + 65) for i in range(26)))
    for shift in range(26))


def _caesar_shift(text, shift):
    return text.translate(_CAESAR_TABLES[shift % 26])


# Trigger words are name segments, not whole names. A shifted
# segment anywhere in a snake or camel name triggers a decode;
# the decoded name token rule then decides, so benign labels
# that trigger still pass.
_TRIGGER_WORDS = (
    "token", "secret", "password", "passwd", "passcode",
    "apikey", "api_key", "api-key", "private_key", "access_key",
    "credential", "mnemonic", "pin", "pan", "swift", "bic",
    "iban", "cvv", "cvc", "ssn", "otp", "nbr", "cc", "card",
    "account", "routing", "sort", "tax", "national", "passport",
    "drivers", "expiry", "exp", "expiration", "bank",
    "credit", "debit", "signing",
    "vault", "seed", "recovery", "number", "phrase",
    "digits", "value", "code", "license", "date", "hash",
    "backup", "num", "authenticator", "totp", "mfa", "login",
    "session", "cookie", "private", "wallet", "aba", "transit",
    "insurance", "cardholder", "licence", "valid", "thru",
    "words", "atmpin", "onetimecode", "twofactorcode",
    "bearer", "authorization", "answer", "mongo",
)


def _segment_re(words):
    ordered = sorted(words, key=len, reverse=True)
    alt = "|".join(re.escape(w) for w in ordered)
    cap = "|".join(re.escape(w[:1].upper() + w[1:])
                   for w in ordered)
    return re.compile(
        r"(?<![A-Za-z])(?:" + alt + r")(?![a-z])"
        r"|(?<=[a-z])(?:" + cap + r")(?![a-z])")


_FUSED_TRIGGERS = (
    "pincode", "accountnumber", "cardnumber", "ccnumber",
    "routingnumber", "sortcode", "swiftcode", "pannumber",
    "bankaccount", "creditcard", "debitcard", "seedphrase",
    "recoveryphrase", "vaultcode", "signingkey",
    "passportnumber", "nationalid", "driverslicense",
    "expirydate", "expdate", "expirationdate", "ccdigits",
    "ccvalue", "taxid",
)


def _shift_word(word, shift):
    return "".join(
        chr((ord(c) - 97 + shift) % 26 + 97)
        if "a" <= c <= "z" else c for c in word)


def _caesar_triggers():
    out = []
    for shift in range(1, 26):
        words = [_shift_word(w, shift) for w in _TRIGGER_WORDS]
        fused = [_shift_word(w, shift) for w in _FUSED_TRIGGERS]
        out.append((shift, _segment_re(words),
                    re.compile("|".join(map(re.escape, fused)),
                               re.I)))
    return tuple(out)


_CAESAR_TRIGGERS = _caesar_triggers()
# Reverse trigger is a substring search, so camel and fused
# names reversed still trigger; the decoded name rule decides.
_REVERSE_TRIGGER = re.compile(
    "|".join(re.escape(w[::-1]) for w in
             _TRIGGER_WORDS + _FUSED_TRIGGERS if len(w) >= 3),
    re.I)
# Reverse plus caesar in either order: the reversed text of a
# caesar shifted name, or the caesar shift of a reversed name,
# both contain a reversed shifted trigger word.
_REVERSE_CAESAR_TRIGGER = re.compile(
    "|".join(re.escape(_shift_word(w, shift)[::-1])
             for shift in range(1, 26)
             for w in _TRIGGER_WORDS + _FUSED_TRIGGERS
             if len(w) >= 3),
    re.I)


_TRIGGER_SET = set(_TRIGGER_WORDS)
_REVERSE_WORDS = tuple(w[::-1] for w in
                       _TRIGGER_WORDS + _FUSED_TRIGGERS
                       if len(w) >= 3)


def _token_segments(tok):
    segs = set()
    for part in re.split(r"[^A-Za-z0-9]+", tok):
        if part:
            segs.add(part.lower())
            segs.update(t.lower() for t in re.findall(
                r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+",
                part))
    return segs


def _sig(word):
    return tuple((ord(c) - ord(word[0])) % 26 for c in word)


_TRIGGER_SIG = {}
for _w in _TRIGGER_WORDS:
    if _w.isalpha():
        _TRIGGER_SIG.setdefault((len(_w), _sig(_w)),
                                []).append(_w)
_FUSED_SIG = {}
for _w in _FUSED_TRIGGERS:
    _FUSED_SIG.setdefault((len(_w), _sig(_w)), []).append(_w)
_FUSED_LENS = sorted({len(w) for w in _FUSED_TRIGGERS})
_REVERSE_SET = {w[::-1] for w in
                _TRIGGER_WORDS + _FUSED_TRIGGERS if len(w) >= 3}
_REVERSE_LENS = sorted({len(w) for w in _REVERSE_SET})
_TOKEN_CACHE = {}
_TRIGGER_LENS = {len(w) for w in _TRIGGER_WORDS if w.isalpha()}


def _diff_bytes(low):
    return bytes((ord(b) - ord(a)) % 26
                 for a, b in zip(low, low[1:]))


def _token_trigger_shifts(tok):
    """Caesar shifts under which a token segment is a trigger
    word, or the token contains a fused trigger compound.
    Signature lookup, cached per token."""
    cached = _TOKEN_CACHE.get(tok)
    if cached is not None:
        return cached
    shifts = set()
    for seg in _token_segments(tok):
        if len(seg) in _TRIGGER_LENS and seg.isalpha():
            for word in _TRIGGER_SIG.get((len(seg), _sig(seg)),
                                         ()):
                shift = (ord(seg[0]) - ord(word[0])) % 26
                if shift:
                    shifts.add(shift)
    low = tok.lower()
    if len(low) >= 5 and low.isalpha():
        if len(low) > 256:
            # Diff pattern search in C: a fused trigger under
            # any caesar shift has the same consecutive letter
            # differences. Per start signature work on a huge
            # token was quadratic in practice.
            diffs = _diff_bytes(low)
            for word in _FUSED_TRIGGERS:
                pat = _diff_bytes(word)
                start = diffs.find(pat)
                while start >= 0:
                    shift = (ord(low[start]) -
                             ord(word[0])) % 26
                    if shift:
                        shifts.add(shift)
                    start = diffs.find(pat, start + 1)
        else:
            for size in _FUSED_LENS:
                if size > len(low):
                    break
                for start in range(len(low) - size + 1):
                    sub = low[start:start + size]
                    for word in _FUSED_SIG.get(
                            (size, _sig(sub)), ()):
                        shift = (ord(sub[0]) -
                                 ord(word[0])) % 26
                        if shift:
                            shifts.add(shift)
    result = frozenset(shifts)
    if len(_TOKEN_CACHE) > 20000:
        _TOKEN_CACHE.clear()
    _TOKEN_CACHE[tok] = result
    return result


_REVERSE_CACHE = {}


def _token_reverse_hit(tok):
    cached = _REVERSE_CACHE.get(tok)
    if cached is not None:
        return cached
    hit = False
    for low in re.split(r"[^a-z]+", tok.lower()):
        if len(low) < 3:
            continue
        if len(low) > 256:
            if any(w in low for w in _REVERSE_SET):
                hit = True
                break
            diffs = _diff_bytes(low)
            for word in _TRIGGER_WORDS:
                if not word.isalpha() or len(word) < 3:
                    continue
                pat = bytes((-d) % 26 for d in
                            reversed(_diff_bytes(word)))
                start = diffs.find(pat)
                while start >= 0 and not hit:
                    end = start + len(word) - 1
                    if (ord(low[end]) - ord(word[0])) % 26:
                        hit = True
                    start = diffs.find(pat, start + 1)
                if hit:
                    break
            if hit:
                break
            continue
        for size in _REVERSE_LENS:
            if size > len(low):
                break
            for start in range(len(low) - size + 1):
                sub = low[start:start + size]
                if sub in _REVERSE_SET:
                    hit = True
                    break
                rev = sub[::-1]
                if any((ord(rev[0]) - ord(word[0])) % 26
                       for word in _TRIGGER_SIG.get(
                           (size, _sig(rev)), ())):
                    hit = True
                    break
            if hit:
                break
        if hit:
            break
    if len(_REVERSE_CACHE) > 20000:
        _REVERSE_CACHE.clear()
    _REVERSE_CACHE[tok] = hit
    return hit

def _caesar_shifts_in(text):
    shifts = set()
    for tok in set(re.findall(r"[A-Za-z][A-Za-z0-9_-]*", text)):
        shifts.update(_token_trigger_shifts(tok))
    return shifts


def _reverse_trigger_hit(text):
    return any(_token_reverse_hit(tok) for tok in
               set(re.findall(r"[A-Za-z][A-Za-z0-9_-]*", text)))


def _line_caesar_shifts(line):
    """Shifts from tokens in name position: before a separator
    or setter paren, after an xml bracket, or as a quoted
    pair name after a separator. Random code tokens elsewhere
    never trigger a decode."""
    shifts = set()
    for m in re.finditer(r"[A-Za-z][A-Za-z0-9_-]*", line):
        after = line[m.end():m.end() + 12]
        before = line[max(0, m.start() - 12):m.start()]
        if re.match(r"[\"\'\]]*\s*[:=]", after) or \
                after.startswith("(") or before.endswith("<") or \
                re.search(r"[:=]\s*[\"\']$", before):
            shifts.update(_token_trigger_shifts(m.group(0)))
    return shifts


def _line_reverse_hit(line):
    """Reversed name sits after the separator, before an xml
    bracket, or before a reversed setter paren."""
    for m in re.finditer(r"[A-Za-z0-9][A-Za-z0-9_-]*", line):
        after = line[m.end():m.end() + 12]
        before = line[max(0, m.start() - 12):m.start()]
        if re.search(r"[:=]\s*[\"\'\[\{]?\s*$", before) or \
                after.startswith("<") or after.startswith(")"):
            if _token_reverse_hit(m.group(0)):
                return True
    return False

def _layer_hits(text, depth=0, _seen=None):
    """Secret assignment under stacked transforms in any order:
    base64, hex, base32, caesar and reverse, bounded. Benign
    labels stay benign at every layer by the name token rule."""
    if not text or depth > 7:
        return []
    _seen = _seen or set()
    key = hash(text)
    if key in _seen:
        return []
    _seen = _seen | {key}
    if _secret_name_hit(text):
        return ["encoded_secret_assignment"]
    if len(text) <= 8192 and re.search(
            r"(?<![a-z0-9])(?:token|secret|password|passwd|"
            r"passcode|pwd|credential|api_key|apikey|api-key|"
            r"private_key|access_key|mnemonic)(?![a-z0-9])",
            text.lower()) and \
            "secret_assignment" in scan_text(text, 1):
        return ["encoded_secret_assignment"]
    if depth == 7:
        return []
    if '\\"' in text:
        h = _layer_hits(text.replace('\\"', '"'),
                        depth + 1, _seen)
        if h:
            return h
    # Wrapped payloads: the transform applies to the quoted
    # string itself, not the whole assignment around it.
    if len(text) <= 16384 and ('"' in text or "'" in text):
        payloads = []
        for qpat in (r'"([^"\n]{8,4096})"',
                     r"'([^'\n]{8,4096})'",
                     r"`([^`\n]{8,4096})`"):
            payloads.extend(m.group(1) for m in
                            re.finditer(qpat, text))
        for payload in payloads[:40]:
            if payload == text:
                continue
            if not any(c in payload for c in "=:") and \
                    len(payload) < 16:
                continue
            h = _layer_hits(payload, depth + 1, _seen)
            if h:
                return h
    # Reverse and caesar, decoded per line window around a
    # trigger token, so a whole code file is never decoded
    # under every shift.
    lines = text.splitlines() or [text]
    for i, line in enumerate(lines):
        if len(line) > 8192:
            continue
        if not any(c in line for c in "=:<>"):
            continue
        window = "\n".join(lines[max(0, i - 1):i + 3])
        if _line_reverse_hit(line):
            h = _layer_hits(window[::-1], depth + 1, _seen)
            if h:
                return h
        shifts = _line_caesar_shifts(line)
        for shift in shifts:
            h = _layer_hits(_caesar_shift(window, shift),
                            depth + 1, _seen)
            if h:
                return h
    # Encoded tokens: base64, hex, base32, each also reversed,
    # and caesar shifted encodings.
    tokens = re.findall(r"[A-Za-z0-9+/=_-]{12,1024}", text)
    seen_tok, tried = set(), 0
    for tok in tokens:
        if tok in seen_tok or tried >= 200:
            continue
        if re.fullmatch(r"[a-z]+(?:_[a-z]+)*", tok) or \
                re.fullmatch(r"[A-Za-z]+", tok) and \
                not re.fullmatch(r"[0-9A-Fa-f]+", tok) and \
                len(tok) % 4 != 0:
            continue
        seen_tok.add(tok)
        variants = [tok]
        letters = {c.lower() for c in tok if c.isalpha()}
        if letters and re.fullmatch(r"[0-9A-Za-z]+", tok) and \
                len(tok) % 2 == 0:
            lo, hi = ord(min(letters)), ord(max(letters))
            if hi - lo <= 5:
                for shift in range(max(0, hi - 102),
                                   min(25, lo - 97) + 1):
                    if shift:
                        variants.append(_caesar_shift(tok, shift))
        if len(tok) <= 512 and (tok.endswith("=") or
                                len(tok) % 4 == 0):
            for shift in range(1, 26):
                cand = _caesar_shift(tok, shift)
                for raw in _candidate_raws(cand):
                    if raw and b"\x00" not in raw:
                        dec = raw.decode("utf-8", "ignore")
                        if dec and all(
                                c.isprintable() or c in "\r\n\t"
                                for c in dec):
                            variants.append(cand)
                            break
                if len(variants) > 8:
                    break
        for variant in variants:
            tried += 1
            for raw in _candidate_raws(variant):
                if not raw or b"\x00" in raw:
                    continue
                dec = raw.decode("utf-8", "ignore")
                if not dec or not all(
                        c.isprintable() or c in "\r\n\t"
                        for c in dec[:2048]):
                    continue
                h = _layer_hits(dec, depth + 1, _seen)
                if h:
                    return h
    return []

def _decoded_text_secret(s):
    hits = []
    if not s or len(s) < 8:
        return hits
    low = s.lower()
    if _mnemonic_hit(s):
        hits.append("encoded_bare_mnemonic")
    if _secret_name_hit(s):
        hits.append("encoded_secret_assignment")
    if not any(k in low for k in _DECODED_KEYWORDS) and not any(
            k in low for k in ("nekot", "terces", "drowssap",
                               "yek_ipa", "yek-ipa")):
        if len(s) <= 8192 and _layer_hits(s) and \
                "encoded_secret_assignment" not in hits:
            hits.append("encoded_secret_assignment")
        return hits
    for name in _pattern_hits(s):
        hits.append("encoded_" + name)
    if len(s) <= 8192 and _layer_hits(s) and \
            "encoded_secret_assignment" not in hits:
        hits.append("encoded_secret_assignment")
    if "secret_assignment" in scan_text(s, 1) and \
            "encoded_secret_assignment" not in hits:
        hits.append("encoded_secret_assignment")
    if any(k in low for k in ("nekot", "terces", "drowssap",
                               "yek_ipa", "yek-ipa")):
        rev = s[::-1]
        if "secret_assignment" in scan_text(rev, 1) and \
                "encoded_secret_assignment" not in hits:
            hits.append("encoded_secret_assignment")
    return hits


def _bytes_secret(raw, depth=0):
    hits = []
    if not raw or len(raw) < 8:
        return hits
    texts = []
    if b"\x00" in raw:
        for enc in ("utf-16le", "utf-16be"):
            dec = raw.decode(enc, "ignore")
            if any(k in dec.lower() for k in _DECODED_KEYWORDS):
                texts.append(dec)
        if len(raw) % 4 == 0:
            for enc in ("utf-32le", "utf-32be"):
                dec = raw.decode(enc, "ignore")
                if any(k in dec.lower() for k in _DECODED_KEYWORDS):
                    texts.append(dec)
    else:
        dec = raw.decode("utf-8", "ignore")
        sample = dec[:4096]
        if sample and sum(c.isprintable() or c in "\r\n\t"
                          for c in sample) / len(sample) > 0.8:
            texts.append(dec)
    for t in texts:
        for h in _decoded_text_secret(t):
            if h not in hits:
                hits.append(h)
    if depth < 2 and len(raw) >= 10:
        wbits = None
        if raw[0] == 0x78:
            wbits = zlib.MAX_WBITS
        elif raw[:2] == b"\x1f\x8b":
            wbits = 31
        if wbits is not None:
            try:
                out = zlib.decompressobj(wbits).decompress(
                    raw[:1048576], 1048576)
            except Exception:
                out = b""
            if out and out != raw:
                for h in _bytes_secret(out, depth + 1):
                    if h not in hits:
                        hits.append(h)
    return hits


def _candidate_raws(cand):
    raws = []
    variants = [cand]
    rev = cand[::-1]
    if rev != cand:
        variants.append(rev)
    for c in variants:
        if re.fullmatch(r"[0-9a-fA-F]+", c) and len(c) % 2 == 0:
            try:
                raws.append(bytes.fromhex(c))
            except ValueError:
                pass
        if re.fullmatch(r"[A-Za-z0-9+/=_-]+", c):
            try:
                padded = c.replace("-", "+").replace("_", "/")
                padded += "=" * (-len(padded) % 4)
                raws.append(base64.b64decode(padded, validate=False))
            except Exception:
                pass
        if re.fullmatch(r"[A-Za-z2-7]+={0,6}", c) and len(c) >= 16:
            try:
                up = c.upper().rstrip("=")
                up += "=" * (-len(up) % 8)
                raws.append(base64.b32decode(up))
            except Exception:
                pass
    return raws


def _decoded_hits(text):
    hits = []
    if not _secret_name_hit(text):
        if len(text) <= 65536:
            for h in _layer_hits(text):
                if h not in hits:
                    hits.append(h)
        else:
            starts = set()
            if "=" in text or ":" in text:
                # Distinct tokens only: ordinary prose repeats
                # its vocabulary, and checking every occurrence
                # made large text quadratic in practice.
                for tok in set(re.findall(
                        r"[A-Za-z][A-Za-z0-9_-]*", text)):
                    if _token_trigger_shifts(tok) or \
                            _token_reverse_hit(tok):
                        starts.add(max(0, text.find(tok) - 400))
                        if len(starts) >= 60:
                            break
            seen_windows = set()
            for start in sorted(starts):
                window = text[start:start + 1200]
                wkey = hash(frozenset(window.splitlines()))
                if wkey in seen_windows:
                    continue
                seen_windows.add(wkey)
                for h in _layer_hits(window):
                    if h not in hits:
                        hits.append(h)
                if hits:
                    break

    def add(h):
        if h not in hits:
            hits.append(h)

    candidates = []
    seen = set()

    def add_cand(cand, kind="std", depth=0):
        if not cand or len(cand) < 16 or len(cand) > 8192:
            return
        key = (cand, kind)
        if key in seen:
            return
        seen.add(key)
        candidates.append((cand, kind, depth))

    seen_raw = set()
    for m in re.finditer(r"[A-Za-z0-9+/=_-]{24,8192}", text):
        tok = m.group(0)
        if tok in seen_raw:
            continue
        seen_raw.add(tok)
        if re.fullmatch(r"[a-z0-9]+(?:[_-][a-z0-9]+)+", tok):
            continue
        if len(candidates) >= 5000:
            add("encoded_scan_truncated")
            break
        add_cand(tok)
    # Shorter encoded values on an assignment right hand side,
    # such as base64 of a secret value alone under a neutral
    # name. The canonical decode check below decides, so an
    # ordinary identifier value never counts.
    if "=" in text or ":" in text:
        rhs = 0
        for m in re.finditer(
                r"[:=]\s*[\"']?([A-Za-z0-9+/=_-]{16,8192})",
                text):
            rhs += 1
            if rhs > 2000:
                break
            tok = m.group(1)
            if tok not in seen_raw:
                seen_raw.add(tok)
                add_cand(tok)
    # chunked encodings: spaced, pipe, colon, semicolon, dash,
    # underscore and dot separated base64 chunks, hex byte pairs.
    # On large text the six chunk regexes run only on lines
    # that carry encoded looking material (a digit, a base64
    # symbol, or an uppercase letter past the first character),
    # because a chunked encoding of a secret assignment always
    # carries some, while ordinary prose lines do not. A long
    # single line falls back to the two common chunk forms.
    chunk_pats = (
            (r"(?:[A-Za-z0-9+/=]{4}[ \t|:\;._-]){5,}"
             r"[A-Za-z0-9+/=]{2,}", r"[ \t|:\;._-]"),
            (r"(?:[0-9a-fA-F]{2}[-_:. ]){11,}[0-9a-fA-F]{2}",
             r"[-_:. ]"),
            (r"(?:[A-Za-z2-7]{4,8}[ \t|:\;._-]){5,}"
             r"[A-Za-z2-7]{2,}={0,6}", r"[ \t|:\;._-]"),
            (r"(?:[A-Za-z0-9+/]{8}[ \t]){3,}"
             r"[A-Za-z0-9+/]{2,}={0,2}", r"[ \t]"),
            (r"(?:[A-Za-z0-9+/]{12}[ \t]){2,}"
             r"[A-Za-z0-9+/]{2,}={0,2}", r"[ \t]"),
            (r"(?:[A-Za-z0-9+/]{16}[ \t]){2,}"
             r"[A-Za-z0-9+/]{2,}={0,2}", r"[ \t]"))
    if len(text) <= 262144:
        chunk_sources = [(text, chunk_pats)]
    else:
        chunk_sources = []
        gated_chars = 0
        seen_lines = set()
        for line in text.splitlines():
            if len(line) < 29 or line in seen_lines:
                continue
            seen_lines.add(line)
            if len(line) > 8192:
                if any(c in line for c in "0123456789+/=|;_"):
                    chunk_sources.append((line, chunk_pats[:2]))
                continue
            if line[1:].lower() == line[1:] and not any(
                    c in line for c in "0123456789+/=|;_"):
                continue
            gated_chars += len(line)
            if gated_chars > 2097152:
                add("encoded_scan_truncated")
                break
            chunk_sources.append((line, chunk_pats))
    for source, pats in chunk_sources:
        for pat, sep_re in pats:
            for idx, m in enumerate(re.finditer(pat, source)):
                if idx >= 200:
                    break
                add_cand(re.sub(sep_re, "", m.group(0)))
    # newline chunked lines
    run = []
    for line in text.splitlines():
        stripped = line.strip()
        if len(stripped) >= 8 and " " not in stripped and \
                "\t" not in stripped and re.fullmatch(
                r"[A-Za-z0-9+/=]{8,}", stripped):
            run.append(stripped)
        else:
            if len(run) >= 3:
                add_cand("".join(run))
            run = []
    if len(run) >= 3:
        add_cand("".join(run))
    # quoted payloads reach base85 and ascii85 decoders too
    quoted = []
    for quote, qpat in (('"', r'"([^"\n]{16,4096})"'),
                        ("'", r"'([^'\n]{16,4096})'"),
                        ("`", r"`([^`\n]{16,4096})`")):
        if quote in text:
            quoted.extend(m.group(1)
                          for m in re.finditer(qpat, text))
    for content in quoted[:500]:
        add_cand(content, "b85")
        add_cand(content)
    # Unquoted base85 shaped tokens. The base85 alphabet runs
    # past u to the full printable range, so the token scan
    # must too, with surrounding punctuation trimmed and an
    # assignment prefix split off before decoding.
    scanned = 0
    if any(c in text for c in "!#$%&()*;<=>?@^_`{|}~"):
        for m in re.finditer(r"[!-~]{20,4096}", text):
            scanned += 1
            if scanned > 2000:
                break
            tok = m.group(0)
            variants = {tok.strip("([{<>\"'`")
                        .rstrip(")]}>.,;:\"'`")}
            if tok.startswith("<~") and tok.endswith("~>"):
                variants.add(tok[2:-2])
            if "=" in tok:
                variants.add(tok.split("=", 1)[1]
                             .strip("([{<>\"'`")
                             .rstrip(")]}>.,;:\"'`"))
            for variant in variants:
                if len(variant) < 20:
                    continue
                specials = sum(
                    c in "!#$%&()*;<=>?@^_`{|}~"
                    for c in variant)
                if specials >= 1 and \
                        any(c.isupper() for c in variant) and \
                        any(c.islower() for c in variant) and \
                        (specials >= 2 or any(
                            c.isdigit() for c in variant)):
                    add_cand(variant, "b85")
            if len(candidates) >= 5500:
                break
    # string literal concat, adjacent concat and split lists
    if ('"' in text or "'" in text) and re.search(
            r"[\"']\s*\+\s*[\"']|[\"']\s+[\"']|\[\s*[\"']",
            text):
        seq_re = re.compile(
            r"(?:[\"'][^\"'\n]{1,512}[\"']\s*(?:\+|,)?\s*){2,16}")
        for idx, m in enumerate(seq_re.finditer(text)):
            if idx >= 300:
                break
            lits = re.findall(r"[\"']([^\"'\n]*)[\"']", m.group(0))
            if len(lits) < 2:
                continue
            joined = "".join(lits)
            for h in _decoded_text_secret(joined):
                add(h)
            if re.fullmatch(r"[A-Za-z0-9+/=_-]{16,8192}", joined):
                add_cand(joined)
            add_cand(joined, "b85")
            secret_names = ("api_key", "apikey", "token", "secret",
                            "password", "access_token", "auth_token",
                            "client_secret")
            for cut in range(2, len(lits) + 1):
                prefix = "".join(lits[:cut])
                if prefix.lower().replace("-", "_") in secret_names:
                    tail = text[m.end():m.end() + 300]
                    near = list(lits[cut:]) + re.findall(
                        r"[\"']([^\"']{6,})[\"']", tail)
                    if any(len(v) >= 6 and not _is_placeholder(v)
                           for v in near):
                        add("encoded_secret_assignment")
    # process candidate queue with depth
    idx = 0
    while idx < len(candidates):
        cand, kind, depth = candidates[idx]
        idx += 1
        raws = []
        if kind == "b85":
            if cand.startswith("<~") and cand.endswith("~>"):
                cand = cand[2:-2]
            for decoder in (base64.b85decode, base64.a85decode):
                try:
                    raws.append(decoder(cand))
                except Exception:
                    pass
            rev = cand[::-1]
            if rev != cand:
                for decoder in (base64.b85decode, base64.a85decode):
                    try:
                        raws.append(decoder(rev))
                    except Exception:
                        pass
        else:
            raws = _candidate_raws(cand)
        for raw in raws:
            # Encoded secret value standing alone, under a
            # neutral name or no name: the decode is a high
            # entropy token and the candidate is its canonical
            # encoding, which ordinary identifiers and garbage
            # decodes of benign tokens do not satisfy.
            if raw and b"\x00" not in raw and len(raw) <= 512:
                try:
                    dec_token = raw.decode("ascii").strip()
                except UnicodeDecodeError:
                    dec_token = ""
                if dec_token and " " not in dec_token and \
                        _high_entropy_value(dec_token):
                    canonical = {
                        base64.b64encode(raw).decode(),
                        base64.urlsafe_b64encode(raw).decode(),
                        base64.b32encode(raw).decode(),
                        base64.b32encode(raw).decode().lower(),
                        raw.hex(), raw.hex().upper(),
                        base64.b85encode(raw).decode(),
                        base64.a85encode(raw).decode(),
                    }
                    stripped = cand.rstrip("=")
                    if cand in canonical or \
                            stripped in {c.rstrip("=")
                                         for c in canonical} or \
                            cand[::-1] in canonical:
                        add("encoded_secret_value")
            for h in _bytes_secret(raw):
                add(h)
            if depth >= 3:
                dec = raw.decode("utf-8", "ignore")
                if re.fullmatch(r"[A-Za-z0-9+/=_-]{24,8192}",
                                dec.strip()):
                    add("encoded_depth_exceeded")
            elif raw and b"\x00" not in raw:
                dec = raw.decode("utf-8", "ignore")
                if dec and sum(c.isprintable() or c in "\r\n\t"
                               for c in dec[:1024]) / \
                        max(1, len(dec[:1024])) > 0.9:
                    for inner in re.findall(
                            r"[A-Za-z0-9+/=_-]{24,8192}", dec):
                        if len(seen) >= 6000:
                            add("encoded_scan_truncated")
                            break
                        add_cand(inner, "std", depth + 1)
                        if "=" in inner:
                            add_cand(inner.split("=", 1)[-1],
                                     "std", depth + 1)
    # escape and entity variants
    variants = []
    if "%" in text and re.search(r"%[0-9a-fA-F]{2}", text):
        import urllib.parse
        variants.append(urllib.parse.unquote(text))
    if "&#" in text or "&quot;" in text:
        import html as html_mod
        variants.append(html_mod.unescape(text))
    if "\\x" in text:
        variants.append(re.sub(
            r"\\x([0-9a-fA-F]{2})",
            lambda m: chr(int(m.group(1), 16)), text))
    if "\\" in text and re.search(r"(?:\\[0-7]{3}){4,}", text):
        variants.append(re.sub(
            r"\\([0-7]{3})",
            lambda m: chr(int(m.group(1), 8) & 0xff), text))
    if "=" in text and re.search(r"=[0-9A-Fa-f]{2}", text):
        import quopri
        try:
            variants.append(quopri.decodestring(
                text.encode()).decode("utf-8", "ignore"))
        except Exception:
            pass
    low = text.lower()
    if any(k in low for k in ("gbxra", "frperg", "cnffjbeq",
                               "ncv_xrl", "ncv-xrl")):
        import codecs
        variants.append(codecs.decode(text, "rot_13"))
    for variant in variants:
        if variant != text:
            for h in _decoded_text_secret(variant):
                add(h)
            if "secret_assignment" in scan_text(variant, 1):
                add("encoded_secret_assignment")
    # char code lists, fromCharCode, chr join, bytes and bytearray
    code_lists = []
    if "fromCharCode" in text:
        for m in re.finditer(
                r"fromCharCode\s*\(([\d,\s]{20,})\)", text):
            code_lists.append(m.group(1))
    chr_codes = re.findall(r"chr\s*\(\s*(\d{1,3})\s*\)", text) \
        if "chr(" in text else []
    if len(chr_codes) >= 8:
        code_lists.append(",".join(chr_codes))
    for idx, m in enumerate(re.finditer(
            r"(?:bytes|bytearray)\s*\(\s*\[([\d,\s]{20,})\]\s*\)",
            text) if "bytes" in text or "bytearray" in text else []):
        if idx >= 50:
            break
        code_lists.append(m.group(1))
    for idx, m in enumerate(re.finditer(
            r"\[([\d][\d,\s]{30,})\]", text) if "[" in text else []):
        if idx >= 100:
            break
        code_lists.append(m.group(1))
    if "charcode" in low or "fromcharcode" in low:
        codes = re.findall(r"\b\d{2,3}\b", text)
        if len(codes) >= 12:
            code_lists.append(",".join(codes))
    for lst in code_lists:
        try:
            nums = [int(x) for x in re.findall(r"\d+", lst)]
        except ValueError:
            continue
        if len(nums) >= 8 and all(0 <= n <= 255 for n in nums):
            raw = bytes(nums)
            for h in _bytes_secret(raw):
                add(h)
            dec = "".join(chr(n) for n in nums if 32 <= n < 127)
            for h in _decoded_text_secret(dec):
                add(h)
    # Caesar shifted assignment text; separators in api_key and
    # api-key shapes stay put while their letters shift. The
    # shifted keyword substring search is 250 passes over the
    # text, so on large text it is skipped and the layer window
    # scan above, which checks distinct name tokens, carries
    # the caesar case instead.
    shifts = set()
    if len(text) > 262144 or ("=" not in text and ":" not in text):
        shifts = set()
        caesar_targets = ()
    else:
        caesar_targets = ("token", "secret", "password",
                          "apikey", "api_key", "api-key",
                          "private_key", "access_key",
                          "credential", "mnemonic",
                          "bearer", "authorization")
    for target in caesar_targets:
        for shift in range(1, 26):
            shifted = "".join(
                chr((ord(c) - 97 + shift) % 26 + 97)
                if "a" <= c <= "z" else c for c in target)
            if shifted in low:
                shifts.add(shift)
    for shift in shifts:
        sample = text[:262144]
        table = str.maketrans(
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "".join(chr((i - shift) % 26 + 97) for i in range(26)) +
            "".join(chr((i - shift) % 26 + 65) for i in range(26)))
        for h in _decoded_text_secret(sample.translate(table)):
            add(h)
    # xor with a single byte key, hex encoded
    hex_cands = [c for c, k, _d in candidates
                 if k == "std" and len(c) >= 32 and len(c) % 2 == 0
                 and re.fullmatch(r"[0-9a-fA-F]+", c)][:20]
    for cand in hex_cands:
        try:
            raw = bytes.fromhex(cand)
        except ValueError:
            continue
        for keyword in (b"token", b"secret", b"password", b"ghp_",
                        b"api_key", b"api-key", b"apikey",
                        b"private_key", b"access_key", b"credential",
                        b"mnemonic", b"API_KEY", b"API-KEY", b"TOKEN",
                        b"SECRET", b"PASSWORD"):
            for i in range(max(0, len(raw) - len(keyword) + 1)):
                key = raw[i] ^ keyword[0]
                if key and raw[i + 1] ^ key == keyword[1] and \
                        all(raw[i + j] ^ key == keyword[j]
                            for j in range(2, len(keyword))):
                    dec = bytes(b ^ key for b in raw)
                    for h in _bytes_secret(dec):
                        add(h)
                    break
    # reversed assignment or secret prefix text
    if any(k in low for k in ("nekot", "terces", "drowssap",
                               "yek_ipa", "_phg", "-ks", "aika",
                               "-----nigeb")):
        rev = text[::-1]
        for name in _pattern_hits(rev):
            if name not in ("aws_temp_key", "twilio_sid",
                            "hex_private_key", "telegram_token",
                            "discord_token"):
                add("reversed_" + name)
        if "secret_assignment" in scan_text(rev, 1):
            add("encoded_secret_assignment")
    return hits


_SPACED_NAME_FRAGMENTS = tuple(
    sep.join(word) for word in (
        "api", "secret", "password", "token", "credential",
        "passwd", "auth", "bearer", "mongo")
    for sep in (" ", ".", "_", "-"))


def _round49_hit(text):
    """Forms and transforms a plain assignment scan misses:
    tuple assignment, setattr, format or join built values,
    split across variables, xor bytes, caesar payloads, and
    Rust or Perl environ defaults."""
    if len(text) > 262144:
        return False
    # Tuple assignment: API_KEY, OTHER = "value", "x"
    for m in re.finditer(
            r"(?m)^[ \t]*([A-Za-z_][\w.]*(?:[ \t]*,[ \t]*"
            r"[A-Za-z_][\w.]*)+)[ \t]*=(?!=)[ \t]*"
            r"(.+)$", text):
        names = [n.strip().split(".")[-1]
                 for n in m.group(1).split(",")]
        vals = re.findall(r"[\"']([^\"'\n]{3,})[\"']", m.group(2))
        for name, val in zip(names, vals):
            if _is_secret_name(name) and _code_like_value(val) \
                    and not _is_placeholder(val):
                return True
    # setattr(cfg, "api_key", "value") and dict style setters
    for m in re.finditer(
            r"(?i)\b(?:setattr|object\.__setattr__|set_field|"
            r"set_property)\s*\([^,()]+,\s*[\"']"
            r"([A-Za-z][\w.-]{1,60})[\"']\s*,\s*"
            r"[\"']([^\"'\n]{3,})[\"']", text):
        if _is_secret_name(m.group(1)) and \
                _code_like_value(m.group(2)) and \
                not _is_placeholder(m.group(2)):
            return True
    for m in re.finditer(
            r"(?i)\b(?:globals|locals|vars)\s*\(\s*\)\s*\[\s*"
            r"[\"']([A-Za-z][\w.-]{1,60})[\"']\s*\]\s*=\s*"
            r"[\"']([^\"'\n]{3,})[\"']", text):
        if _is_secret_name(m.group(1)) and \
                _code_like_value(m.group(2)):
            return True
    # Format, join, percent and f-string built secret values
    for m in re.finditer(
            r"(?im)^[ \t]*[\"']?([A-Za-z][\w.-]{1,60})[\"']?"
            r"[ \t]*[:=][ \t]*(.+)$", text):
        name, rhs = m.group(1).split(".")[-1], m.group(2)
        if not _is_secret_name(name):
            continue
        if re.search(r"\.format\s*\(|\.join\s*\(|%\s*\(|"
                     r"f[\"']|format!\s*\(|String\.format|"
                     r"sprintf\s*\(", rhs):
            parts = re.findall(r"[\"']([^\"'\n]{2,})[\"']", rhs)
            joined = "".join(p for p in parts
                             if not re.fullmatch(r"[{}\d:._%sdfxX -]*", p))
            if len(joined) >= 10 and not _is_placeholder(joined):
                return True
    # Split across variables: A = "..."; B = "..."; API_KEY = A + B
    simple = {}
    for m in re.finditer(
            r"(?m)^[ \t]*([A-Za-z_]\w*)[ \t]*=[ \t]*"
            r"[\"']([^\"'\n]{3,})[\"'][ \t]*;?[ \t]*$", text):
        simple[m.group(1)] = m.group(2)
    if simple:
        for m in re.finditer(
                r"(?im)^[ \t]*([A-Za-z][\w.-]{1,60})[ \t]*[:=]"
                r"[ \t]*(.+)$", text):
            name, rhs = m.group(1).split(".")[-1], m.group(2)
            if not _is_secret_name(name) or name in simple:
                continue
            refs = re.findall(r"\b([A-Za-z_]\w*)\b", rhs)
            known = [simple[r] for r in refs if r in simple]
            if len(known) >= 2 and ("+" in rhs or "join" in rhs
                                    or "{" in rhs):
                joined = "".join(known)
                if len(joined) >= 12 and \
                        not _is_placeholder(joined):
                    return True
    # Xor bytes: bytes(b ^ 0x5A for b in b"...") and int lists
    if "^" in text:
        import ast as _ast
        for m in re.finditer(
                r"\^\s*(0x[0-9a-fA-F]+|\d{1,3})", text):
            key = int(m.group(1), 0)
            window = text[max(0, m.start() - 2000):
                          m.start() + 2000]
            raws = []
            for bm in re.finditer(
                    r"\bb(?:\"(?:[^\"\\]|\\.)*\"|"
                    r"'(?:[^'\\]|\\.)*')", window):
                try:
                    raws.append(_ast.literal_eval(bm.group(0)))
                except Exception:
                    pass
            for lm in re.finditer(r"\[([\d,\s]{30,})\]", window):
                nums = [int(x) for x in
                        re.findall(r"\d+", lm.group(1))]
                if len(nums) >= 8 and all(n <= 255 for n in nums):
                    raws.append(bytes(nums))
            for raw in raws:
                if len(raw) >= 8 and _bytes_secret(
                        bytes(b ^ key for b in raw)):
                    return True
    # Caesar payload: a quoted assignment under any shift
    if ('"' in text or "'" in text) and ("=" in text or ":" in text):
        payloads = []
        for qpat in (r'"([^"\n]{12,4096})"', r"'([^'\n]{12,4096})'"):
            payloads.extend(m.group(1)
                            for m in re.finditer(qpat, text))
        for payload in payloads[:40]:
            if "=" not in payload and ":" not in payload:
                continue
            if _secret_name_hit(payload):
                continue
            for shift in range(1, 26):
                dec = _caesar_shift(payload, shift)
                if _secret_name_hit(dec):
                    return True
    # Rust and Perl environ defaults
    for m in re.finditer(
            r"(?is)(?:env::var|env::var_os|std::env::var)\s*\(\s*"
            r"[\"']([A-Za-z][\w.-]{1,60})[\"']\s*\)\s*"
            r"\.\s*(?:unwrap_or|unwrap_or_else|unwrap_or_default)"
            r"\s*\((.{0,300}?)\)", text):
        vals = re.findall(r"[\"']([^\"'\n]{6,})[\"']", m.group(2))
        if vals and (_is_secret_name(m.group(1)) or
                     _high_entropy_value(vals[0])) and \
                not _is_placeholder(vals[0]):
            return True
    for m in re.finditer(
            r"\$ENV\s*\{\s*[\"']?([A-Za-z][\w.-]{1,60})[\"']?"
            r"\s*\}\s*(?://|\|\|)\s*[\"']([^\"'\n]{6,})[\"']",
            text):
        if (_is_secret_name(m.group(1)) or
                _high_entropy_value(m.group(2))) and \
                not _is_placeholder(m.group(2)):
            return True
    return False



def _round50_hit(text):
    """Round49 checker caps: prose and CSV secrets, encoded
    value forms, environ dumps and CI secret echo."""
    if len(text) > 262144:
        return False
    low = text.lower()
    # Markdown or prose: our key is `value`, password: value
    if any(k in low for k in ("key", "secret", "token",
                              "password", "credential")):
        for m in re.finditer(
                r"(?i)\b(?:api[_ ]?key|secret|token|password|"
                r"credential|key)\b[^\n`\"']{0,24}?"
                r"(?:is|:|=)\s*[`\"']"
                r"([A-Za-z0-9][A-Za-z0-9._/+\-]{11,})[`\"']",
                text):
            v = m.group(1)
            if not _is_placeholder(v) and (
                    _high_entropy_value(v) or
                    (len(v) >= 16 and any(c.isdigit() for c in v)
                     and any(c.isupper() for c in v)
                     and any(c.islower() for c in v))):
                return True
    # CSV or TSV header row naming a secret column
    if "," in text or "\t" in text:
        lines = [ln for ln in text.splitlines() if ln.strip()]
        for i, line in enumerate(lines[:50]):
            delim = "\t" if "\t" in line else ","
            cells = [c.strip().strip("\"'") for c in
                     line.split(delim)]
            secret_cols = [j for j, c in enumerate(cells)
                           if re.fullmatch(
                               r"[A-Za-z][A-Za-z0-9_.-]{1,60}", c)
                           and _is_secret_name(c)]
            if not secret_cols or len(cells) < 2:
                continue
            for row in lines[i + 1:i + 21]:
                vals = [c.strip().strip("\"'") for c in
                        row.split(delim)]
                if len(vals) != len(cells):
                    continue
                for j in secret_cols:
                    if j < len(vals) and len(vals[j]) >= 8 and \
                            " " not in vals[j] and \
                            _code_like_value(vals[j]) and \
                            not _is_placeholder(vals[j]):
                        return True
    # Tab separated secret name and value
    if "\t" in text:
        for m in re.finditer(
                r"(?m)^[ \t]*([A-Za-z][A-Za-z0-9_.-]{1,60})"
                r"\t+[\"']?([A-Za-z0-9][A-Za-z0-9._/+\-]{7,})",
                text):
            if _is_secret_name(m.group(1)) and \
                    _code_like_value(m.group(2)) and \
                    not _is_placeholder(m.group(2)):
                return True
    # Template literal split by empty or literal interpolation
    if "`" in text and "${" in text:
        for m in re.finditer(r"`([^`\n]{8,500})`", text):
            body = m.group(1)
            if "${" not in body:
                continue
            parts = re.split(r"\$\{[^}]*\}", body)
            joined = "".join(parts)
            if len(joined) >= 14 and \
                    not _is_placeholder(joined) and (
                    _high_entropy_value(joined) or
                    (any(c.isdigit() for c in joined) and
                     any(c.isupper() for c in joined) and
                     any(c.islower() for c in joined) and
                     " " not in joined)):
                return True
    # Char code and byte list encodings
    if any(k in low for k in ("fromcharcode", "bytes(",
                              "bytearray", "buffer.from",
                              "from_char_code")):
        for m in re.finditer(
                r"(?i)(?:String\.fromCharCode|fromCharCode|"
                r"bytes|bytearray|Buffer\.from|"
                r"String\.from_char_code)\s*\(?\s*\[?"
                r"((?:\s*(?:0x[0-9a-fA-F]+|\d{1,3})\s*,?){8,})",
                text):
            nums = [int(x, 0) for x in re.findall(
                r"0x[0-9a-fA-F]+|\d+", m.group(1))]
            if len(nums) >= 10 and all(32 <= n <= 126
                                       for n in nums):
                dec = "".join(chr(n) for n in nums)
                if not _is_placeholder(dec) and (
                        _high_entropy_value(dec) or
                        (any(c.isdigit() for c in dec) and
                         any(c.isupper() for c in dec) and
                         any(c.islower() for c in dec))):
                    return True
    # Array of single character strings
    if "[" in text and ("'" in text or '"' in text):
        for m in re.finditer(
                r"\[\s*(?:[\"'][^\"'\n][\"']\s*,\s*){9,}"
                r"[\"'][^\"'\n][\"']\s*\]", text):
            chars = re.findall(r"[\"']([^\"'\n])[\"']",
                               m.group(0))
            joined = "".join(chars)
            if len(joined) >= 10 and \
                    not _is_placeholder(joined) and (
                    _high_entropy_value(joined) or
                    (any(c.isdigit() for c in joined) and
                     any(c.isupper() for c in joined) and
                     any(c.islower() for c in joined))):
                return True
    # Spaced value after a secret name
    if " " in text and any(k in low for k in (
            "api", "secret", "token", "password", "key")):
        for m in re.finditer(
                r"(?im)^[ \t]*[\"']?([A-Za-z][A-Za-z0-9_.-]{1,60})"
                r"[\"']?[ \t]*[:=][ \t]*"
                r"((?:\S[ ]){9,}\S)[ \t]*$", text):
            joined = m.group(2).replace(" ", "")
            if _is_secret_name(m.group(1)) and \
                    len(joined) >= 10 and \
                    not _is_placeholder(joined):
                return True
    # Go two step getenv fallback
    if "getenv" in low or "lookupenv" in low:
        for m in re.finditer(
                r"(?is)([A-Za-z_]\w*)\s*:?=\s*"
                r"(?:os\.Getenv|os\.LookupEnv|Getenv)\s*\(\s*"
                r"[\"']([A-Za-z][A-Za-z0-9_]*)[\"']\s*\)"
                r"(.{0,600}?)\b\1\s*=\s*[\"']"
                r"([^\"'\n]{8,})[\"']", text):
            if (_is_secret_name(m.group(2)) or
                    _high_entropy_value(m.group(4))) and \
                    not _is_placeholder(m.group(4)):
                return True
    # Whole environ dump to output or log
    if any(k in low for k in ("environ", "process.env",
                              "os.environ", "getenv")):
        if re.search(
                r"(?i)\b(?:print|println|pprint|log|logging|"
                r"console\.log|console\.info|console\.debug|"
                r"fmt\.Println|fmt\.Printf|echo|cat)\b"
                r"[^\n]{0,80}?(?:os\.environ\b(?!\s*(?:\.get|\[))|"
                r"dict\s*\(\s*os\.environ\s*\)|"
                r"json\.dumps\s*\([^\n]*os\.environ|"
                r"process\.env\b(?!\s*[.\[]) |"
                r"os\.Environ\s*\(\s*\))", text.replace(
                    "process.env)", "process.env )")):
            return True
        if re.search(r"(?i)\bprint\s*\(\s*(?:dict\s*\(\s*)?"
                     r"os\.environ\s*\)?\s*\)", text) or \
                re.search(r"(?i)console\.log\s*\(\s*"
                          r"process\.env\s*\)", text) or \
                re.search(r"(?i)json\.dumps\s*\(\s*dict\s*\(\s*"
                          r"os\.environ\s*\)\s*\)", text):
            return True
    # CI secret echo and printenv with a mapped secret
    if "secrets." in low or "secrets[" in low:
        if re.search(r"(?i)\b(?:echo|printf|print|cat)\b"
                     r"[^\n]*\$\{\{\s*secrets[.\[]", text):
            return True
        if re.search(r"(?im)^[ \t-]*run\s*:.*\b"
                     r"(?:printenv|env|set|export\s+-p)\b",
                     text):
            return True
    return False


def _round51_hit(text):
    # Prose secret context with no separator: "Use token <value>
    # to deploy." Value must look high entropy, placeholders and
    # ordinary prose words pass.
    for m in re.finditer(
            r"(?i)\b(?:api[_ ]?key|access[_ ]?key|private[_ ]?key|"
            r"auth[_ ]?token|access[_ ]?token|token|secret|password|"
            r"passwd|credential)s?\b[ \t]+(?:is[ \t]+)?"
            r"[`\"']?([A-Za-z0-9][A-Za-z0-9_\-+/=]{23,})",
            text):
        v = m.group(1).rstrip(".,;")
        low = v.lower()
        if any(w in low for w in ("example", "placeholder", "your",
                                  "xxxx", "changeme", "redacted",
                                  "sample", "dummy", "testtest")):
            continue
        if len(set(v)) < 10:
            continue
        if any(c.isdigit() for c in v) and any(c.isalpha() for c in v) \
                and (any(c.isupper() for c in v)
                     or any(c in v for c in "_-+/")):
            return True
        if re.fullmatch(r"[0-9a-fA-F]{32,}", v):
            return True
    return False


def scan_text(text, _depth=0):
    if _depth == 0:
        # Homoglyph, leet and spaced or dotted secret names:
        # scan a normalized copy, original still scanned below.
        variants = []
        if not text.isascii():
            nfkc = unicodedata.normalize("NFKC", text)
            if nfkc != text:
                variants.append(nfkc)
            mapped = text.translate(_CONFUSE)
            if mapped != text:
                variants.append(mapped)
        if any(c in text for c in "\u200b\u200c\u200d\ufeff"):
            variants.append(re.sub(r"[\u200b\u200c\u200d\ufeff]",
                                   "", text))
        if (any(d in text for d in "0123456789@") and
                re.search(r"(?i)4p1|p455|53cr37|70k3n|k3y|cr3d|"
                          r"passw0rd|p@ss|t0ken|passw[0@]rd|"
                          r"s3cret|ap1[_-]?k3y|cr3d3nt1al",
                          text)):
            variants.append(text.translate(str.maketrans(
                "0134578@$", "oieastbas")))
        lower_probe = text.lower() if len(text) > 262144 else ""
        if (len(text) <= 262144 or any(
                frag in lower_probe
                for frag in _SPACED_NAME_FRAGMENTS)) and \
                re.search(r"[A-Za-z][._-][A-Za-z][._-][A-Za-z]|"
                          r"(?:[A-Za-z_] ){3,}[A-Za-z]", text):
            collapsed = re.sub(
                r"(?:[A-Za-z_][ ._-]){3,}[A-Za-z]",
                lambda m: re.sub(r"[ ._-]", "", m.group(0)), text)
            collapsed = collapsed.replace("apikey", "api_key")
            if collapsed != text and any(
                    k in collapsed.lower() for k in (
                        "api_key", "secret", "password", "token",
                        "credential")):
                variants.append(collapsed)
        if re.search(r"(?:\S ){11,}\S", text):
            despaced = re.sub(
                r"(?:\S ){11,}\S",
                lambda m: m.group(0).replace(" ", ""), text)
            despaced = despaced.replace("apikey", "api_key")
            if despaced != text and any(
                    k in despaced.lower() for k in (
                        "api_key", "secret", "password", "token",
                        "credential", "passwd", "ghp_",
                        "github_pat", "gho_", "ghu_", "ghs_",
                        "ghr_", "glpat", "xoxb", "xoxp",
                        "akia", "sk_live", "sk_test", "sk-",
                        "AIza", "hf_", "npm_", "pypi-")):
                variants.append(despaced)
        if re.search(r"(?:[A-Za-z0-9_]{4}-){4,}[A-Za-z0-9_]{2,}",
                     text):
            dedashed = re.sub(
                r"(?:[A-Za-z0-9_]{4}-){4,}[A-Za-z0-9_]+",
                lambda m: m.group(0).replace("-", ""), text)
            if dedashed != text and any(
                    k in dedashed.lower() for k in (
                        "ghp_", "github_pat", "gho_", "ghu_",
                        "ghs_", "ghr_", "glpat", "xoxb",
                        "xoxp", "akia", "sk_live", "sk_test",
                        "api_key", "secret", "password",
                        "token", "credential")):
                variants.append(dedashed)
        extra = []
        for variant in variants:
            for h in scan_text(variant, 1):
                if h not in extra:
                    extra.append(h)
        if extra:
            hits = scan_text(text, 1)
            for h in extra:
                if h not in hits:
                    hits.append(h)
            for h in _decoded_hits(text):
                if h not in hits:
                    hits.append(h)
            return hits
    # JSON unicode escapes in keys or values
    if "\\u" in text:
        text = re.sub(r"\\u([0-9a-fA-F]{4})",
                      lambda m: chr(int(m.group(1), 16)), text)
    hits = _pattern_hits(text)
    if _secret_name_hit(text):
        hits.append("secret_assignment")
    # A public key block is public material: its base64 body is
    # neither a mnemonic nor a secret blob. Private key blocks
    # still fail through the private_key pattern above.
    public_stripped = re.sub(
        r"-----BEGIN (?:[A-Z0-9 ]* )?(?:PUBLIC KEY|CERTIFICATE|"
        r"CERTIFICATE REQUEST)-----.*?"
        r"-----END (?:[A-Z0-9 ]* )?(?:PUBLIC KEY|CERTIFICATE|"
        r"CERTIFICATE REQUEST)-----",
        " ", text, flags=re.S) if (
            "PUBLIC KEY" in text or "CERTIFICATE" in text) else text
    if "ssh-" in public_stripped or "ecdsa-" in public_stripped \
            or "sk-" in public_stripped:
        public_stripped = re.sub(
            r"(?m)^[ \t]*(?:ssh-rsa|ssh-ed25519|ssh-dss|"
            r"ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com|"
            r"sk-ecdsa-sha2-nistp256@openssh\.com)[ \t]+"
            r"[A-Za-z0-9+/]{40,}={0,2}(?:[ \t]+[^\n]*)?$",
            " ", public_stripped)
    if _mnemonic_hit(public_stripped):
        hits.append("bare_mnemonic")
    if _base64_blob(public_stripped):
        hits.append("base64_blob")
    if _depth == 0:
        for h in _decoded_hits(public_stripped):
            if h not in hits:
                hits.append(h)
    if "secret_assignment" not in hits and _round49_hit(public_stripped):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and _round50_hit(public_stripped):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and _round51_hit(public_stripped):
        hits.append("secret_assignment")
    lower = text.lower()
    has_keyword = any(k in lower for k in (
        "token", "secret", "password", "passwd", "passcode", "pwd",
        "credential", "api", "auth", "key", "mnemonic", "dsn", "salt",
        "pepper", "bcrypt", "community", "keystore", "material",
        "database", "accountkey", "sharedaccess", "connection",
        "watchword", "countersign", "sesame", "psk", "dek",
        "kek", "bip39", "webhook", "codeword", "dbpass",
        "entry_code", "unlock_code", "reset_code",
        "invite_code", "confirmation_code", "magic", "code_word",
        "ed25519", "shared_phrase", "open_sesame", "bearer",
        "authorization", "mongo", "security_answer", "db_url",
        "db_uri", "redis_url", "redis_uri", "postgres_url",
        "mysql_url", "connection_url", "connection_uri"))
    code_ref = re.compile(
        r"(?:os\.environ(?:\.get)?\([^)]*\)|os\.environ\[[^]]*\]|"
        r"environ(?:\.get)?\([^)]*\)|getenv\([^)]*\)|"
        r"\$\{[A-Za-z_][A-Za-z0-9_]*\})")
    safe_exact = {"public_key", "publishable_key", "secret_santa",
                  "tokenizer", "token_count", "publickey"}
    label_suffix = ("_url", "_name", "_hint", "_env", "_path", "_label",
                    "_type", "_format", "_header", "_field", "_length",
                    "_size", "_count", "_id_name", "_version", "_id",
                    "_scheme", "_question", "_prompt", "_provider",
                    "_policy", "_algorithm", "_method", "_title",
                    "_level", "_recipe", "_layout", "_pool",
                    "_team", "_day", "_seconds", "_second",
                    "_minutes", "_minute", "_hours", "_hour",
                    "_ttl", "_duration", "_interval", "_expiry",
                    "_expiration", "_bond", "_bonds")
    assign_text = _assign_text(text)
    for m in (ASSIGN_RE.finditer(assign_text) if has_keyword else []):
        quoted, bare = m.group(1), m.group(2)
        value = (quoted or bare or "").strip()
        if re.match(r"(?i)[\"']?token_count[\"']?\s*[:=]",
                    m.group(0).strip()) or \
                "secret_name" in m.group(0).lower() and \
                re.search(r"\d{4}", value):
            continue
        if value.startswith("${") or re.fullmatch(
                r"\{\{\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\}\}",
                value) or value in (
                "your-api-key-here", "REPLACE_ME", "replace-me"):
            continue
        if _is_placeholder(value) or value.strip("),;").lower() in (
                "true", "false", "null", "none", "undefined",
                "bearer", "basic"):
            continue
        if re.match(r"(?i)pk_(?:live|test)_", value):
            continue
        # exact target name, never substring exemptions
        head = m.group(0)[:m.group(0).rfind(value)] if value \
            else m.group(0)
        nm = re.search(r"([A-Za-z_][A-Za-z0-9_.-]*)[^A-Za-z0-9_.-]*$",
                       head.strip(" \"'`"))
        name = (nm.group(1) if nm else "").lower().replace("-", "_")
        name = name.split(".")[-1]
        base_name = name
        while True:
            stripped = re.sub(r"(?:_v\d+|_\d+|\d+)$", "", base_name)
            if stripped == base_name or not stripped:
                break
            base_name = stripped
        if base_name in safe_exact or "publishable" in base_name:
            continue
        if _weak_fixture_value(base_name, value):
            continue
        if base_name.endswith(("_url", "_uri", "_dsn")) and \
                re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*://"
                             r"[^/@\s]+(?::\d+)?(?:/[^\s]*)?",
                             value):
            continue
        if value.isdigit() and re.search(
                r"(?:^|_)(?:max|min|limit|limits|budget|quota|cap)"
                r"(?:_|$)|_(?:limit|limits|budget|quota|cap|max|min)$",
                base_name):
            continue
        # Database and cache key compounds with an identifier
        # value name a column or slot, not a credential. A high
        # entropy value under the same name still fails below.
        if re.search(r"(?:^|_)(?:primary|foreign|sort|cache|"
                     r"partition|row|shard|index|lookup|grouping|"
                     r"cluster|composite|natural|surrogate|"
                     r"candidate|alternate|unique)_key$",
                     base_name) and re.fullmatch(
                r"[a-z][a-z0-9_./:-]*", value) and not \
                _high_entropy_value(value):
            continue
        # A connection uri or url without embedded credentials
        # is configuration, not a secret. An opaque value or a
        # credential bearing url under the same name still
        # fails, the latter through the credential url pattern.
        if base_name.endswith(("_uri", "_url", "_dsn")) and \
                re.fullmatch(
                    r"[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]+"
                    r"(?:/[^\s]*)?", value):
            continue
        if base_name.endswith(label_suffix):
            # label like values: a URL, env var name or hint text is
            # not a secret; a live looking token still is, except
            # title, level and recipe names which describe content
            if base_name.endswith(("_title", "_level", "_recipe")):
                continue
            if not (len(value) >= 16 and any(c.isdigit() for c in value)
                    and " " not in value and "/" not in value):
                continue
        if bare and re.match(
                r"(?:os\.environ\.get|os\.getenv|getenv|environ\.get)"
                r"\(\s*[\"'][A-Z0-9_]+[\"']\s*\)$", value):
            continue
        if quoted and (value.startswith(("+", "{")) or ".encode(" in value
                       or value.endswith(":")):
            continue
        if value.isdigit() and (base_name.endswith("_count")
                                or base_name.startswith("count_")
                                or len(value) < 6 or
                                (len(value) < 8 and not any(
                                    k in base_name for k in (
                                        "token", "secret", "key",
                                        "credential", "password")))):
            continue
        if re.fullmatch(r"(?i)key\s*[:=]\s*[\"'][^\"']{0,11}[\"']",
                        m.group(0).strip()):
            continue
        if re.fullmatch(r"(?i)key\s*:\s*[A-Za-z]+", m.group(0).strip()):
            continue
        if quoted and re.fullmatch(r"(.)\1{0,3}", value):
            continue
        if quoted and " " in value and not any(
                c.isdigit() for c in value) and name in (
                "key", "auth", "token_name", "secret_name"):
            continue
        if bare:
            inner = value[1:-1] if len(value) > 2 and \
                (value[0], value[-1]) in (("(", ")"), ("[", "]"),
                                          ("{", "}")) else value
            if inner != value and inner and not any(
                    c in inner for c in " \"'`,()"):
                value = inner
                bare = inner
            if re.fullmatch(r"[A-Za-z_][\w.]*\[[^]]*\]\)?", value):
                continue
            if value.startswith("[") or value.startswith("{") or \
                    value.startswith("("):
                seg = assign_text[m.start():m.start() + 600].split("\n")[0]
                close = min([x for x in (seg.find("]"), seg.find("}"))
                             if x != -1] or [len(seg)])
                seg = seg[:close + 1]
                lits = re.findall(r"[\"']([^\"']{12,})[\"']", seg)
                if not lits or all(re.fullmatch(r"[A-Z0-9_]+", x)
                                   for x in lits):
                    continue
                if value.startswith("(") and "(" in value[1:]:
                    continue
                hits.append("secret_assignment")
                break
        if bare and re.match(r"[\"'](.)\1{0,3}[\"']\*\d+", value):
            continue
        if bare and re.fullmatch(r"[A-Za-z_][\w.]*\([^)]*\)", value) \
                and not re.search(r"[\"']", value):
            continue
        if bare and re.match(r"(?:_b64|base64)\.b64encode\(", value):
            continue
        end = assign_text.find("\n", m.start())
        line = assign_text[m.start():end if end != -1 else len(assign_text)]
        window = assign_text[m.start():m.start() + 600]
        default_lits = re.findall(
            r"(?:\bor\b|\belse\b|\|\||\?\?|\?[^:\n]*:)"
            r"\s*[\"']([^\"']{6,})[\"']|"
            r"(?:environ|getenv)[^\n]*,\s*[\"']([^\"']{6,})[\"']",
            line) + re.findall(
            r"(?:\bor\b|\|\||\?\?)\s*\n\s*[\"']([^\"']{6,})[\"']",
            window)
        if any(not _is_placeholder(a or b)
               for a, b in [(x, "") if isinstance(x, str)
                            else x for x in default_lits]):
            hits.append("secret_assignment")
            break
        if bare and code_ref.fullmatch(value):
            continue
        if re.fullmatch(r"(?i)(?:config|settings|self\.config|"
                        r"app\.config)(?:\.[A-Za-z_]\w*)+", value) or \
                re.fullmatch(r"(?i)(?:var|local|module|data|"
                             r"vault_[A-Za-z0-9_]*|ansible_vault)"
                             r"(?:\.[A-Za-z_]\w*)+", value) or \
                re.fullmatch(r"\{\{\s*[A-Za-z_]\w*"
                             r"(?:\.[A-Za-z_]\w*)*\s*\}\}", value):
            continue
        if bare and re.match(
                r"(?:re\.|dict\(|list\(|set\(|tuple\(|int\(|str\(|"
                r"bool\(|float\(|len\(|json\.|hashlib\.|os\.path\.|"
                r"Path\(|process\.env|import\.meta\.env|config\.get|"
                r"vault\.|os\.getenv|getenv\(|settings\.|"
                r"System\.getenv|ENV\[|\$_ENV|os\.environ|"
                r"secrets\.token_|re\.compile|_b64\.b64encode|headers\.get)",
                value):
            # judge literal arguments: a literal default is a secret
            if not re.match(r"(?:config\.get|headers\.get|vault\.|"
                            r"settings\.(?:load|get))", value):
                continue
            seg = window
            paren = seg.find("(")
            if paren != -1:
                depth, quote, end = 0, "", len(seg)
                for idx in range(paren, len(seg)):
                    ch = seg[idx]
                    if quote:
                        if ch == quote:
                            quote = ""
                    elif ch in "\"'":
                        quote = ch
                    elif ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                        if depth == 0:
                            end = idx + 1
                            break
                seg = seg[:end]
            lits = re.findall(r"[\"']([^\"']*)[\"']", seg)
            pool = lits[1:] if len(lits) >= 2 else lits
            live = [x for x in pool if x not in ALLOW_VALUES and
                    len(x) >= 7 and
                    not re.fullmatch(r"[A-Z][A-Z0-9_]{2,}", x) and
                    not re.fullmatch(r"[a-z]+/[a-z0-9.+-]+", x)]
            if live and (len(lits) >= 2 or len(live[0]) >= 12):
                hits.append("secret_assignment")
                break
            continue
        if bare and re.fullmatch(r"[A-Za-z_][\w.]*\)?:?", value):
            # code reference only when it does not look live: no
            # digit and plain snake or dotted lowercase path
            if not any(c.isdigit() for c in value) and (
                    value == value.lower() or value == value.upper()) \
                    and len(value) < (24 if ("_" in value or
                                             "." in value) else 16):
                continue
            if value.startswith(("self.", "cls.")) and \
                    not any(c.isdigit() for c in value):
                continue
        hits.append("secret_assignment")
        break
    if "secret_assignment" not in hits and has_keyword:
        for gate, rx in (("<" in text, XML_RE),
                         ("(" in text, SETTER_RE),
                         ("env" in lower or "arg" in lower,
                          ENV_SPACE_RE),
                         (any(k in lower for k in (
                             "password", "passphrase", "mnemonic")),
                          PASSPHRASE_RE),
                         ("variable" in lower, TF_DEFAULT_RE)):
            if not gate:
                continue
            for m in rx.finditer(text):
                if _is_placeholder(m.group(1)):
                    continue
                benign_name = False
                for ident in re.findall(r"[A-Za-z][A-Za-z0-9_-]*", m.group(0)):
                    base = ident.lower()
                    if base.startswith(("set_", "with_")):
                        base = base.split("_", 1)[1]
                    while True:
                        stripped = re.sub(r"(?:_v\d+|_\d+|\d+)$", "", base)
                        if stripped == base or not stripped:
                            break
                        base = stripped
                    if base in safe_exact or base.endswith(label_suffix):
                        benign_name = True
                if benign_name and not (len(m.group(1)) >= 16 and any(c.isdigit() for c in m.group(1)) and " " not in m.group(1)):
                    continue
                hits.append("secret_assignment")
                break
            if "secret_assignment" in hits:
                break
    if has_keyword and "secret_assignment" not in hits and \
            "name:" in lower and re.search(
            r"(?is)name:\s*[A-Za-z0-9_-]*(?:token|secret|api[_-]?key|"
            r"password)[A-Za-z0-9_-]*\s*\n\s*value:\s*\S{12,}", text):
        hits.append("secret_assignment")
    if has_keyword and "secret_assignment" not in hits and \
            ("\"" in text or "'" in text) and "=" in text and \
            re.search(
            r"(?i)(?:api[_-]?key|secret|token|password)[A-Za-z0-9_-]{0,40}"
            r"\s*=\s*(?:\(\s*)?[\"\'][^\"\']{3,}[\"\']\s*"
            r"(?:\+\s*)?[\"\'][^\"\']{3,}[\"\']", text) and not re.search(
            r"(?i)_KEYS\s*=", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and \
            ("[" in text or "{" in text) and any(
            k in lower for k in ("tokens", "secrets", "api_keys")) and \
            re.search(
            r"(?is)(?:tokens|secrets|api_keys)\s*[:=]\s*[\[\{][^\]\}]{0,2000}"
            r"[\"'][^\"']{12,}[\"']", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and \
            "(" in text and ("\"" in text or "'" in text) and \
            re.search(
            r"(?is)(?:token|secret|api[_-]?key|password|[_-]key|Key)"
            r"[A-Za-z0-9_-]{0,40}\s*[:=]\s*\(\s*[\"'][^\"']{12,}[\"']",
            text) and not re.search(r"(?i)_KEYS\s*=", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and "name:" in lower and \
            "value:" in lower and re.search(
            r"(?is)(?:value:\s*[\"']?\S{12,}[\"']?\s*\n\s*"
            r"-?\s*name:\s*[\"']?[A-Za-z0-9_-]{0,40}"
            r"(?:token|secret|key|password)|"
            r"name:\s*[\"']?[A-Za-z0-9_-]{0,40}(?:token|secret|key|password)"
            r"[A-Za-z0-9_-]{0,40}[\"']?\s*\n\s*value:\s*[\"']?\S{12,})",
            text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and \
            ("atob" in lower or "b64decode" in lower) and re.search(
            r"(?i)(?:atob|b64decode|base64\.b64decode)\s*\(\s*"
            r"[\"'][A-Za-z0-9+/=_-]{16,}[\"']", text):
        hits.append("secret_assignment")

    if "secret_assignment" not in hits and has_keyword and \
            ("\"" in text or "'" in text or "`" in text) and any(
            k in text for k in ("||", "??", "?", ":", " or ", "else")):
        for m in re.finditer(
            r"(?is)([A-Za-z0-9_-]*(?:token|secret|api[_-]?key|password|credential)[A-Za-z0-9_-]*)"
            r"[^\n]{0,200}?(?:\|\||\?\?|\bor\b|\belse\b|\?|:)"
            r"\s*[\"'`]([^\"'`]{6,})[\"'`]", text):
            base = m.group(1).lower()
            while True:
                stripped = re.sub(r"(?:_v\d+|_\d+|\d+)$", "", base)
                if stripped == base or not stripped:
                    break
                base = stripped
            if (base in safe_exact or base.endswith(label_suffix)) and not (len(m.group(2)) >= 16 and any(c.isdigit() for c in m.group(2)) and " " not in m.group(2)):
                continue
            hits.append("secret_assignment")
            break
    if "secret_assignment" not in hits and has_keyword:
        for lm in re.finditer(
                r"[A-Za-z_][A-Za-z0-9_.-]{80,}", text):
            ident = lm.group(0).lower()
            if any(k in ident for k in ("token", "secret", "password",
                                         "api_key", "apikey", "key")):
                tail = text[lm.end():lm.end() + 120]
                if re.match(r"[^\n]{0,40}?(?:=|:|:=|=>)\s*"
                            r"(?:[\"'`][^\"'`]{5,}[\"'`]|\S{7,})",
                            tail):
                    hits.append("secret_assignment")
                    break
    if "secret_assignment" not in hits and has_keyword and \
            "[" in text and ("\"" in text or "'" in text) and \
            re.search(
            r"(?is)(?:token|secret|api[_-]?key|password)\w{0,40}\s*[:=]\s*"
            r"\[\s*[\"'][^\"']{3,}[\"']\s*,\s*[\"'][^\"']{3,}[\"']",
            text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and any(
            k in lower for k in
            ("curl", "mysql", "sshpass", "machine", "apr1", "set -ux",
             "redis", "$2",
             "insert", "&")) and re.search(
            r"(?is)(?:curl\b[^\n]*?(?:\s-u\s*|\s--user[= ])[^\s:]+:[^\s]{8,}|"
            r"mysql\b[^\n]*?\s-p\S{8,}|sshpass\s+-p\s*\S{8,}|"
            r"machine\s+\S+\s+login\s+\S+\s+password\s+\S{8,}|"
            r"\w+:\$apr1\$\S+|\w+:\$2[aby]\$\S+|"
            r"redis://:\S{8,}@|set\s+-Ux\s+\w{0,40}"
            r"(?:TOKEN|SECRET|PASSWORD|API_KEY)\w{0,40}\s+\S{8,}|"
            r"insert\s+into\s+[\w.]+\s+values\s*\([^)]*"
            r"[\"'][^\"']{12,}[\"']|"
            r"(?:token|secret|password|api[_-]?key)\w{0,40}\s*:\s*"
            r"\*\w+\s*$)", text):
        # yaml anchor reference alone is not a literal; require the
        # anchor definition elsewhere in the same text. Doc curl or
        # redis credentials on example or localhost hosts pass, the
        # same credential on a real host fails.
        curl_creds = re.findall(
            r"(?im)^.*curl\b[^\n]*?(?:\s-u\s*|\s--user[= ])"
            r"[^\s:]+:([^\s]{4,})[^\n]*$", text)
        redis_creds = re.findall(r"redis://:([^@\s]{4,})@([^/\s:]+)",
                                 text)
        weak = ("secret", "password", "pass", "passwd", "admin",
                "postgres", "redis", "root", "user", "changeme",
                "example")
        doc_only = bool(curl_creds or redis_creds) and all(
            _is_placeholder(c) or (c.lower() in weak and _doc_host(
                (re.search(r"https?://([^/\s]+)", line) or
                 [None, ""])[1]))
            for c, line in [(c, next((ln for ln in text.splitlines()
                                      if c in ln), ""))
                            for c in curl_creds]) and all(
            _is_placeholder(pw) or (pw.lower() in weak and
                                    _doc_host(h))
            for pw, h in redis_creds) and not re.search(
            r"(?is)(?:mysql\b|sshpass|machine\s+\S+\s+login|"
            r"\$apr1\$|\$2[aby]\$|insert\s+into|set\s+-Ux)", text)
        if doc_only:
            pass
        elif not re.search(r"(?is)(?:token|secret|password|api[_-]?key)"
                         r"\w{0,40}\s*:\s*\*\w+\s*$", text) or \
                re.search(r"&\w+\s+\S{8,}", text):
            hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and any(
            k in lower for k in ("insert", "setenv", "set $", "&")) and \
            re.search(
            r"(?is)(?:insert\s+into\s+[\w.]+\s*\([^)]*"
            r"(?:token|secret|password|api[_-]?key)[^)]*\)\s*values"
            r"\s*\([^)]*[\"'][^\"']{8,}[\"']|"
            r"\bset\s+\$\w{0,40}(?:token|secret|password)\w{0,40}\s+\S{8,}|"
            r"\bSetEnv\s+\w{0,40}(?:TOKEN|SECRET|PASSWORD|API_KEY)\w{0,40}"
            r"\s+\S{8,}|"
            r"(?:token|secret|password|api[_-]?key)\w{0,40}\s*:\s*"
            r"&\w+\s+\S{8,})", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and \
            ('"' in text or "'" in text) and re.search(
            r"(?i)(?:token|secret|api[_-]?key|password)"
            r"\s+[\"'][^\"']{12,}[\"']", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and any(
            k in lower for k in ("define", "set ", "set\t", "set(")) and \
            re.search(
            r"(?i)(?:define\s*\(\s*[\"'][^\"']*"
            r"(?:token|secret|api[_-]?key|password)[^\"']*[\"']\s*,\s*"
            r"[\"'][^\"']{8,}[\"']|"
            r"-define\s*\(\s*[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD)"
            r"[A-Za-z0-9_]*\s*,\s*(?:<<)?[\"'][^\"']{8,}[\"']|"
            r"set\s+(?:-x|-gx|-g|-U|--export)\s+"
            r"[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)"
            r"[A-Za-z0-9_]*\s+\S{8,}|"
            r"set\s*\(\s*[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|API_KEY)"
            r"[A-Za-z0-9_]*\s+[\"']?[^\"')\s]{8,}|"
            r"(?:token|secret|api[_-]?key|password)\s+[\"'][^\"']{12,}[\"'])",
            text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and has_keyword and \
            ("add_argument" in lower or "click" in lower or
             "option" in lower):
        for m in re.finditer(
                r"(?is)(?:add_argument|click\.option|@click\.option|"
                r"option)\s*\((.{0,600}?)\)", text):
            args = m.group(1)
            nm = re.search(
                r"[\"']--?([A-Za-z0-9_-]*(?:token|secret|password|"
                r"passwd|api[_-]?key|credential|auth)[A-Za-z0-9_-]*)"
                r"[\"']", args, re.I)
            dm = re.search(
                r"default\s*=\s*[\"']([^\"']{5,})[\"']", args)
            if nm and dm and not _is_placeholder(dm.group(1)):
                hits.append("secret_assignment")
                break
    if "secret_assignment" not in hits and has_keyword and \
            ("<" in text or "password" in lower):
        # XML or prose text: password followed by a literal value,
        # Maven dotted property element, sha512 crypt entry
        if "<" in text and re.search(
                r"(?is)<[A-Za-z0-9_.-]*(?:api[._-]?key|secret|token|"
                r"password|credential)[A-Za-z0-9_.-]*>\s*"
                r"([^<\s]{5,})\s*<", text) and not re.search(
                r"(?is)>\s*(?:\$\{|\{\{|<)", text):
            for m in re.finditer(
                    r"(?is)<([A-Za-z0-9_.-]+)>\s*([^<\s]{5,})\s*</",
                    text):
                if _is_secret_name(m.group(1)) or re.search(
                        r"(?i)api[._-]?key|secret|token|password|"
                        r"credential", m.group(1)):
                    if not _is_placeholder(m.group(2)) and \
                            _code_like_value(m.group(2)):
                        hits.append("secret_assignment")
                        break
        if "secret_assignment" not in hits and any(
                k in lower for k in ("password", "passwd",
                                     "passphrase", "api", "secret",
                                     "token")):
            for m in re.finditer(
                    r"(?i)\b(?:password|passwd|passphrase|api[_ ]?key|"
                    r"secret|token)\s+(?:is\s+)?[\"']?"
                    r"([A-Za-z0-9][A-Za-z0-9._/+\-]{5,})", text):
                val = m.group(1).rstrip(".,;")
                if not _is_placeholder(val) and val.lower() not in (
                        "required", "invalid", "incorrect", "expired",
                        "changed", "reset", "stored", "hashed",
                        "encrypted", "visible", "hidden", "empty",
                        "missing", "unknown", "correct", "wrong",
                        "strong", "weak", "secure", "private",
                        "public", "shared", "unique", "random",
                        "generated", "optional", "mandatory",
                        "needed", "necessary", "available",
                        "protected", "field", "input", "form",
                        "policy", "manager", "reset", "recovery",
                        "strength", "length", "hint", "label",
                        "authentication", "verification", "check",
                        "change", "update", "entry", "prompt") and \
                        (any(c.isdigit() for c in val) or
                         (any(c.isupper() for c in val) and
                          any(c.islower() for c in val)) or
                         len(val) >= 10):
                    hits.append("secret_assignment")
                    break
    if "secret_assignment" not in hits and "$6$" in text and \
            re.search(r"\$6\$(?:rounds=\d+\$)?[A-Za-z0-9./]{4,}\$"
                      r"[A-Za-z0-9./]{20,}", text):
        hits.append("secret_assignment")
    if "secret_assignment" not in hits and ":" in text and \
            re.search(r":\d{1,5}:|:\*:", text):
        # pgpass body: host:port:database:user:password
        for pm in re.finditer(
                r"(?m)^([^:\s#]{1,80}):(\d{1,5}|\*):([^:\s]{1,80}):"
                r"([^:\s]{1,80}):([^:\s]{6,})\s*$", text):
            if not _is_placeholder(pm.group(5)) and \
                    pm.group(5).lower() not in ("password",):
                hits.append("secret_assignment")
                break
    if "secret_assignment" not in hits and has_keyword and \
            " is " in lower and any(
            k in lower for k in ("password", "passphrase", "api",
                                 "secret", "token")):
        # prose: the password is X for the server
        for pm in re.finditer(
                r"(?i)\b(?:password|passphrase|api[_ ]?key|secret|"
                r"token)\s+is\s+[\"']?([^\s\"']{6,})", text):
            val = pm.group(1).rstrip(".,;")
            if not _is_placeholder(val) and val.lower() not in (
                    "required", "invalid", "incorrect", "expired",
                    "changed", "reset", "stored", "hashed", "encrypted",
                    "visible", "hidden", "empty", "missing", "unknown",
                    "correct", "wrong", "strong", "weak", "secure",
                    "private", "public", "shared", "unique", "random",
                    "generated", "optional", "mandatory", "needed",
                    "necessary", "available", "protected", "not",
                    "never", "always", "usually", "typically") and \
                    (any(c.isdigit() for c in val) or
                     (any(c.isupper() for c in val) and
                      any(c.islower() for c in val)) or len(val) >= 10):
                hits.append("secret_assignment")
                break
    if "secret_assignment" not in hits and has_keyword and any(
            k in lower for k in ("assign", "setenv", "->")) and \
            re.search(
            r"(?i)(?:assign\s*\(\s*[\"'][^\"']*"
            r"(?:token|secret|api[_-]?key|password)[^\"']*[\"']\s*,\s*"
            r"[\"'][^\"']{6,}[\"']|"
            r"Sys\.setenv\s*\([^)]*"
            r"(?:TOKEN|SECRET|API_KEY|PASSWORD)[A-Za-z0-9_]*\s*=\s*"
            r"[\"'][^\"']{6,}[\"']|"
            r"[\"'][^\"']{6,}[\"']\s*->\s*[A-Za-z0-9_.]*"
            r"(?:token|secret|api[_-]?key|password))", text):
        hits.append("secret_assignment")
    return list(dict.fromkeys(hits))


def _utf_keyword_hits(data):
    """UTF-16 and UTF-32 secret text, gated by encoded keyword byte
    search so random binary never pays for eight full decodes."""
    hits = []
    if len(data) > 8388608:
        hits.append("binary_scan_truncated")
    sample = data[:8388608]
    for enc in ("utf-16le", "utf-16be", "utf-32le", "utf-32be"):
        found = False
        for kw in ("token", "secret", "password", "ghp_", "sk-",
                   "akia", "eyj", "api_key"):
            if kw.encode(enc) in sample or \
                    kw.upper().encode(enc) in sample:
                found = True
                break
        if not found:
            continue
        for off in (0, 1):
            decoded = sample[off:].decode(enc, "replace")
            if not any(k in decoded.lower() for k in
                       ("token", "secret", "password", "key",
                        "ghp_", "sk-", "akia", "eyj")):
                continue
            for h in scan_text(decoded):
                if h not in hits:
                    hits.append(h)
    return hits


def scan_bytes(data):
    if data[:2] == b"PK" or data[:3] == b"BZh" or \
            data[:6] == b"\xfd7zXZ\x00" or \
            (len(data) > 262 and data[257:262] == b"ustar"):
        hits = _archive_hits_data(data, 0)
        if hits:
            return hits
    if data[:2] == b"\x1f\x8b":
        hits = _archive_hits_data(data, 0)
        if hits:
            return hits
    if data[:1] == b"\x78" or data[:2] == b"\x1f\x8b":
        hits = _bytes_secret(data)
        if hits:
            return hits
    sample = data[:8192]
    printable = sum(1 for b in sample
                    if b in (9, 10, 13) or 32 <= b < 127)
    binary = len(data) > 1024 and sample and \
        printable / len(sample) < 0.85
    if binary:
        hits = []
        # plain secret shapes embedded in binary, byte regex only
        for pat in (rb"gh[pousr]_[A-Za-z0-9]{30,}",
                    rb"github_pat_[A-Za-z0-9_]{30,}",
                    rb"sk-(?:proj-)?[A-Za-z0-9_-]{30,}",
                    rb"AKIA[0-9A-Z]{16}", rb"ASIA[0-9A-Z]{16}",
                    rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY",
                    rb"xox[baprs]-[A-Za-z0-9-]{10,}",
                    rb"AIza[A-Za-z0-9_-]{30,}",
                    rb"glpat-[A-Za-z0-9_-]{16,}"):
            if re.search(pat, data):
                hits.append("binary_secret_shape")
                break
        m = re.search(
            rb"(?i)(?:api[_-]?key|secret|token|password|credential)"
            rb"[A-Za-z0-9_-]{0,40}\s*[:=]\s*[\"']?"
            rb"([A-Za-z0-9_\-]{8,})", data)
        if m and not _is_placeholder(
                m.group(1).decode("utf-8", "ignore")):
            hits.append("secret_assignment")
        if b"://" in data:
            text = data.decode("utf-8", "ignore")
            for h in _pattern_hits(text):
                if h in ("credential_url", "token_user_url") and \
                        h not in hits:
                    hits.append(h)
        for h in _utf_keyword_hits(data):
            if h not in hits:
                hits.append(h)
        if data[:1] == b"\x78" or data[:2] == b"\x1f\x8b":
            for h in _bytes_secret(data):
                if h not in hits:
                    hits.append(h)
        # encoded payloads embedded in binary
        for idx, cm in enumerate(re.finditer(
                rb"[A-Za-z0-9+/=_-]{24,8192}", data)):
            if idx >= 500:
                break
            cand = cm.group(0).decode("ascii", "ignore")
            for raw in _candidate_raws(cand):
                for h in _bytes_secret(raw):
                    if h not in hits:
                        hits.append(h)
        return hits
    text = data.decode("utf-8", "replace")
    hits = scan_text(text)
    if any(c in text for c in "\"'`+\\"):
        compact = text.translate(_COMPACT_DELETE)
        compact_lower = compact.lower() if len(text) > 262144 \
            else ""
        if len(text) <= 262144 or any(
                k in compact_lower for k in (
                    "ghp_", "gho_", "github_pat_", "sk-", "akia",
                    "asia", "eyj", "xox", "glpat-", "npm_",
                    "pypi-", "hf_", "gsk_", "sbp_", "xai-",
                    "pplx-", "age-secret", "-----begin", "sg.",
                    "dop_v1_", "lin_api_", "token", "secret",
                    "password", "api_key", "apikey")):
            pattern_names = _pattern_hits(compact)
        else:
            pattern_names = []
        for name in pattern_names:
            if name in ("credential_url", "basic_auth", "bearer",
                        "query_secret", "token_user_url"):
                continue
            if name not in hits:
                hits.append(name)
        if "secret_assignment" not in hits and "+" in text and \
                any(k in compact_lower or k in text.lower()
                    for k in ("token", "secret",
                              "password", "api")) and \
                re.search(r"(?i)[A-Za-z0-9_-]{0,40}"
                          r"(?:api[_-]?key|secret|token|password)"
                          r"[A-Za-z0-9_-]{0,40}=[A-Za-z0-9_\-]{12,}",
                          compact) and re.search(
                r"(?i)(?:api[_-]?key|secret|token|password)"
                r"[A-Za-z0-9_-]*\s*=\s*[\"'][^\"']*[\"']\s*\+",
                text):
            hits.append("secret_assignment")
    if b"\x00" in data:
        for h in _utf_keyword_hits(data):
            if h not in hits:
                hits.append(h)
    return hits


def redact(text):
    for _name, rx in SECRET_PATTERNS:
        text = rx.sub("REDACTED", text)
    text = ASSIGN_RE.sub("REDACTED", text)
    text = re.sub(r"(?i)(password|passphrase|mnemonic|secret|token)"
                  r"\s*[:=].*", r"\1=REDACTED", text)
    text = re.sub(r"(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
                  r"[A-Za-z0-9_-]{24,}", "REDACTED", text)
    return text


_COMPACT_DELETE = str.maketrans("", "", "\"'`+\\ \t\n\r\x0b\x0c")


_CONFUSE = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u03b1": "a",
    "\u03bf": "o", "\u03b5": "e", "\u03c1": "p", "\u03c4": "t",
    "\u03bd": "v", "\u03ba": "k", "\u03c7": "x",
})


def _confusable_risky(lower):
    if lower.isascii():
        return False
    mapped = lower.translate(_CONFUSE)
    return any(fnmatch.fnmatchcase(mapped, p) for p in RISKY_BASENAME)


def _count_files(dirpath):
    total = 0
    for _dp, dirnames, filenames in os.walk(dirpath, followlinks=False):
        keep = []
        for d in dirnames:
            if os.path.islink(os.path.join(_dp, d)):
                total += 1
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in filenames:
            try:
                mode = os.lstat(os.path.join(_dp, f)).st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                total += 1
    return total


_BENIGN_DESCRIPTORS = {
    "guide", "utils", "util", "rotation", "example", "sample",
    "readme", "features", "feature", "policy", "page", "decoder",
    "economics", "strength", "consent", "form", "funding",
    "strategy", "flow", "notes", "note", "timeout", "recap",
    "recipe", "design", "library", "explained", "bond", "bonds",
    "plan", "manager", "ui", "connect", "effects", "effect",
    "school", "education", "format", "management", "sharing",
    "theory", "technique", "device", "architecture", "concepts",
    "concept", "class", "science", "input", "santa", "count",
    "overview", "intro", "introduction", "tutorial", "docs",
    "documentation", "reference", "handbook", "manual", "lesson",
    "lessons", "course", "article", "story", "dom", "truck",
    "handler", "service", "middleware", "controller", "component",
    "hook", "provider", "context", "reducer", "validator",
    "checker", "helper", "helpers", "common", "types", "schema",
    "model", "view", "screen", "widget", "button", "dialog",
    "banner", "header", "footer", "layout", "theme", "style",
    "styles", "fixtures",
    "diagram", "chart", "graph", "table",
    "list", "detail", "details", "summary", "report", "review",
    "analysis", "background", "basics", "advanced",
    "fundamentals", "principles", "patterns", "practices",
    "checklist", "faq", "glossary", "index", "catalog",
    "directory", "listing", "gallery", "showcase", "demo",
    "playground", "exercise",
    "exercises", "quiz", "exam", "study", "learning", "training",
    "workshop", "seminar", "lecture", "chapter", "section",
    "part", "volume", "edition", "version", "release", "changelog",
    "roadmap", "vision", "mission", "culture", "team",
    "about", "contact", "support", "help", "faq", "pricing",
    "features", "benefits", "solutions", "products", "services",
    "industries", "customers", "partners", "careers", "jobs",
    "press", "media", "news", "blog", "events", "community",
    "forum", "discussion", "chat", "message", "notification",
    "alert", "reminder", "calendar", "schedule", "task", "todo",
    "project", "workspace", "account",
    "setup",
    "restore",
    "member",
    "privacy",
    "monitor", "metric",
    "metrics", "analytics", "insight", "insights", "trend",
    "trends", "forecast", "prediction", "recommendation",
    "music", "playlist", "concert", "album", "bedroom", "bathroom",
    "success", "public",
    "garden", "flowers", "plants", "baking", "cooking", "kitchen",
    "tips", "picnic", "party", "algorithm", "time", "method",
}


def _risky_entry(base):
    """Risky by token class with word boundaries. A secret bearing
    token alone, as a secret phrase, or with a data bearing
    extension fails. The same token with a descriptive topic,
    documentation or UI descriptor passes, and source code modules
    named after a concept pass: content scanning still gates any
    secret inside. Substrings never count: secretary, tokenizer,
    passwordless and seedling are not secret, token, password or
    seed."""
    if base in RISKY_ALLOW:
        return False
    stem, dot, ext = base.rpartition(".")
    toks = [t for t in re.split(r"[^a-z0-9]+", base) if t]
    stem_toks = [t for t in re.split(r"[^a-z0-9]+", stem) if t] \
        if dot and stem else toks
    if stem in ("seedling", "dump_truck", "shadow_dom", "tokenizer",
                "wallet_ui", "secretary", "tokenomics",
                "signing_date", "signingdate", "public_key",
                "publishable_key", "keys_to_success"):
        return False
    # dotted segment class: cert.pfx.old, prod.tfvars.bak,
    # data.db-journal, appsettings.Production.json.bak
    segments = [seg for seg in re.split(r"[^a-z0-9]+", base) if seg]
    if any(seg in ("pfx", "p12", "tfvars", "tfstate", "kdbx", "ovpn",
                   "keystore", "jks", "keytab", "ppk", "appsettings",
                   "journal", "wal", "shm") for seg in segments):
        return True
    if ext in ("bak", "old", "orig", "save", "swp") and len(toks) > 1:
        return True
    if "db" in segments and ext in ("journal", "wal", "shm", "bak",
                                     "old"):
        return True
    if base in ("local_settings.py", "settings.py"):
        return base == "local_settings.py"
    code_ext = ext in ("py", "js", "ts", "tsx", "jsx", "rs", "go",
                       "java", "rb", "php", "cs", "cpp", "c", "h",
                       "swift", "kt", "scala", "lua", "pl", "ex",
                       "erl", "hs", "ml", "vue", "svelte")
    if base.startswith(("test_", "test-")) and code_ext:
        return False
    descriptor = bool(_BENIGN_DESCRIPTORS.intersection(toks)) or \
        "passwordless" in toks
    bad = {"secret", "secrets", "token", "tokens", "password",
           "passwords", "passwd", "credential", "credentials",
           "auth", "session", "private", "apikey", "keystore",
           "mnemonic", "wallet", "bearer", "jwt", "oauth", "ssh",
           "signing", "cookie", "cookies", "encryption", "master",
           "deploy", "vault", "login", "otp", "passphrase",
           "recovery", "seed", "key", "keys", "netrc", "htpasswd",
           "pgpass", "signingkey", "privatekey", "docker",
           "verification", "kubeconfig", "shadow", "dump",
           "refresh", "authenticator", "totp", "2fa", "backup",
           "cnf"}
    bad_toks = [t for t in stem_toks if t in bad]
    pairs = set(zip(toks, toks[1:]))
    secret_phrase = bool(pairs.intersection(
        {("api", "key"), ("token"), ("client", "secret"),
         ("webhook", "secret"), ("private", "key"),
         ("master", "key"), ("signing", "key"), ("ssh", "key"),
         ("encryption", "key"), ("deploy", "key"),
         ("recovery", "phrase"), ("refresh", "token"),
         ("auth", "token"), ("session", "token"),
         ("verification", "code"), ("service", "account"),
         ("key"), ("secret", "key")}))
    # benign compound heads whose substring matches a risky pattern
    # (tokenizer_config.json, secretary.json): exact token only, and
    # never alongside a secret token or phrase
    if not bad_toks and not secret_phrase and any(
            t in ("tokenizer", "secretary", "tokenomics", "seedling")
            for t in toks):
        return False
    if base.startswith(("password_list", "passwords_list",
                        "password-list")) or base in (
            "database.dump", "wp-config.php"):
        return True
    if descriptor and not secret_phrase:
        return False
    if descriptor and secret_phrase and \
            _BENIGN_DESCRIPTORS.intersection(
                toks[toks.index("key") + 1:] if "key" in toks else []):
        return False
    if descriptor and ("format" in toks or "design" in toks or
                       "guide" in toks or "theory" in toks):
        return False
    if any(fnmatch.fnmatchcase(base, pat) for pat in RISKY_BASENAME):
        # descriptor names already returned above; a pattern hit on
        # a code module named for a concept is not a credential store
        if code_ext and not secret_phrase and \
                not base.startswith(("my_", "my-")) and \
                stem not in ("local_settings",) and \
                not any(seg in ("env", "pem", "key", "p12", "pfx")
                        for seg in segments):
            if not bad_toks or len(stem_toks) > 1:
                return False
        return True
    # plain .tar and .tgz are containers like .tar.gz: judged by
    # their entries and content, never risky by extension alone
    if base.endswith((".db3", ".mdb")) or base in (
            "envrc", ".envrc", "gcp.json", "known_hosts",
            "authorized_keys.bak", "pass.txt", "totp.txt",
            "dockerconfig", ".dockerconfig", ".dockerconfigjson",
            "dockerconfig.json", "2fa.txt", "config.json",
            "authenticator.txt", "refresh.json", "keys.zip") or \
            (base.startswith(("application-", "application_")) or
             stem == "application") and \
            ext in ("yaml", "yml", "properties", "json"):
        return True
    if secret_phrase:
        return True
    if not bad_toks:
        return False
    if code_ext:
        # concept module; possessive or settings names still fail
        if stem_toks and stem_toks[0] in ("my", "local", "prod",
                                          "production", "private"):
            return True
        return False
    # data, config, doc or archive name carrying a secret token
    return True


def _archive_path_risky(path):
    """Archive entries judged on full path components, like disk
    paths: secrets/readme.md inside a zip fails the same way."""
    norm = path.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    parts = [c for c in norm.split("/") if c]
    if ".." in parts:
        return True
    if _pattern_hits(norm):
        return True
    for comp in parts:
        low = comp.lower()
        if low in RISKY_COMPONENTS or _risky_entry(low) or \
                _confusable_risky(low):
            return True
    return False


_ARCHIVE_BUDGET = {"bytes": 64 * 1024 * 1024, "entries": 10000}


def _archive_hits_data(data, depth, budget=None):
    hits = []
    if budget is None:
        budget = dict(_ARCHIVE_BUDGET)
        budget["root"] = len(data)
        budget["expanded"] = 0
    if depth > 5:
        return ["archive_too_deep"]

    def add(h):
        if h not in hits:
            hits.append(h)

    def scan_entry(entry):
        if budget["entries"] <= 0 or budget["bytes"] <= 0:
            add("archive_budget_exceeded")
            return
        budget["entries"] -= 1
        budget["bytes"] -= len(entry)
        if len(entry) > 8388608:
            add("archive_scan_truncated")
            entry = entry[:8388608]
        budget["expanded"] = budget.get("expanded", 0) + len(entry)
        if budget["expanded"] > 16 * 1024 * 1024 and \
                budget["expanded"] > 50 * budget.get("root", 0):
            add("archive_expansion_ratio")
            return
        is_archive = entry[:2] in (b"PK", b"\x1f\x8b", b"BZ") or \
            entry[:6] == b"\xfd7zXZ\x00" or \
            (len(entry) > 262 and entry[257:262] == b"ustar")
        if not is_archive:
            for h in scan_bytes(entry):
                add("archive_" + h)
        for h in _archive_hits_data(entry, depth + 1, budget):
            add(h)

    # uninspected container formats fail closed
    if data[:4] == b"MSCF" or data[:4] == b"\x04\x22\x4d\x18" or \
            (len(data) >= 4 and 0x50 <= data[0] <= 0x5f and
             data[1:4] == b"\x2a\x4d\x18") or \
            data[:4] == b"\x28\xb5\x2f\xfd" or \
            data[:6] == b"7z\xbc\xaf'\x1c" or \
            data[:7] == b"Rar!\x1a\x07\x00" or \
            data[:8] == b"Rar!\x1a\x07\x01\x00":
        return ["archive_uninspected_format"]
    # prefixed zip: PK not at offset zero
    if data[:2] != b"PK":
        off = data.find(b"PK\x03\x04")
        if off > 0 and zipfile.is_zipfile(io.BytesIO(data[off:])):
            data = data[off:]
    try:
        if data[:2] == b"PK":
            if not zipfile.is_zipfile(io.BytesIO(data)):
                return ["archive_unreadable"]
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                if zf.comment:
                    for h in scan_bytes(zf.comment):
                        add("archive_" + h)
                    if _archive_path_risky(
                            zf.comment.decode("utf-8", "ignore")):
                        pass
                for info in zf.infolist():
                    if _archive_path_risky(info.filename):
                        add("archive_risky_entry")
                    mode = (info.external_attr >> 16) & 0xFFFF
                    if stat.S_IFMT(mode) and not (
                            stat.S_ISREG(mode)
                            or stat.S_ISDIR(mode)):
                        add("archive_special_entry")
                    if info.comment:
                        for h in scan_bytes(info.comment):
                            add("archive_" + h)
                    if info.is_dir():
                        continue
                    if info.file_size > budget["bytes"]:
                        add("archive_budget_exceeded")
                        continue
                    scan_entry(zf.read(info))
        elif data[:2] == b"\x1f\x8b" or data[:3] == b"BZh" or \
                data[:6] == b"\xfd7zXZ\x00":
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                    members = tf.getmembers()
                    if not members:
                        raise tarfile.TarError("empty")
                    for member in members:
                        if member.issym() or member.islnk():
                            add("archive_symlink_entry")
                        elif not (member.isfile()
                                  or member.isdir()):
                            add("archive_special_entry")
                        elif not (member.isfile()
                                  or member.isdir()):
                            add("archive_special_entry")
                        if _archive_path_risky(member.name):
                            add("archive_risky_entry")
                        if member.isfile():
                            if member.size > budget["bytes"]:
                                add("archive_budget_exceeded")
                                continue
                            fh = tf.extractfile(member)
                            if fh:
                                scan_entry(fh.read())
            except tarfile.TarError:
                try:
                    if data[:2] == b"\x1f\x8b":
                        entry = gzip.decompress(data)
                    elif data[:3] == b"BZh":
                        import bz2
                        entry = bz2.decompress(data)
                    else:
                        import lzma
                        entry = lzma.decompress(data)
                except Exception:
                    return ["archive_unreadable"]
                scan_entry(entry)
        elif len(data) > 262 and data[257:262] == b"ustar":
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                    for member in tf.getmembers():
                        if member.issym() or member.islnk():
                            add("archive_symlink_entry")
                        elif not (member.isfile()
                                  or member.isdir()):
                            add("archive_special_entry")
                        elif not (member.isfile()
                                  or member.isdir()):
                            add("archive_special_entry")
                        if _archive_path_risky(member.name):
                            add("archive_risky_entry")
                        if member.isfile():
                            if member.size > budget["bytes"]:
                                add("archive_budget_exceeded")
                                continue
                            fh = tf.extractfile(member)
                            if fh:
                                scan_entry(fh.read())
            except tarfile.TarError:
                add("archive_unreadable")
    except Exception:
        if data[:2] in (b"PK", b"\x1f\x8b", b"BZ") or \
                data[:6] == b"\xfd7zXZ\x00":
            add("archive_unreadable")
    if depth == 0 and budget.get("expanded", 0) > 16 * 1024 * 1024 \
            and budget["expanded"] > 50 * budget.get("root", 0):
        add("archive_expansion_ratio")
    return hits


class _GitConfigError(Exception):
    pass


def _parse_config_value(raw):
    """Git config value: quotes preserve hash, semicolon and spaces,
    comment chars outside quotes end the value, escapes are
    backslash n, t, b, quote and backslash."""
    out = []
    in_quote = False
    pending_space = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if ch == "\\" and i + 1 < len(raw):
            nxt = raw[i + 1]
            esc = {"n": "\n", "t": "\t", "b": "\b",
                   '"': '"', "\\": "\\"}.get(nxt)
            if esc is None:
                if nxt in ";#":
                    esc = nxt
                else:
                    raise _GitConfigError("bad escape")
            if pending_space and out:
                out.append(" ")
            pending_space = False
            out.append(esc)
            i += 2
            continue
        if ch in ";#" and not in_quote:
            break
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if ch in " \t" and not in_quote:
            pending_space = True
            i += 1
            continue
        if pending_space and out:
            out.append(" ")
        pending_space = False
        out.append(ch)
        i += 1
    if in_quote:
        raise _GitConfigError("unterminated quote")
    return "".join(out)


def _gitdir_and_branch(root):
    gitpath = os.path.join(root, ".git")
    gitdir = gitpath
    if os.path.isfile(gitpath) and not os.path.islink(gitpath):
        try:
            with open(gitpath, errors="replace") as fh:
                first = fh.readline().strip()
            if first.startswith("gitdir:"):
                target = first[len("gitdir:"):].strip()
                gitdir = target if os.path.isabs(target) else \
                    os.path.join(root, target)
        except OSError:
            pass
    branch = None
    head = os.path.join(gitdir, "HEAD")
    try:
        with open(head, errors="replace") as fh:
            ref = fh.read().strip()
        if ref.startswith("ref: refs/heads/"):
            branch = ref[len("ref: refs/heads/"):]
    except OSError:
        pass
    return os.path.abspath(gitdir), branch


def _includeif_match(cond, gitdir, branch, config_dir):
    if ":" not in cond:
        return False
    keyword, pattern = cond.split(":", 1)
    keyword = keyword.lower()
    if keyword in ("gitdir", "gitdir/i"):
        ci = keyword.endswith("/i")
        pat = pattern
        if pat.startswith("~/"):
            pat = os.path.expanduser(pat)
        elif pat.startswith("./"):
            pat = os.path.join(config_dir, pat[2:])
        elif not pat.startswith("/") and not pat.startswith("**/"):
            pat = "**/" + pat
        if pat.endswith("/"):
            pat = pat + "**"
        target = gitdir
        if ci:
            pat, target = pat.lower(), target.lower()
        rx = _pat_regex(pat)
        if rx.match(target) or rx.match(target + "/"):
            return True
        if pat.endswith("/**") and rx.match(target + "/x"):
            return True
        return False
    if keyword == "onbranch":
        return branch is not None and \
            fnmatch.fnmatchcase(branch, pattern)
    return False


def _read_git_config(path, state, depth, root, gitdir, branch):
    """Process one config file in file order. Includes expand at
    the point they appear, nested to git depth, and a cycle hits
    the depth limit and fails like git. Last excludesFile wins,
    including an explicitly empty value."""
    if depth > 10:
        raise _GitConfigError("include depth")
    if not path or path == "/dev/null":
        return
    if os.path.isdir(path):
        raise _GitConfigError("config is directory")
    if not os.path.isfile(path):
        return
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            raw_lines = fh.read().splitlines()
    except OSError:
        raise _GitConfigError("config unreadable")
    # line continuation
    lines = []
    buf = ""
    for raw in raw_lines:
        buf += raw
        if buf.endswith("\\") and not buf.endswith("\\\\"):
            buf = buf[:-1]
            continue
        lines.append(buf)
        buf = ""
    if buf:
        lines.append(buf)
    section = ""
    subsection = None
    config_dir = os.path.dirname(os.path.abspath(path))
    for raw in lines:
        line = raw.strip()
        if not line or line[0] in ";#":
            continue
        if line.startswith("["):
            m = re.match(
                r'\[([A-Za-z0-9.-]+)(?:\s+"((?:[^"\\]|\\.)*)")?\]'
                r'\s*(?:[;#].*)?$', line)
            if not m:
                raise _GitConfigError("bad section")
            section = m.group(1).lower()
            subsection = m.group(2)
            if subsection is not None:
                subsection = subsection.replace('\\"', '"') \
                    .replace("\\\\", "\\")
            elif "." in section:
                section, subsection = section.split(".", 1)
            continue
        m = re.match(r"([A-Za-z][A-Za-z0-9-]*)\s*(?:=(.*))?$", line)
        if not m or not section:
            raise _GitConfigError("bad config line")
        key = m.group(1).lower()
        value = None if m.group(2) is None else \
            _parse_config_value(m.group(2))
        if section == "core" and subsection is None and \
                key == "excludesfile":
            if value is None:
                raise _GitConfigError("valueless excludesFile")
            state["excludes"] = os.path.expanduser(value)
            state["set"] = True
        elif key == "path" and value is not None and (
                (section == "include" and subsection is None) or
                (section == "includeif" and subsection and
                 _includeif_match(subsection, gitdir, branch,
                                  config_dir))):
            inc = os.path.expanduser(value)
            if not os.path.isabs(inc):
                inc = os.path.join(config_dir, inc)
            _read_git_config(inc, state, depth + 1, root, gitdir,
                             branch)
        elif key == "path" and value is None and \
                section in ("include", "includeif"):
            raise _GitConfigError("valueless include path")


def _global_excludes_patterns(root, findings):
    """System, global and environment config in git order, then
    the excludes file, or the XDG ignore file only when no
    excludesFile was set at all. Empty GIT_CONFIG_GLOBAL skips the
    global files, empty excludesFile disables the XDG fallback,
    GIT_CONFIG_NOSYSTEM skips the system file even when
    GIT_CONFIG_SYSTEM is set, and invalid config fails the gate
    like git exits 128."""
    state = {"excludes": None, "set": False}
    gitdir, branch = _gitdir_and_branch(root)
    try:
        nosystem = os.environ.get("GIT_CONFIG_NOSYSTEM")
        if nosystem is None or nosystem.lower() in \
                ("0", "false", "no", "off"):
            sys_cfg = os.environ.get("GIT_CONFIG_SYSTEM")
            if sys_cfg is None:
                sys_cfg = "/etc/gitconfig"
            if sys_cfg:
                _read_git_config(sys_cfg, state, 0, root, gitdir,
                                 branch)
        env_global = os.environ.get("GIT_CONFIG_GLOBAL")
        if env_global is not None:
            if env_global:
                _read_git_config(env_global, state, 0, root, gitdir,
                                 branch)
        else:
            xdg = os.environ.get("XDG_CONFIG_HOME") or \
                os.path.expanduser("~/.config")
            _read_git_config(os.path.join(xdg, "git", "config"),
                             state, 0, root, gitdir, branch)
            _read_git_config(os.path.expanduser("~/.gitconfig"),
                             state, 0, root, gitdir, branch)
        count_raw = os.environ.get("GIT_CONFIG_COUNT")
        if count_raw:
            if not re.fullmatch(r"\d+", count_raw):
                raise _GitConfigError("invalid GIT_CONFIG_COUNT")
            for idx in range(int(count_raw)):
                key = os.environ.get(f"GIT_CONFIG_KEY_{idx}")
                val = os.environ.get(f"GIT_CONFIG_VALUE_{idx}")
                if key is None or val is None:
                    raise _GitConfigError("missing env config value")
                lkey = key.lower()
                if lkey == "core.excludesfile":
                    state["excludes"] = os.path.expanduser(val)
                    state["set"] = True
                elif lkey == "include.path":
                    inc = os.path.expanduser(val)
                    if not os.path.isabs(inc):
                        inc = os.path.join(root, inc)
                    _read_git_config(inc, state, 1, root, gitdir,
                                     branch)
    except _GitConfigError:
        findings.append({"path": "gitconfig",
                         "kind": "invalid_git_config"})
        return []
    if state["set"]:
        cand = state["excludes"]
        if not cand:
            return []
        if not os.path.isabs(cand):
            rooted = os.path.join(root, cand)
            cand = rooted if os.path.isfile(rooted) else \
                os.path.join(os.getcwd(), cand)
        cands = [cand]
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME") or \
            os.path.expanduser("~/.config")
        cands = [os.path.join(xdg, "git", "ignore")]
    patterns = []
    for cand in cands:
        if os.path.isfile(cand) and not os.path.islink(cand):
            try:
                with open(cand, encoding="utf-8-sig",
                          errors="replace") as fh:
                    patterns = _parse_ignore_lines(
                        fh.read().splitlines(), "")
            except OSError:
                pass
    return patterns


def _config_values(data):
    """All leaf values of a JSON config, or a sentinel that
    never counts as empty when the file is not JSON."""
    import json as _json
    try:
        obj = _json.loads(data.decode("utf-8", "ignore"))
    except Exception:
        return ["not-json"]
    out = []
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        else:
            out.append(cur)
    return out or [None]


def build_manifest(root, max_bytes=1_000_000):
    root = os.path.abspath(root)
    if not os.path.isdir(root) or os.path.islink(root):
        raise ValueError("root is not a directory")
    ship, excluded, findings = [], [], []
    digest_rows = []
    excluded_files = 0
    patterns = []

    def walk(dirpath, rel_dir, inherited):
        nonlocal excluded_files
        own, own_findings = load_patterns(dirpath, rel_dir)
        if not rel_dir:
            excl = os.path.join(dirpath, ".git", "info", "exclude")
            if os.path.islink(excl):
                findings.append({"path": ".git/info/exclude",
                                 "kind": "symlink_exclude"})
            global_pats = _global_excludes_patterns(dirpath, findings)
            root_pats = own
            own = global_pats + root_pats
            if os.path.isfile(excl) and not os.path.islink(excl):
                extra, _f = load_patterns(
                    os.path.join(dirpath, ".git", "info"), "")
                # load_patterns reads .gitignore there, not exclude;
                # parse exclude directly instead
                extra = []
                try:
                    with open(excl, encoding="utf-8-sig",
                              errors="replace") as fh:
                        for raw in fh.read().splitlines():
                            line = raw.rstrip()
                            if line.strip() and not line.startswith("#"):
                                neg = line.startswith("!")
                                extra.append((neg, line.lstrip("!"), ""))
                except OSError:
                    findings.append({"path": ".git/info/exclude",
                                     "kind": "unreadable"})
                own = global_pats + extra + root_pats
        findings.extend(own_findings)
        pats = inherited + own
        try:
            names = sorted(os.listdir(dirpath))
        except OSError:
            findings.append({"path": rel_dir or ".", "kind": "unreadable_dir"})
            return
        for name in names:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = os.path.join(dirpath, name)
            try:
                st = os.lstat(full)
            except OSError:
                findings.append({"path": redact(rel), "kind": "unreadable"})
                continue
            if stat.S_ISLNK(st.st_mode):
                if not is_ignored(pats, rel, False):
                    findings.append({"path": redact(rel), "kind": "symlink"})
                excluded.append(rel)
                excluded_files += 1
                continue
            if stat.S_ISDIR(st.st_mode):
                if name in ALWAYS_EXCLUDE_DIRS:
                    if rel_dir:
                        findings.append({"path": redact(rel),
                                         "kind": "nested_git_dir"})
                        excluded_files += _count_files(full)
                    excluded.append(rel + "/")
                    continue
                if is_ignored(pats, rel, True):
                    excluded.append(rel + "/")
                    excluded_files += _count_files(full)
                    continue
                walk(full, rel, pats)
                continue
            if not stat.S_ISREG(st.st_mode):
                if is_ignored(pats, rel, False):
                    excluded.append(rel)
                    continue
                findings.append({"path": redact(rel), "kind": "special_file"})
                excluded.append(rel)
                excluded_files += 1
                continue
            if is_ignored(pats, rel, False):
                excluded.append(rel)
                excluded_files += 1
                continue
            digest = hashlib.sha256()
            size = 0
            hits = []
            data_all = b""
            try:
                with open(full, "rb") as fh:
                    while True:
                        chunk = fh.read(1048576)
                        if not chunk:
                            break
                        size += len(chunk)
                        digest.update(chunk)
                        if size <= 8388608:
                            data_all += chunk
                if size > 8388608:
                    hits.append("scan_truncated")
                if data_all:
                    is_archive = data_all[:2] in (b"PK", b"\x1f\x8b",
                                                  b"BZ") or \
                        data_all[:6] == b"\xfd7zXZ\x00" or \
                        (len(data_all) > 262 and
                         data_all[257:262] == b"ustar")
                    if not is_archive:
                        hits = hits + [h for h in scan_bytes(data_all)
                                       if h not in hits]
                    for h in _archive_hits_data(data_all, 0):
                        if h not in hits:
                            hits.append(h)
                elif size > 0:
                    hits.append("large_scan_skipped")
            except OSError:
                findings.append({"path": redact(rel), "kind": "unreadable"})
                continue
            if os.path.splitext(name)[1].lower() in (
                    ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".wasm",
                    ".map", ".png", ".jpg", ".jpeg", ".gif", ".ico"):
                hits = [h for h in hits if h != "base64_blob"]
            entry = {"path": redact(rel), "bytes": size,
                     "sha256": digest.hexdigest(),
                     "exec": bool(st.st_mode & 0o111)}
            ship.append(entry)
            digest_rows.append([rel, size, entry["sha256"], entry["exec"]])
            if st.st_nlink > 1:
                findings.append({"path": redact(rel), "kind": "hardlink"})
            lower = name.lower().strip()
            components = [c.lower() for c in rel.split("/")]
            empty_config = lower == "config.json" and not hits and \
                bool(data_all) and all(
                    v in (None, "", False, 0, [], {})
                    for v in _config_values(data_all))
            if lower not in RISKY_ALLOW and not empty_config and (
                    _risky_entry(lower)
                    or any(c in RISKY_COMPONENTS for c in components)
                    or _confusable_risky(lower)):
                findings.append({"path": redact(rel), "kind": "risky_name"})
            if size > max_bytes:
                findings.append({"path": redact(rel), "kind": "large_file",
                                 "bytes": size})
            for hit in hits:
                findings.append({"path": redact(rel),
                                 "kind": "secret_" + hit})
            if re.search(r"(?i)(?:password|passphrase|mnemonic)"
                         r"(?:[ _-]+[A-Za-z]+){3,}", name):
                findings.append({"path": redact(rel),
                                 "kind": "secret_name_passphrase"})
            for hit in scan_text(rel):
                findings.append({"path": redact(rel),
                                 "kind": "secret_name_" + hit})

    walk(root, "", patterns)
    seen_case = {}
    for row in digest_rows:
        parts = row[0].split("/")
        for i in range(1, len(parts) + 1):
            sub = "/".join(parts[:i])
            key = "/".join(part.rstrip(". ").casefold() for part in unicodedata.normalize("NFC", sub).split("/"))
            if key in seen_case and seen_case[key] != sub:
                findings.append({"path": redact(sub),
                                 "kind": "case_collision"})
            seen_case[key] = sub
    if not ship:
        findings.append({"path": ".", "kind": "empty_ship_set"})
    ship.sort(key=lambda e: e["path"])
    excluded = sorted(redact(e) for e in excluded)
    findings.sort(key=lambda e: (e["path"], e["kind"]))
    canonical = json.dumps(
        sorted(digest_rows), ensure_ascii=False, separators=(",", ":"))
    return {
        "root_name": redact(os.path.basename(root)),
        "verdict": "PASS" if not findings else "FAIL",
        "ship_count": len(ship),
        "ship_bytes": sum(e["bytes"] for e in ship),
        "excluded_count": excluded_files,
        "manifest_sha256": hashlib.sha256(
            canonical.encode("utf-8", "surrogateescape")).hexdigest(),
        "ship": ship,
        "excluded": excluded,
        "findings": findings,
    }


def _clean(text):
    text = "".join(c if c.isprintable() else "?" for c in text)
    for c in "<>[]()!`*_|~#":
        text = text.replace(c, "\\" + c)
    return text


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("root")
    ap.add_argument("--format", choices=("json", "markdown"), default="json")
    ap.add_argument("--max-bytes", type=int, default=1_000_000)
    args = ap.parse_args(argv)
    if args.max_bytes <= 0:
        print("bad max-bytes", file=sys.stderr)
        return 2
    try:
        m = build_manifest(args.root, args.max_bytes)
    except ValueError:
        print("bad input: root is not a directory", file=sys.stderr)
        return 2
    except OSError:
        print("bad input: unreadable root", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(m, indent=2, sort_keys=True))
    else:
        print(f"# Release manifest {_clean(m['root_name'])}")
        print(f"verdict {m['verdict']} ship {m['ship_count']} files "
              f"{m['ship_bytes']} bytes excluded {m['excluded_count']} files")
        print(f"manifest_sha256 {m['manifest_sha256']}")
        for e in m["ship"]:
            print(f"- {_clean(e['path'])} {e['bytes']} {e['sha256'][:12]}")
        for f in m["findings"]:
            print(f"FINDING {f['kind']} {_clean(f['path'])}")
    return 0 if m["verdict"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
