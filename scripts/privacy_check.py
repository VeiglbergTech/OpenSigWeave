"""Look for likely infrastructure identifiers without printing the evidence."""
import argparse
import base64
import binascii
import html
import hashlib
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import unicodedata
from urllib.parse import unquote
import subprocess
import sys

INVENTORY = re.compile(r"\b[a-z][a-z0-9]{1,15}-[a-z][a-z0-9]{1,20}-\d{2,}\b", re.I)
ERROR_CODE = re.compile(r"OSW-[A-Z]{2,6}-\d{3}", re.I)
SHELL = re.compile(r"(?<![\w@])([\w.-]+)@([\w.-]+):[^\n]*?[#$](?:\s|$)")
PRIVATE_DNS = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:internal|lan|corp|home\.arpa)\b"
    r"|(?:(?:https?://|@|(?:host(?:name)?|fqdn|server)\s*[:=]\s*)"
    r"(?:[a-z0-9-]+\.)+local\b)", re.I)
HOST_FIELD = re.compile(
    r"""(?<![\w.-])(?:host(?:name)?|fqdn|server(?:_name)?|dns(?:_name)?)
        \s*[:=]\s*['"]?([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?![\w.-]|\s*\()""", re.I | re.X)
ACCOUNT_FIELD = re.compile(
    r"""(?<![\w.-])(?:username|user|account|login|ssh_user|remote_user)
        \s*[:=]\s*['"]?([a-z_][\w.-]*)""", re.I | re.X)
GENERIC_ACCOUNTS = {"root", "admin", "runner", "user", "example", "test"}
ESCAPED_CHAR = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2}))", re.I)
BASE64_FIELD = re.compile(
    r"(?:base64\s*[:=]\s*|;base64,)([a-z0-9+/_-]{8,8192}={0,2})", re.I)

HOME = re.compile(r"(?<![\w.-])/(?:home|Users)/([\w.-]+)")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[\da-f]{0,4}:){2,}[\da-f:.]+", re.I)
ADDRESS_CONTEXT = re.compile(r"(?:https?://|(?:ip(?:_address)?|host|address|server)\s*[:=]\s*)\[?$", re.I)
DOCUMENTATION_NETS = tuple(ipaddress.ip_network(net) for net in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"))
SHA = re.compile(r"[0-9a-f]{40}")
HUNK = re.compile(r"^@@ .* \+(\d+)(?:,\d+)? @@")
ZERO = "0" * 40


def generic_host(host):
    host = host.casefold().rstrip(".")
    return (host in {"localhost", "test-host", "example", "example.com",
                     "example.net", "example.org", "example.test", "example.invalid"}
            or host.endswith((".example", ".example.com", ".example.net",
                              ".example.org", ".example.test", ".example.invalid"))
            or host.startswith(("example-", "synthetic-", "test-host-")))


def git(*args):
    # Captured stdout and stderr must never be copied into public diagnostics.
    return subprocess.check_output(
        ["git", *args], stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
    ).decode("utf-8")


def commit_id(ref):
    value = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    if not SHA.fullmatch(value):
        raise ValueError("invalid commit")
    return value


def text_views(text):
    """Bounded decoding of clearly represented text, never arbitrary binary blobs."""
    value = unicodedata.normalize("NFKC", text)
    yield value
    for _ in range(2):
        decoded = html.unescape(unquote(value))
        decoded = ESCAPED_CHAR.sub(
            lambda m: chr(int(m.group(1) or m.group(2), 16)), decoded)
        if decoded == value:
            break
        value = decoded
        yield value
    for match in BASE64_FIELD.finditer(value):
        payload = match.group(1)
        try:
            raw = base64.b64decode(payload.replace("-", "+").replace("_", "/"),
                                   validate=True)
            if len(raw) <= 8192:
                yield raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError, binascii.Error):
            continue


def approved_fixture_ip_spans(path, line, historical):
    """Return only detected IP-token spans on an exact historical fixture line."""
    if not historical or not is_historical_synthetic_fixture(path, line):
        return ()
    matches = tuple(
        (match.start(), match.end())
        for regex in (IPV4, IPV6)
        for match in regex.finditer(line)
        if detectable_ip(match, line)
    )
    return matches if len(matches) == 1 else ()


def scan_contexts(text, path=None, historical=False):
    """Yield source lines and wrapped contexts with scoped fixture IP spans."""
    lines = text.splitlines()
    for i, line in enumerate(lines):
        spans = approved_fixture_ip_spans(path, line, historical)
        yield line, spans
        if i + 1 < len(lines) and (
            line.rstrip().endswith((".", "-", "/", ":", "="))
            or lines[i + 1].lstrip().startswith((".", "-"))
        ):
            prefix = line.rstrip()
            next_line = lines[i + 1]
            next_start = len(next_line) - len(next_line.lstrip())
            context_spans = [span for span in spans if span[1] <= len(prefix)]
            context_spans.extend(
                (len(prefix) + start - next_start, len(prefix) + end - next_start)
                for start, end in approved_fixture_ip_spans(path, next_line, historical)
                if start >= next_start
            )
            yield prefix + next_line.lstrip(), tuple(context_spans)


def scan_lines(text):
    for line, _ in scan_contexts(text):
        yield line


# Exact known-benign synthetic lines only. Commit SHAs change on rebase and
# cannot identify these fixtures; the complete line digest AND path must match.
# Neither file is exempt from scanning other lines or from --text checks.
SYNTHETIC_FIXTURE_DIGESTS = {
    "tests/test_privacy_check.py": frozenset({
        "a77a0670a86aceb9131d1cc4228eb958e4593449d447c50aee0acf1a88630f18",
        "39ad6e0edbf61c10bc312814938f3e990b9f25d18517b4ee3c76c09cae0d381a",
        "70551730680eb12c28b7f31d3a65dd58e813c42b2bde21fd174cc5cfc841b7ac",
        "e098da8f128b987a52610431d48f44f8fcb8ae4ef421ab3b149f5a096f9a97b7",
    }),
    "scripts/privacy_check.py": frozenset({
        "293da7107e31a452783850b77899689e17980a94deca05391c396ab2ba532fd7",
        "db205722f2bddc4ec71f74b6c2aab46258328a1ae6814478e2d275567fbf7c6d",
    }),
}


def is_historical_synthetic_fixture(path, line):
    return (hashlib.sha256(line.strip().encode("utf-8")).hexdigest()
            in SYNTHETIC_FIXTURE_DIGESTS.get(path, ()))


def private_literals():
    # The Git common directory is outside tracked files, including in worktrees.
    path = Path(git("rev-parse", "--git-common-dir").strip()) / "osw-privacy-denylist"
    if not path.exists() and not path.is_symlink():
        return ()
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
        raise ValueError("unsafe private denylist")
    return tuple(line.strip().casefold() for line in path.read_text(encoding="utf-8").splitlines()
                 if line.strip())


def detectable_ip(match, line):
    try:
        addr = ipaddress.ip_address(match.group())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or any(addr in net for net in DOCUMENTATION_NETS):
        return False
    # Public IPv4-looking version numbers are ambiguous unless used as addresses.
    return (addr.version == 6 or addr.is_private or addr.is_link_local
            or ADDRESS_CONTEXT.search(line[:match.start()]) is not None)


class Guard:
    def __init__(self, denylist):
        self.denylist = denylist
        self.findings = Counter()

    def scan(self, text, source, *, historical=False, path=None):
        for view in text_views(text):
            for line, approved_ip_spans in scan_contexts(view, path, historical):
                rules = set()
                if any(not generic_host(m.group()) and not ERROR_CODE.fullmatch(m.group())
                       for m in INVENTORY.finditer(line)):
                    rules.add("inventory-host")
                if any(not generic_host(m.group(2)) for m in SHELL.finditer(line)):
                    rules.add("shell-prompt")
                if PRIVATE_DNS.search(line):
                    rules.add("internal-dns")
                if any(not generic_host(m.group(1)) for m in HOST_FIELD.finditer(line)):
                    rules.add("host-field")
                if any(m.group(1).casefold() not in GENERIC_ACCOUNTS
                       for m in ACCOUNT_FIELD.finditer(line)):
                    rules.add("account-field")
                if any(m.group(1).casefold() not in {"runner", "user", "example", "test"}
                       for m in HOME.finditer(line)):
                    rules.add("home-account")
                if any(detectable_ip(match, line)
                       and (match.start(), match.end()) not in approved_ip_spans
                       for regex in (IPV4, IPV6) for match in regex.finditer(line)):
                    rules.add("ip-address")
                if any(value in line.casefold() for value in self.denylist):
                    rules.add("private-denylist")
                for rule in rules:
                    self.findings[source, rule] += 1

    def diff(self, *args, historical=False):
        options = ("--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
                   "--diff-filter=AMT")
        names = git("diff", *options, "--name-only", "-z", *args, "--")
        for name in names.split("\0"):
            self.scan(name, "path")
        # Only additions, not context or removed historical text. Scan each
        # commit individually in a range to also catch later-deleted additions.
        in_hunk = False
        additions = []
        additions_path = None
        path = None
        for line in git("diff", *options, "--unified=0", *args, "--").splitlines():
            if line.startswith("diff --git "):
                path = next((name for name in
                             ("tests/test_privacy_check.py", "scripts/privacy_check.py")
                             if line == f"diff --git a/{name} b/{name}"), None)
            if line.startswith(("Binary files ", "GIT binary patch")):
                self.findings["added-line", "unscannable-binary"] += 1
            if line.startswith("diff --git ") or HUNK.match(line):
                if additions:
                    self.scan("\n".join(additions), "added-line",
                              historical=historical, path=additions_path)
                    additions = []
                in_hunk = bool(HUNK.match(line))
            elif in_hunk and line.startswith("+"):
                if not additions:
                    additions_path = path
                additions.append(line[1:])
            elif in_hunk and not line.startswith("\\"):
                if additions:
                    self.scan("\n".join(additions), "added-line",
                              historical=historical, path=additions_path)
                    additions = []
        if additions:
            self.scan("\n".join(additions), "added-line",
                      historical=historical, path=additions_path)

    def commit_range(self, base, head):
        base, head = commit_id(base), commit_id(head)
        for sha in git("rev-list", base + ".." + head).splitlines():
            self.scan(git("show", "-s", "--format=%B", sha), "commit-message")
            parents = git("show", "-s", "--format=%P", sha).split()
            if not parents:
                # The protected repository always has a common root. Refuse an
                # unrelated history instead of silently missing its first commit.
                raise ValueError("unrelated history")
            self.diff(parents[0], sha, historical=True)
        # Also cover the actual net change, including merge resolutions.
        common = git("merge-base", base, head).strip()
        self.diff(common, head, historical=True)

    def event(self):
        event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
        kind = os.environ["GITHUB_EVENT_NAME"]
        if kind == "pull_request":
            pr = event["pull_request"]
            for field in ("title", "body"):
                self.scan(pr[field] or "", "pr-" + field)
            self.scan(pr["head"]["ref"], "ref")
            self.commit_range(pr["base"]["sha"], pr["head"]["sha"])
        elif kind == "push":
            self.scan(event["ref"], "ref")
            self.commit_range(event["before"], event["after"])
        elif kind == "workflow_dispatch":
            self.commit_range("HEAD^", "HEAD")
        else:
            raise ValueError("unsupported event")

    def pre_push(self, remote):
        for line in sys.stdin:
            local_ref, local_sha, remote_ref, remote_sha = line.split()
            self.scan(local_ref, "ref")
            self.scan(remote_ref, "ref")
            if local_sha == ZERO:  # no content transmitted on deletion
                continue
            if not SHA.fullmatch(local_sha) or not SHA.fullmatch(remote_sha):
                raise ValueError("invalid hook input")
            base = remote_sha if remote_sha != ZERO else f"refs/remotes/{remote}/dev"
            self.commit_range(base, local_sha)

    def report(self):
        if not self.findings:
            print("Privacy check passed (recognized patterns only).")
            return 0
        print("Privacy check blocked publication; review and sanitize the input.")
        for (source, rule), count in sorted(self.findings.items()):
            # Never include matched strings, paths, branch names or raw lines.
            print(f"  {source}: {rule} ({count} matching line(s))")
        return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--text", action="store_true", help="check proposed publication from stdin")
    mode.add_argument("--staged", action="store_true", help="check staged changes")
    mode.add_argument("--range", nargs=2, metavar=("BASE", "HEAD"), help="check outgoing commits")
    mode.add_argument("--event", action="store_true", help="check current GitHub Actions event")
    mode.add_argument("--pre-push", metavar="REMOTE", help="check Git pre-push input")
    args = parser.parse_args(argv)
    try:
        guard = Guard(private_literals())
        if args.text:
            guard.scan(sys.stdin.read(), "text")
        elif args.staged:
            guard.diff("--cached")
        elif args.range:
            guard.commit_range(*args.range)
        elif args.event:
            guard.event()
        else:
            guard.pre_push(args.pre_push)
        return guard.report()
    except (OSError, ValueError, UnicodeError, KeyError, TypeError, subprocess.CalledProcessError):
        print("Privacy check could not establish the scan input; publication blocked.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
