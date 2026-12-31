"""Look for likely infrastructure identifiers without printing the evidence."""
import argparse
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys

INVENTORY = re.compile(r"\b[a-z][a-z0-9]{1,15}-[a-z][a-z0-9]{1,20}-\d{2,}\b", re.I)
ERROR_CODE = re.compile(r"OSW-[A-Z]{2,6}-\d{3}", re.I)
SHELL = re.compile(r"(?<![\w@])([\w.-]+)@([\w.-]+):[^\n]*?[#$](?:\s|$)")
INTERNAL_DNS = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:internal|lan|corp|home\.arpa)\b"
    r"|(?:(?:https?://|@|(?:host(?:name)?|fqdn|server)\s*[:=]\s*)"
    r"(?:[a-z0-9-]+\.)+local\b)", re.I)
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
    ).decode("utf-8", errors="replace")


def commit_id(ref):
    value = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").strip()
    if not SHA.fullmatch(value):
        raise ValueError("invalid commit")
    return value


def private_literals():
    # The Git common directory is outside tracked files, including in worktrees.
    path = Path(git("rev-parse", "--git-common-dir").strip()) / "osw-privacy-denylist"
    if not path.exists():
        return ()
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

    def scan(self, text, source):
        for line in text.splitlines():
            rules = set()
            if any(not generic_host(m.group()) and not ERROR_CODE.fullmatch(m.group())
                   for m in INVENTORY.finditer(line)):
                rules.add("inventory-host")
            if any(not generic_host(m.group(2)) for m in SHELL.finditer(line)):
                rules.add("shell-prompt")
            if INTERNAL_DNS.search(line):
                rules.add("internal-dns")
            if any(m.group(1).casefold() not in {"runner", "user", "example", "test"}
                   for m in HOME.finditer(line)):
                rules.add("home-account")
            if any(detectable_ip(m, line) for regex in (IPV4, IPV6)
                   for m in regex.finditer(line)):
                rules.add("ip-address")
            if any(value in line.casefold() for value in self.denylist):
                rules.add("private-denylist")
            for rule in rules:
                self.findings[source, rule] += 1

    def diff(self, *args):
        options = ("--no-ext-diff", "--no-textconv", "--no-renames", "--no-color",
                   "--diff-filter=AMT")
        names = git("diff", *options, "--name-only", "-z", *args, "--")
        for name in names.split("\0"):
            self.scan(name, "path")
        # Only additions, not context or removed historical text. Scan each
        # commit individually in a range to also catch later-deleted additions.
        in_hunk = False
        for line in git("diff", *options, "--unified=0", *args, "--").splitlines():
            if line.startswith("diff --git "):
                in_hunk = False
            elif HUNK.match(line):
                in_hunk = True
            elif in_hunk and line.startswith("+"):
                self.scan(line[1:], "added-line")

    def commit_range(self, base, head):
        base, head = commit_id(base), commit_id(head)
        for sha in git("rev-list", base + ".." + head).splitlines():
            self.scan(git("show", "-s", "--format=%B", sha), "commit-message")
            parents = git("show", "-s", "--format=%P", sha).split()
            if not parents:
                # The protected repository always has a common root. Refuse an
                # unrelated history instead of silently missing its first commit.
                raise ValueError("unrelated history")
            self.diff(parents[0], sha)
        # Also cover the actual net change, including merge resolutions.
        common = git("merge-base", base, head).strip()
        self.diff(common, head)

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
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        print("Privacy check could not establish the scan input; publication blocked.")
        return 2


if __name__ == "__main__":
    sys.exit(main())
