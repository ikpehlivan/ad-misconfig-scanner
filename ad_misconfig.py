#!/usr/bin/env python3
# ad-misconfig-scanner
#
# Pulls the common Active Directory misconfigurations out of an LDAP dump:
# Kerberoastable and AS-REP-roastable accounts, delegation that shouldn't be
# there, PASSWD_NOTREQD, reversible encryption, a non-zero machine account
# quota, and so on.
#
# The analysis works on captured output, so you can run it offline against a
# saved ldapsearch dump. With `run` it will also drive ldapsearch /
# impacket-GetNPUsers / netexec for you when they're on PATH, but the parsing
# and scoring - the part worth trusting - stands on its own and is unit tested.

import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
from collections import namedtuple

# userAccountControl bits we care about
UAC = {
    "ACCOUNTDISABLE": 0x0002,
    "LOCKOUT": 0x0010,
    "PASSWD_NOTREQD": 0x0020,
    "ENCRYPTED_TEXT_PWD_ALLOWED": 0x0080,
    "NORMAL_ACCOUNT": 0x0200,
    "WORKSTATION_TRUST_ACCOUNT": 0x1000,
    "SERVER_TRUST_ACCOUNT": 0x2000,
    "DONT_EXPIRE_PASSWORD": 0x10000,
    "SMARTCARD_REQUIRED": 0x40000,
    "TRUSTED_FOR_DELEGATION": 0x80000,
    "USE_DES_KEY_ONLY": 0x200000,
    "DONT_REQ_PREAUTH": 0x400000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x1000000,
}

Finding = namedtuple("Finding", "severity account issue detail")
RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def uac_flags(value):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return set()
    return {name for name, bit in UAC.items() if v & bit}


# --------------------------------------------------------------------------- #
# parsing
# --------------------------------------------------------------------------- #
def parse_ldif(text):
    """Parse ldapsearch / LDIF output into a list of entries. Each entry is a
    dict of lower-cased attribute -> list of string values. Handles line
    folding (continuation lines start with a space) and base64 (`::`)."""
    entries = []
    current = {}
    # unfold first: a line beginning with a single space continues the previous
    unfolded = []
    for line in text.splitlines():
        if line[:1] == " " and unfolded:
            unfolded[-1] += line[1:]
        else:
            unfolded.append(line)

    for line in unfolded:
        if not line.strip():
            if current:
                entries.append(current)
                current = {}
            continue
        if line.lstrip().startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, rest = line.partition(":")
        key = key.strip().lower()
        b64 = False
        if rest.startswith(":"):
            b64 = True
            rest = rest[1:]
        val = rest.strip()
        if b64:
            try:
                val = base64.b64decode(val).decode("utf-8", "replace")
            except Exception:
                pass
        current.setdefault(key, []).append(val)
    if current:
        entries.append(current)
    return entries


def first(entry, key, default=""):
    vals = entry.get(key.lower())
    return vals[0] if vals else default


def is_account(entry):
    classes = [c.lower() for c in entry.get("objectclass", [])]
    if classes:
        return "user" in classes or "computer" in classes
    # some dumps omit objectClass; fall back to the presence of a UAC value
    return "useraccountcontrol" in entry


def parse_getnpusers(text):
    """Extract the accounts from impacket-GetNPUsers AS-REP hash output."""
    users = set()
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("$krb5asrep$"):
            # $krb5asrep$23$user@REALM:...
            try:
                tail = line.split("$", 3)[3]
                user = tail.split("@", 1)[0]
                users.add(user)
            except IndexError:
                continue
    return users


def parse_nxc_shares(text):
    """Pull readable/writable shares out of netexec (nxc) --shares output."""
    shares = []
    for line in text.splitlines():
        low = line.lower()
        if "read" in low or "write" in low:
            parts = line.split()
            perms = [p for p in parts if p.upper() in ("READ", "WRITE", "READ,WRITE")]
            if perms and len(parts) >= 2:
                shares.append((parts[-2] if parts[-1].upper() in ("READ", "WRITE") else parts[0],
                               ",".join(perms)))
    return shares


# --------------------------------------------------------------------------- #
# analysis
# --------------------------------------------------------------------------- #
def analyze(entries, asrep_users=None, machine_quota=None):
    asrep_users = {u.lower() for u in (asrep_users or set())}
    findings = []

    for e in entries:
        if not is_account(e):
            continue
        sam = first(e, "sAMAccountName") or first(e, "cn") or "?"
        flags = uac_flags(first(e, "userAccountControl"))
        disabled = "ACCOUNTDISABLE" in flags
        is_computer = "WORKSTATION_TRUST_ACCOUNT" in flags or "SERVER_TRUST_ACCOUNT" in flags \
            or "computer" in [c.lower() for c in e.get("objectclass", [])]
        spns = e.get("serviceprincipalname", [])

        # Kerberoasting: a *user* account with an SPN has a crackable service ticket
        if spns and not is_computer and not disabled:
            findings.append(Finding("high", sam, "kerberoastable",
                                     "user account exposes SPN(s): " + ", ".join(spns[:3])
                                     + (" ..." if len(spns) > 3 else "")))

        # AS-REP roasting
        if "DONT_REQ_PREAUTH" in flags and not disabled:
            findings.append(Finding("high", sam, "asrep-roastable",
                                     "Kerberos pre-auth disabled (DONT_REQ_PREAUTH)."))
        elif sam.lower() in asrep_users:
            findings.append(Finding("high", sam, "asrep-roastable",
                                     "AS-REP hash was retrievable without credentials."))

        # delegation
        if "TRUSTED_FOR_DELEGATION" in flags and not is_computer:
            findings.append(Finding("critical", sam, "unconstrained-delegation",
                                     "User account trusted for unconstrained delegation - "
                                     "can capture TGTs of anyone who authenticates to it."))
        elif "TRUSTED_FOR_DELEGATION" in flags:
            findings.append(Finding("high", sam, "unconstrained-delegation",
                                     "Computer trusted for unconstrained delegation."))
        if "TRUSTED_TO_AUTH_FOR_DELEGATION" in flags or e.get("msds-allowedtodelegateto"):
            targets = e.get("msds-allowedtodelegateto", [])
            findings.append(Finding("high", sam, "constrained-delegation",
                                     "Constrained delegation configured"
                                     + (" to " + ", ".join(targets[:2]) if targets else "")
                                     + " - abuse via S4U2Self/S4U2Proxy."))

        # weak account settings
        if "PASSWD_NOTREQD" in flags:
            findings.append(Finding("medium", sam, "password-not-required",
                                     "PASSWD_NOTREQD is set - the account may have a blank password."))
        if "ENCRYPTED_TEXT_PWD_ALLOWED" in flags:
            findings.append(Finding("high", sam, "reversible-encryption",
                                     "Password stored with reversible encryption."))
        if "USE_DES_KEY_ONLY" in flags:
            findings.append(Finding("medium", sam, "des-only",
                                     "DES-only keys - trivially crackable Kerberos encryption."))
        if "DONT_EXPIRE_PASSWORD" in flags and not is_computer:
            findings.append(Finding("low", sam, "password-never-expires",
                                     "Password never expires."))
        if first(e, "adminCount") == "1":
            findings.append(Finding("info", sam, "privileged",
                                     "adminCount=1 - privileged or formerly-privileged account."))

    if machine_quota is not None:
        try:
            q = int(machine_quota)
        except ValueError:
            q = None
        if q and q > 0:
            findings.append(Finding("medium", "<domain>", "machine-account-quota",
                                     "ms-DS-MachineAccountQuota=%d - any user can join %d machine "
                                     "account(s), enabling RBCD attacks." % (q, q)))

    findings.sort(key=lambda f: RANK.get(f.severity, 9))
    return findings


# --------------------------------------------------------------------------- #
# run mode (drives external tools when present)
# --------------------------------------------------------------------------- #
def _run(cmd, outfile):
    try:
        with open(outfile, "w") as fh:
            subprocess.run(cmd, stdout=fh, stderr=subprocess.DEVNULL,
                           timeout=300, check=False)
        with open(outfile, encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except (OSError, subprocess.SubprocessError):
        return ""


def run_mode(args):
    outdir = args.outdir or ("adscan_%s" % args.target.replace("/", "_"))
    os.makedirs(outdir, exist_ok=True)
    base_dn = ",".join("dc=" + p for p in args.domain.split("."))
    ldif = asrep = ""

    if shutil.which("ldapsearch"):
        ldif = _run(["ldapsearch", "-x", "-H", "ldap://" + args.target,
                     "-D", "%s@%s" % (args.user, args.domain), "-w", args.password or "",
                     "-b", base_dn,
                     "(|(servicePrincipalName=*)(userAccountControl=*))"],
                    os.path.join(outdir, "ldap.txt"))
    else:
        print("[!] ldapsearch not found - skipping LDAP collection", file=sys.stderr)

    if shutil.which("impacket-GetNPUsers"):
        asrep = _run(["impacket-GetNPUsers", "%s/%s:%s" % (args.domain, args.user,
                      args.password or ""), "-dc-ip", args.target, "-request"],
                     os.path.join(outdir, "asrep.txt"))

    if shutil.which("nxc"):
        _run(["nxc", "smb", args.target, "-u", args.user, "-p", args.password or "",
              "--shares"], os.path.join(outdir, "nxc_shares.txt"))

    entries = parse_ldif(ldif)
    findings = analyze(entries, parse_getnpusers(asrep))
    report(findings, outdir, args.json)
    return findings


# --------------------------------------------------------------------------- #
# reporting
# --------------------------------------------------------------------------- #
def tint(sev, s):
    if not sys.stdout.isatty():
        return s
    code = {"critical": "1;31", "high": "1;31", "medium": "1;33",
            "low": "1;34", "info": "0;90"}.get(sev, "0")
    return "\033[%sm%s\033[0m" % (code, s)


def report(findings, outdir=None, as_json=False):
    if as_json:
        payload = [f._asdict() for f in findings]
        print(json.dumps(payload, indent=2))
    else:
        if not findings:
            print("no misconfigurations found in the provided data")
        for f in findings:
            print("%s %-26s %s" % (tint(f.severity, "[%-8s]" % f.severity),
                                   f.account, f.issue))
            print("           %s" % f.detail)
    if outdir:
        with open(os.path.join(outdir, "report.json"), "w") as fh:
            json.dump([f._asdict() for f in findings], fh, indent=2)
        print("\n[+] saved %s" % os.path.join(outdir, "report.json"), file=sys.stderr)


def analyze_mode(args):
    ldif = asrep = ""
    if args.ldap:
        with open(args.ldap, encoding="utf-8", errors="ignore") as fh:
            ldif = fh.read()
    if args.asrep:
        with open(args.asrep, encoding="utf-8", errors="ignore") as fh:
            asrep = fh.read()
    findings = analyze(parse_ldif(ldif), parse_getnpusers(asrep),
                       machine_quota=args.machine_quota)
    report(findings, None, args.json)
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description="Find Active Directory misconfigurations.")
    sub = ap.add_subparsers(dest="mode", required=True)

    a = sub.add_parser("analyze", help="analyze already-captured output (offline)")
    a.add_argument("-l", "--ldap", help="ldapsearch / LDIF dump")
    a.add_argument("-a", "--asrep", help="impacket-GetNPUsers output")
    a.add_argument("-q", "--machine-quota", help="ms-DS-MachineAccountQuota value")
    a.add_argument("--json", action="store_true")

    r = sub.add_parser("run", help="collect with ldapsearch/impacket/nxc, then analyze")
    r.add_argument("-t", "--target", required=True, help="DC IP or host")
    r.add_argument("-d", "--domain", required=True, help="domain, e.g. corp.local")
    r.add_argument("-u", "--user", required=True)
    r.add_argument("-p", "--password", default="")
    r.add_argument("-o", "--outdir")
    r.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    findings = analyze_mode(args) if args.mode == "analyze" else run_mode(args)
    worst = min((RANK.get(f.severity, 9) for f in findings), default=9)
    return 2 if worst <= RANK["high"] else (1 if worst <= RANK["medium"] else 0)


if __name__ == "__main__":
    sys.exit(main())
