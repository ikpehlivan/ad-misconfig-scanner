<p align="center">
  <img src="assets/logo.png" width="260" alt="AD Misconfiguration Scanner">
</p>

<h1 align="center">AD Misconfiguration Scanner</h1>

<p align="center">
Reads an Active Directory LDAP dump and surfaces the usual wins: Kerberoasting,
AS-REP roasting, dangerous delegation, weak account flags and a loose machine
account quota.
</p>

<p align="center">
<img alt="python" src="https://img.shields.io/badge/python-3.8%2B-blue">
<img alt="deps" src="https://img.shields.io/badge/dependencies-none-success">
<img alt="tests" src="https://img.shields.io/badge/tests-15%20passing-success">
<img alt="license" src="https://img.shields.io/badge/license-MIT-lightgrey">
</p>

---

The old version shelled out to a handful of tools and counted lines. This splits
the work in two: collection (still just ldapsearch / impacket / netexec) and
analysis. The analysis is the part that matters, and it runs on a saved dump, so
you can pull the directory once and re-run the checks offline as often as you
like.

No Python packages to install - only the external AD tools, and only if you use
`run`.

## Two ways to use it

```
# analyze output you already captured (no network, no external tools)
python3 ad_misconfig.py analyze -l ldap.txt
python3 ad_misconfig.py analyze -l ldap.txt -a getnpusers.txt -q 10 --json

# collect and analyze in one go (needs ldapsearch / impacket-GetNPUsers / nxc)
python3 ad_misconfig.py run -t 10.0.0.1 -d corp.local -u user -p 'Passw0rd'
```

`analyze` wants an `ldapsearch`/LDIF dump (the LDIF parser handles folded lines
and base64 values). `-a` adds impacket-GetNPUsers output for AS-REP results, and
`-q` takes the `ms-DS-MachineAccountQuota` value if you have it.

## Example

```
$ python3 ad_misconfig.py analyze -l samples/ldap-sample.txt

[critical] oldsrv              unconstrained-delegation
           User account trusted for unconstrained delegation - can capture TGTs
           of anyone who authenticates to it.
[high    ] svc_sql             kerberoastable
           user account exposes SPN(s): MSSQLSvc/db01.example.local:1433
[high    ] jdoe                asrep-roastable
           Kerberos pre-auth disabled (DONT_REQ_PREAUTH).
```

(`samples/ldap-sample.txt` is a made-up directory for the demo.)

## What it flags

- **Kerberoastable** - user accounts (not computers) with an SPN
- **AS-REP roastable** - `DONT_REQ_PREAUTH`, or an account that gave up a hash to GetNPUsers
- **Unconstrained / constrained delegation** - `TRUSTED_FOR_DELEGATION`,
  `TRUSTED_TO_AUTH_FOR_DELEGATION`, `msDS-AllowedToDelegateTo`
- **PASSWD_NOTREQD** - possible blank password
- **Reversible encryption** and **DES-only** keys
- **Password never expires**
- **adminCount=1** - privileged accounts worth protecting
- **ms-DS-MachineAccountQuota > 0** - any user can add machines (RBCD)

Disabled accounts are kept out of the roasting results so you aren't chasing
dead ends. Exit status is 2 for a high/critical finding, 1 for medium.

Run it only against domains you're authorised to assess.
