import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ad_misconfig as A

# Entirely fictitious directory (example.local, RFC 2606). Nothing real.
LDIF = """\
dn: CN=svc_sql,OU=Service,DC=example,DC=local
objectClass: user
sAMAccountName: svc_sql
userAccountControl: 512
servicePrincipalName: MSSQLSvc/db01.example.local:1433

dn: CN=jdoe,OU=Users,DC=example,DC=local
objectClass: user
sAMAccountName: jdoe
userAccountControl: 4194816

dn: CN=blankpw,DC=example,DC=local
objectClass: user
sAMAccountName: blankpw
userAccountControl: 544

dn: CN=oldsrv,DC=example,DC=local
objectClass: user
sAMAccountName: oldsrv
userAccountControl: 524800

dn: CN=WEB01,OU=Computers,DC=example,DC=local
objectClass: computer
sAMAccountName: WEB01$
userAccountControl: 4096
servicePrincipalName: HOST/WEB01.example.local

dn: CN=disabled_svc,DC=example,DC=local
objectClass: user
sAMAccountName: disabled_svc
userAccountControl: 514
servicePrincipalName: HTTP/old.example.local

dn: CN=administrator,DC=example,DC=local
objectClass: user
sAMAccountName: administrator
userAccountControl: 512
adminCount: 1
"""


def by_issue(findings):
    out = {}
    for f in findings:
        out.setdefault(f.issue, []).append(f.account)
    return out


class UacDecode(unittest.TestCase):
    def test_known_flags(self):
        self.assertEqual(A.uac_flags(512), {"NORMAL_ACCOUNT"})
        self.assertIn("DONT_REQ_PREAUTH", A.uac_flags(4194816))
        self.assertIn("TRUSTED_FOR_DELEGATION", A.uac_flags(524800))
        self.assertIn("PASSWD_NOTREQD", A.uac_flags(544))

    def test_garbage_is_empty(self):
        self.assertEqual(A.uac_flags("not-a-number"), set())


class LdifParsing(unittest.TestCase):
    def test_entry_count(self):
        self.assertEqual(len(A.parse_ldif(LDIF)), 7)

    def test_multivalue_and_lookup(self):
        e = A.parse_ldif(LDIF)[0]
        self.assertEqual(A.first(e, "sAMAccountName"), "svc_sql")

    def test_line_folding(self):
        folded = ("dn: CN=x,DC=example,DC=local\n"
                  "sAMAccountName: x\n"
                  "description: a long value that cont\n inues here\n")
        e = A.parse_ldif(folded)[0]
        self.assertEqual(A.first(e, "description"), "a long value that continues here")

    def test_base64_value(self):
        e = A.parse_ldif("dn: CN=y\nsAMAccountName:: anNtaXRo\n")[0]
        self.assertEqual(A.first(e, "sAMAccountName"), "jsmith")


class GetNPUsers(unittest.TestCase):
    def test_extract_accounts(self):
        out = ("Name  MemberOf  PasswordLastSet\n"
               "$krb5asrep$23$roastme@EXAMPLE.LOCAL:aabbcc...\n")
        self.assertEqual(A.parse_getnpusers(out), {"roastme"})


class Analysis(unittest.TestCase):
    def setUp(self):
        self.f = A.analyze(A.parse_ldif(LDIF))
        self.idx = by_issue(self.f)

    def test_kerberoast_user_only(self):
        self.assertIn("svc_sql", self.idx.get("kerberoastable", []))
        self.assertNotIn("WEB01$", self.idx.get("kerberoastable", []))  # computer
        self.assertNotIn("disabled_svc", self.idx.get("kerberoastable", []))  # disabled

    def test_asrep_from_uac(self):
        self.assertIn("jdoe", self.idx.get("asrep-roastable", []))

    def test_unconstrained_delegation_is_critical(self):
        hit = [f for f in self.f if f.issue == "unconstrained-delegation"]
        self.assertTrue(hit)
        self.assertEqual(hit[0].account, "oldsrv")
        self.assertEqual(hit[0].severity, "critical")

    def test_password_not_required(self):
        self.assertIn("blankpw", self.idx.get("password-not-required", []))

    def test_admincount_flagged(self):
        self.assertIn("administrator", self.idx.get("privileged", []))

    def test_asrep_from_getnpusers(self):
        ldif = ("dn: CN=roastme,DC=example,DC=local\n"
                "objectClass: user\nsAMAccountName: roastme\nuserAccountControl: 512\n")
        f = A.analyze(A.parse_ldif(ldif), asrep_users={"roastme"})
        self.assertTrue(any(x.issue == "asrep-roastable" for x in f))

    def test_machine_account_quota(self):
        f = A.analyze([], machine_quota="10")
        self.assertTrue(any(x.issue == "machine-account-quota" for x in f))
        f0 = A.analyze([], machine_quota="0")
        self.assertFalse(any(x.issue == "machine-account-quota" for x in f0))

    def test_severity_sorted(self):
        ranks = [A.RANK[f.severity] for f in self.f]
        self.assertEqual(ranks, sorted(ranks))


if __name__ == "__main__":
    unittest.main(verbosity=2)
