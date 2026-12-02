"""Enrollment ACL primary-group fallback, without a Flask app or live directory."""
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from ldap3.utils.conv import escape_bytes, escape_filter_chars

from services.ad_connector import lookup


BASE = 'DC=contoso,DC=corp'
DOMAIN = 'S-1-5-21-1-2-3'
ALLOWED = f'CN=Enroll,OU=Groups,{BASE}'
IN_CHAIN = 'memberOf:1.2.840.113556.1.4.1941:'


def account(rid=513, sid=f'{DOMAIN}-1100'):
    return SimpleNamespace(
        objectSid=SimpleNamespace(raw_values=[lookup._sid_string_to_bytes(sid)]),
        primaryGroupID=SimpleNamespace(value=rid),
    )


class TestPrimaryGroupMembership(TestCase):
    def check(self, answers, group=ALLOWED, sam='alice', base=BASE):
        config = SimpleNamespace(enabled=True, server='dc.contoso.corp',
                                 base_dn=base, domain_sid=DOMAIN)
        conn = SimpleNamespace(unbind=lambda: None)
        with patch.object(lookup, '_connect', return_value=conn), \
                patch.object(lookup, '_search', side_effect=answers) as search:
            result = lookup.is_member_of_group(config, sam, group)
        return result, search.call_args_list

    def test_primary_groups_for_users_computers_and_custom_groups(self):
        for sam, rid in [('alice', 513), ('PC$', 515), ('DC$', 516), ('alice', 1200)]:
            with self.subTest(sam=sam, rid=rid):
                result, calls = self.check([[], [account(rid)], [object()]], sam=sam)
                self.assertIs(result, True)
                self.assertEqual(calls[1].args[2], f'(sAMAccountName={sam})')
                primary_sid = escape_bytes(lookup._sid_string_to_bytes(f'{DOMAIN}-{rid}'))
                self.assertEqual(calls[2].args[2],
                                 f'(&(objectClass=group)(objectSid={primary_sid})'
                                 f'(|(distinguishedName={ALLOWED})({IN_CHAIN}={ALLOWED})))')

    def test_primary_group_outside_account_base_can_match_parent_group(self):
        result, calls = self.check([[], [account()], [object()]],
                                   base=f'OU=People,{BASE}')
        self.assertIs(result, True)
        self.assertEqual(calls[1].args[1], f'OU=People,{BASE}')
        self.assertEqual(calls[2].args[1], BASE)
        self.assertIn(f'({IN_CHAIN}={ALLOWED})', calls[2].args[2])

    def test_named_group_uses_resolved_dn(self):
        result, calls = self.check([[SimpleNamespace(entry_dn=ALLOWED)], [],
                                    [account()], [object()]], group='Enroll')
        self.assertIs(result, True)
        self.assertIn(f'(distinguishedName={ALLOWED})', calls[-1].args[2])

    def test_existing_membership_needs_no_fallback(self):
        result, calls = self.check([[object()]])
        self.assertIs(result, True)
        self.assertEqual(len(calls), 1)

    def test_nonmember_is_denied(self):
        result, _ = self.check([[], [account()], []])
        self.assertIs(result, False)

    def test_missing_account_is_denied(self):
        result, calls = self.check([[], []])
        self.assertIs(result, False)
        self.assertEqual(len(calls), 2)

    def test_ambiguous_account_is_unreachable(self):
        first, second = account(), account()
        first.entry_dn, second.entry_dn = f'CN=a,{BASE}', f'CN=b,{BASE}'
        result, _ = self.check([[], [first, second]])
        self.assertIs(result, lookup.UNREACHABLE)

    def test_lookup_failures_never_grant_membership(self):
        for answers in ([lookup.UNREACHABLE], [[], lookup.UNREACHABLE],
                        [[], [account()], lookup.UNREACHABLE],
                        [[], [account()], RuntimeError('LDAP failed')]):
            with self.subTest(answers=answers):
                result, _ = self.check(answers)
                self.assertIs(result, lookup.UNREACHABLE)

    def test_unusable_primary_group_data_is_unreachable(self):
        entries = [account(rid=-1), account(rid=2 ** 32), account(rid='bad'),
                   account(sid='S-1-5-21-9-8-7-1100'),
                   SimpleNamespace(), account()]
        entries[-1].objectSid.raw_values = [b'bad SID']
        for entry in entries:
            with self.subTest(entry=entry):
                result, calls = self.check([[], [entry]])
                self.assertIs(result, lookup.UNREACHABLE)
                self.assertEqual(len(calls), 2)

    def test_filter_values_are_escaped_on_fallback(self):
        group = f'CN=Enroll (pilot),OU=Groups,{BASE}'
        sam = 'alice*)(sAMAccountName=*)'
        result, calls = self.check([[], [account()], []], group=group, sam=sam)
        self.assertIs(result, False)
        self.assertEqual(calls[1].args[2], f'(sAMAccountName={escape_filter_chars(sam)})')
        self.assertIn(f'(distinguishedName={escape_filter_chars(group)})', calls[2].args[2])
