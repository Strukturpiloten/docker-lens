"""Necessary-literal rejection retains original whole-line extraction semantics."""
import os
import unittest
from unittest.mock import patch

import test_native_pids_wiring as legacy


FAILURE = b'required native test native_capture::live_engine_capture_decodes failed (exit 101)\n'
SUMMARY = 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out;'
SAMPLES = (
    SUMMARY,
    'DOCKERLENS_NATIVE_CHECK: capture_input',
    'DOCKERLENS_NATIVE_CHECK: source_fixture_oracles',
    'DOCKERLENS_NATIVE_CHECK: membership_cleanup_unverified',
    'DOCKERLENS_NATIVE_CHECK: network_identity',
    'DOCKERLENS_NATIVE_CHECK: volume_identity',
    'DOCKERLENS_NATIVE_DNS_DIAG: peer=ready resolver=other_plain default_a=fail explicit_a=unrun dotted_a=unrun name_http=unrun ip_http=unrun edge_app=unrun cleanup=pass',
    'DOCKERLENS_NATIVE_COLLISION_DNS_DIAG: peer=backend category=cli_lookup exit=other response=other',
    'DOCKERLENS_NATIVE_CHECK: volume_labels_create',
    'DOCKERLENS_NATIVE_CHECK: pids_context',
    'DOCKERLENS_NATIVE_CHECK: identity_context',
    'DOCKERLENS_NATIVE_CHECK: health_metadata_derive',
    'DOCKERLENS_NATIVE_CHECK: network_attachment_oracle',
    'DOCKERLENS_NATIVE_CHECK: bind_relabel_rendered',
    'DOCKERLENS_NATIVE_CHECK: external_network_assessment',
    'DOCKERLENS_NATIVE_CHECK: port_ipv4',
    'DOCKERLENS_NATIVE_CHECK: target_start_reason_permission_denied',
    'DOCKERLENS_NATIVE_ERROR: endpoint',
    'DOCKERLENS_NATIVE_ERROR: selection',
    'DOCKERLENS_NATIVE_NETWORK_CLI_DIAG: exit=timeout category=firewall',
    'DOCKERLENS_NATIVE_WGET_DIAG: category=http_error',
    'DOCKERLENS_NATIVE_CONTROL_SUBNET_DIAG: sidecar_on_control_subnet=true',
    'DOCKERLENS_NATIVE_INTERNAL_SUBNET_DIAG: sidecar_on_internal_subnet=false',
    'DOCKERLENS_NATIVE_FIXTURE_SUBNET_DIAG: sidecar_on_fixture_subnet=unknown reason=unavailable',
    'DOCKERLENS_NATIVE_DEFAULT_BRIDGE_SUBNET_DIAG: sidecar_on_default_bridge_subnet=unknown reason=budget_exhausted',
    'DOCKERLENS_NATIVE_CLEANUP: internal_proof=fail',
)
# Independent list of every changed assignment; poison must never escape when
# the actual bounded result contains no matching observation.
DESTINATIONS = (
    'summary marker source_marker network_marker volume_marker dns_diag collision_dns_diag '
    'volume_label_marker pids_marker identity_marker health_metadata_marker '
    'network_attachment_marker bind_relabel_marker external_network_marker port_marker '
    'reason_marker error_category selection_error network_cli_diag wget_diag control_subnet_diag '
    'internal_subnet_diag default_bridge_subnet_diag internal_cleanup'
).split()


class AbsentMarkerTests(unittest.TestCase):
    wrapper = legacy.PidsWiringTests.wrapper

    def run_generic(self, raw, *, expected=(), status=101):
        result, calls = self.wrapper(raw, status=status, target='native_capture',
                                     test_name='live_engine_capture_decodes')
        self.assertEqual(len(calls), 2)
        self.assertIn('--list', calls[0]['argv'])
        self.assertIn('--exact', calls[1]['argv'])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b'')
        self.assertEqual(result.stderr, FAILURE + b''.join(line.encode() + b'\n' for line in expected))

    def test_each_existing_generic_family_retains_exact_extraction(self):
        for record in SAMPLES:
            with self.subTest(record=record):
                self.run_generic(record, expected=(record,))

    def test_literal_presence_never_admits_malformed_or_split_records(self):
        for record in SAMPLES:
            with self.subTest(record=record):
                self.run_generic('private-prefix ' + record + '\n' + record + ' PRIVATE_MARKER_CANARY',
                                 expected=(SUMMARY,) if record == SUMMARY else ())
        self.run_generic('DOCKERLENS_NATIVE_CHECK: network_\nidentity\nDOCKERLENS_NATIVE_ERROR:\nendpoint')

    def test_absence_clears_inherited_destinations(self):
        with patch.dict(os.environ, {key: 'PRIVATE_INHERITED_CANARY' for key in DESTINATIONS}):
            self.run_generic('unrelated private text')
            self.run_generic('DOCKERLENS_NATIVE_CHECK: network_private')
            self.run_generic('')

    def test_last_match_and_fixed_cross_family_precedence_ignore_input_order(self):
        self.run_generic('DOCKERLENS_NATIVE_CHECK: network_identity\nDOCKERLENS_NATIVE_CHECK: network_render',
                         expected=('DOCKERLENS_NATIVE_CHECK: network_render',))
        self.run_generic('DOCKERLENS_NATIVE_CHECK: network_render\nDOCKERLENS_NATIVE_CHECK: network_identity',
                         expected=('DOCKERLENS_NATIVE_CHECK: network_identity',))
        for lines in (('DOCKERLENS_NATIVE_CHECK: volume_identity', 'DOCKERLENS_NATIVE_CHECK: network_identity'),
                      ('DOCKERLENS_NATIVE_CHECK: network_identity', 'DOCKERLENS_NATIVE_CHECK: volume_identity')):
            self.run_generic('\n'.join(lines), expected=('DOCKERLENS_NATIVE_CHECK: volume_identity',))
        self.run_generic('DOCKERLENS_NATIVE_ERROR: selection\nDOCKERLENS_NATIVE_ERROR: endpoint',
                         expected=('DOCKERLENS_NATIVE_ERROR: selection',))

    def test_lookalikes_do_not_mask_valid_matches_on_other_lines(self):
        self.run_generic('DOCKERLENS_NATIVE_CHECK: network_identity\nDOCKERLENS_NATIVE_CHECK: network_PRIVATE',
                         expected=('DOCKERLENS_NATIVE_CHECK: network_identity',))
        self.run_generic('DOCKERLENS_NATIVE_CHECK: volume_labels_create\nDOCKERLENS_NATIVE_CHECK: volume_identity',
                         expected=('DOCKERLENS_NATIVE_CHECK: volume_labels_create',))
        self.run_generic('DOCKERLENS_NATIVE_FIXTURE_SUBNET_DIAG: sidecar_on_fixture_subnet=true\n'
                         'DOCKERLENS_NATIVE_INTERNAL_SUBNET_DIAG: sidecar_on_internal_subnet=false',
                         expected=('DOCKERLENS_NATIVE_INTERNAL_SUBNET_DIAG: sidecar_on_internal_subnet=false',))

    def test_fixed_output_order_and_numeric_summary_survive_mixed_markers(self):
        lines = ('DOCKERLENS_NATIVE_CLEANUP: internal_proof=fail',
                 'DOCKERLENS_NATIVE_WGET_DIAG: category=http_error', SUMMARY,
                 'DOCKERLENS_NATIVE_ERROR: endpoint', 'DOCKERLENS_NATIVE_CHECK: network_identity',
                 'DOCKERLENS_NATIVE_CONTROL_SUBNET_DIAG: sidecar_on_control_subnet=true')
        expected = (lines[4], lines[3], lines[1], lines[5], lines[0], SUMMARY)
        self.run_generic('\n'.join(lines), expected=expected)
        self.run_generic('\n'.join(reversed(lines)), expected=expected)

    def test_existing_locale_is_preserved_with_unrelated_multibyte_text(self):
        for locale in ('C', 'C.UTF-8'):
            with self.subTest(locale=locale), patch.dict(os.environ, {'LC_ALL': locale}):
                self.run_generic('unrelated 保護\nDOCKERLENS_NATIVE_CHECK: network_identity',
                                 expected=('DOCKERLENS_NATIVE_CHECK: network_identity',))


if __name__ == '__main__':
    unittest.main()
