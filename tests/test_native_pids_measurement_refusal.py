"""Independent closed measurement diagnostics through the real exact wrapper."""
from hashlib import sha256
from pathlib import Path
import unittest

import test_native_pids_wiring as legacy
from test_native_pids_wiring import HANDOFF, SELECTED, SETUP_REFUSAL, OrderedCaseTest, ordered_case_calls
from test_native_pids_matching import EXPECTED as MATCHING_SITES

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL: code="
FAMILY = "DOCKERLENS_NATIVE_PIDS_MEASUREMENT_REFUSAL"
SUCCESS = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 100 filtered out;"
SECRET = "PRIVATE_MEASUREMENT_CANARY"
# Authored from an independent callsite/return audit of measure and its helpers,
# not loaded from the production registry or formatter. OuterFinalize is not a
# measurement operation; its pids-shutdown code deliberately remains excluded.
EXPECTED_CODES = """
pids-acquisition pids-actor pids-ancestor-custody pids-ancestors pids-ancillary
pids-artifact pids-artifact-copy pids-artifact-copy-io pids-attribution pids-budget
pids-capture pids-case pids-cases pids-cgroup-type pids-child-custody
pids-childless-leaves pids-configured-fixture pids-controller pids-controller-capture
pids-controller-deadline pids-controller-eof pids-controller-frame
pids-controller-read pids-controller-sequence pids-controller-slot
pids-controller-status pids-controller-write pids-create pids-created-id
pids-deadline pids-decode pids-distinct-leaves pids-enforcer pids-eof pids-facts
pids-fork-effect pids-frame pids-frames pids-fresh-name pids-global-custody
pids-global-headroom pids-headroom pids-hierarchy-root pids-id
pids-independent-literal pids-info pids-input pids-integer pids-intent pids-json
pids-kernel pids-kernel-identity pids-limit pids-measurement-custody pids-nproc
pids-observation pids-observation-pair pids-outer-type pids-package pids-plan
pids-prerequisite pids-read pids-render pids-reservation pids-reuse pids-schema
pids-sequence pids-slot pids-source-budget pids-start pids-status pids-task-custody
pids-tasks pids-type-edge pids-unqualified-destination pids-version pids-worker
pids-write
""".split()


class MeasurementRefusalTests(OrderedCaseTest):
    wrapper = legacy.PidsWiringTests.wrapper

    def test_independent_inventory_exact_packaged_bytes_and_constructor_boundary(self):
        registry = (ROOT / "src/native_pids_measurement_refusals.txt").read_bytes()
        self.assertEqual(len(EXPECTED_CODES), 78)
        self.assertEqual(EXPECTED_CODES, sorted(set(EXPECTED_CODES)))
        self.assertEqual(registry, ("\n".join(EXPECTED_CODES) + "\n").encode())
        self.assertEqual(sha256(registry).hexdigest(), "7e69a1dd044be9883d7bc9c22c1c6e64117435ec602f3b4af7f6ec6fedd54401")
        self.assertNotIn("pids-shutdown", EXPECTED_CODES)
        self.assertNotIn("pids-bootstrap", EXPECTED_CODES)
        self.assertIn("pids-budget", EXPECTED_CODES)  # Shared reservation helper.
        self.assertIn('"src/**"', (ROOT / "Cargo.toml").read_text())
        constructor = (ROOT / "src/native_pids_setup_refusals.txt").read_text().splitlines()
        self.assertEqual(len(constructor), 32)
        self.assertIn("pids-bootstrap", constructor)
        self.assertNotIn("pids-version", constructor)

    def test_every_authored_measurement_code_projects_once_only_on_failure(self):
        def invoke(code):
            return self.wrapper(PREFIX + code, status=101)

        with ordered_case_calls(self, EXPECTED_CODES + ["unclassified"], invoke) as results:
            for code, take in results:
                with self.subTest(code=code):
                    result, trace = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(len(trace), 2)
                    self.assertEqual(result.stderr.count((PREFIX + code + "\n").encode()), 1)
                    self.assertIn(b"(exit 101)", result.stderr)
                    self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_unknown_private_cross_family_and_unterminated_records_never_project(self):
        for code in ("new", "pids-unknown", "pids-bootstrap", "pids-shutdown", "memory-effect", "nofile-status",
                     "/tmp/" + SECRET, "pids-version ", "pids-version\r" + SECRET, "pids-version:" + SECRET,
                     "pids-version\n" + PREFIX + "pids-info", "pids-version\0" + SECRET,
                     "\x1b[31mpids-version", "保護", SECRET * 100):
            with self.subTest(code=code):
                result, _ = self.wrapper(PREFIX + code, status=101)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
                self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        result, _ = self.wrapper(PREFIX + "pids-version", status=101, terminate_output=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_duplicate_or_mixed_observation_families_do_not_select_a_phase(self):
        line = PREFIX + "pids-version"
        for other in (line, PREFIX + "pids-info", SETUP_REFUSAL + "pids-outer",
                      "DOCKERLENS_NATIVE_PIDS_IO: phase=ready kind=eof",
                      "DOCKERLENS_NATIVE_PIDS_START: s=s_imports k=import",
                      "DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt"):
            for output in (line + "\n" + other, other + "\n" + line):
                result, _ = self.wrapper(output, status=101)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
                self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)

    def test_any_measurement_prefix_contradicts_success_without_printing_native_values(self):
        for line in (PREFIX + "pids-version", PREFIX + SECRET, FAMILY, FAMILY + ":private=" + SECRET,
                     PREFIX + "pids-version\0" + SECRET):
            for status in (0, 101):
                for positive in (SUCCESS, "DOCKERLENS_NATIVE_CHECK: pids_evidence"):
                    result, _ = self.wrapper(line + "\n" + positive, status=status)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(b"required native test passed:", result.stdout + result.stderr)
                    self.assertNotIn(b"test result: ok.", result.stdout + result.stderr)
                    self.assertNotIn(b"pids_evidence", result.stdout + result.stderr)
                    self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
                    self.assertNotIn((PREFIX + "pids-version").encode(), result.stdout + result.stderr)

    def test_registry_missing_alias_or_same_shape_substitution_cannot_project(self):
        registry = (ROOT / "src/native_pids_measurement_refusals.txt").read_bytes()
        changed = registry.replace(b"pids-version", b"pids-verson")
        self.assertEqual(len(changed.splitlines()), 78)
        self.assertEqual(changed.splitlines(), sorted(set(changed.splitlines())))
        for kind, value in [(kind, registry) for kind in ("missing", "symlink", "fifo", "hardlink", "writable")] + [
                ("file", b""), ("file", registry[:-1]), ("file", changed), ("file", b"x" * 2263)]:
            result, _ = self.wrapper(PREFIX + "pids-version", status=101,
                                     measurement_registry=value, measurement_registry_kind=kind)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_original_error_cleanup_handoff_timeout_and_private_panic_remain_dominant(self):
        line = PREFIX + "pids-info"
        for status in (101, 124, 130, 143):
            failure = ("DOCKERLENS_NATIVE_CHECK: pids_context\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line + "\n"
                       + f"thread '{SELECTED}' panicked at src/native_pids_tests.rs:123:4:\n" + SECRET + "\n" + HANDOFF)
            result, _ = self.wrapper(failure, status=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"(exit {status})".encode(), result.stderr)
            self.assertIn(line.encode(), result.stderr)
            self.assertIn(HANDOFF.encode(), result.stderr)
            self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        result, _ = self.wrapper(line, status=101, capture_failure="cleanup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"private capture cleanup unavailable", result.stderr)

    def test_foreign_selector_and_raw_capture_uncertainty_cannot_admit_measurement(self):
        for status in (0, 101):
            result, _ = self.wrapper(PREFIX + "pids-version" + "\n" + SUCCESS, status=status,
                                     test_name="different_native_pids_test")
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
            self.assertNotIn(b"required native test passed:", result.stdout + result.stderr)
        for output in ((PREFIX + "pids-version\0" + SECRET).encode(), b"x" * 1048577):
            result, _ = self.wrapper(output, status=0)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
        for failure in ("create", "write"):
            result, _ = self.wrapper(PREFIX + "pids-version", status=101, capture_failure=failure)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_diagnostic_occurs_after_existing_cleanup_and_no_acceptance_data_changes(self):
        source = (ROOT / "src/native_pids_tests.rs").read_text()
        live = source[source.index("fn live_pids_limits_and_effects_match_engine()"):]
        self.assertLess(live.index("terminal_cleanup("), live.index("pids_configured_fixture_diagnostic("))
        self.assertLess(live.index("pids_configured_fixture_diagnostic("), live.index('panic!("private native PIDs observation refused")'))
        self.assertIn("Ok(Err(phase))", live)
        self.assertIn('include_str!("native_pids_measurement_refusals.txt")', source)
        result, _ = self.wrapper(SUCCESS, status=0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)


    @staticmethod
    def configured_line(slot="cli16", checks="11111111110111", shapes=None, lengths="11"):
        if shapes is None:
            shapes = "string,string,string,string,false,string,string,sixteen,null,array,array,zero"
        return (PREFIX + "pids-configured-fixture slot=" + slot + " checks=" + checks
                + " shapes=" + shapes + " lengths=" + lengths)

    def test_configured_witness_projects_independently_coherent_slots_checks_and_shapes(self):
        # Literal expected limit classes for all six roles, independent of the
        # wrapper mapping. The sole mismatch is Init=null versus explicit false.
        cases = (("cli16", "sixteen"), ("cli64", "sixty_four"), ("cli_unlimited", "null"),
                            ("rendered16", "sixteen"), ("rendered64", "sixty_four"), ("rendered_unlimited", "null"))

        lines = (self.configured_line(
            slot=slot, shapes="string,string,string,string,false,string,string," + limit + ",null,array,array,zero")
            for slot, limit in cases)
        with ordered_case_calls(self, lines, lambda line: self.wrapper(line, status=101)) as results:
            for line, take in results:
                result, trace = take()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(trace), 2)
                self.assertEqual(result.stderr.count((line + "\n").encode()), 1)

        passing_shapes = "string,string,string,string,false,string,string,sixteen,false,array,array,zero"
        # Coherent failures authored per predicate, not arbitrary bit flips on
        # a stale null-Init record. Noncanonical Id also cannot equal created Id.
        cases = (
            ("HTTP status", "01111111111111", passing_shapes, "11"),
            ("noncanonical Id", "10011111111111", passing_shapes, "11"),
            ("different canonical Id", "11011111111111", passing_shapes, "11"),
            ("different name", "11101111111111", passing_shapes, "11"),
            ("different image", "11110111111111", passing_shapes, "11"),
            ("different original owner", "11111011111111", passing_shapes, "11"),
            ("running true", "11111101111111", "string,string,string,string,true,string,string,sixteen,false,array,array,zero", "11"),
            ("different experiment owner", "11111110111111", passing_shapes, "11"),
            ("different slot label", "11111111011111", passing_shapes, "11"),
            ("different limit", "11111111101111", "string,string,string,string,false,string,string,sixty_four,false,array,array,zero", "11"),
            ("Init null", "11111111110111", "string,string,string,string,false,string,string,sixteen,null,array,array,zero", "11"),
            ("different entrypoint contents", "11111111111011", passing_shapes, "11"),
            ("different command contents", "11111111111101", passing_shapes, "11"),
            ("nonzero restarts", "11111111111110", "string,string,string,string,false,string,string,sixteen,false,array,array,integer", "11"),
            ("different entrypoint length", "11111111111011", passing_shapes, "01"),
            ("different command length", "11111111111101", passing_shapes, "10"),
            ("nonarray entrypoint and command", "11111111111001", "string,string,string,string,false,string,string,sixteen,false,null,object,zero", "00"),
        )
        lines = ((label, self.configured_line(checks=checks, shapes=shapes, lengths=lengths))
                 for label, checks, shapes, lengths in cases)
        with ordered_case_calls(self, lines, lambda case: self.wrapper(case[1], status=101)) as results:
            for (label, line), take in results:
                with self.subTest(label=label):
                    result, _ = take()
                    self.assertIn((line + "\n").encode(), result.stderr)

        # Every allowed shape is coherent at Id with both syntax and equality
        # false; even a string may contain a noncanonical private value.
        cases = ("missing", "null", "false", "true", "zero", "minus_one", "sixteen", "sixty_four",
                      "integer", "number", "string", "array", "object")

        lines = (self.configured_line(checks="10011111111111",
                                     shapes=",".join([shape, *passing_shapes.split(",")[1:]]))
                 for shape in cases)
        with ordered_case_calls(self, lines, lambda line: self.wrapper(line, status=101)) as results:
            for line, take in results:
                result, _ = take()
                self.assertIn((line + "\n").encode(), result.stderr)
        line = self.configured_line(checks="01111011110101", lengths="10")
        result, _ = self.wrapper(line + "\n" + SECRET, status=101)
        self.assertIn((line + "\n").encode(), result.stderr)
        self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)

    def test_configured_witness_rejects_cross_field_contradictions(self):
        # Keep HTTP=false in every contradictory case so the all-true guard
        # cannot mask a missing cross-field rule. All other starting facts are
        # independently coherent, including explicit Init=false.
        checks = "01111111111111"
        shapes = "string,string,string,string,false,string,string,sixteen,false,array,array,zero".split(",")
        cases = []
        for label, field in (("canonical Id requires string", 0), ("name requires string", 1),
                             ("image requires string", 2), ("original owner requires string", 3),
                             ("experiment owner requires string", 5), ("slot label requires string", 6)):
            changed = shapes.copy()
            changed[field] = "null"
            cases.append((label, self.configured_line(checks=checks, shapes=",".join(changed))))
        cases.append(("equal Id implies canonical", self.configured_line(checks="00111111111111", shapes=",".join(shapes))))

        for label, bit, field in (("Running", 6, 4), ("Init", 10, 8)):
            changed_checks = checks[:bit] + "0" + checks[bit + 1:]
            cases.append((label + " false must match", self.configured_line(checks=changed_checks, shapes=",".join(shapes))))
            for wrong_shape in ("missing", "null", "true", "zero", "string"):
                changed = shapes.copy()
                changed[field] = wrong_shape
                cases.append((label + " nonfalse must not match " + wrong_shape,
                              self.configured_line(checks=checks, shapes=",".join(changed))))

        for slot, expected, wrong in (("cli16", "sixteen", "sixty_four"), ("cli64", "sixty_four", "minus_one"),
                                     ("cli_unlimited", "null", "zero"), ("rendered16", "sixteen", "minus_one"),
                                     ("rendered64", "sixty_four", "sixteen"), ("rendered_unlimited", "null", "sixteen")):
            changed = shapes.copy()
            changed[7] = expected
            cases.append((slot + " authored limit must match", self.configured_line(slot=slot, checks="01111111101111", shapes=",".join(changed))))
            changed[7] = wrong
            cases.append((slot + " wrong limit must not match", self.configured_line(slot=slot, checks=checks, shapes=",".join(changed))))
        for wrong_shape in ("missing", "null", "false", "number", "integer"):
            changed = shapes.copy()
            changed[7] = wrong_shape
            cases.append(("invalid limit shape " + wrong_shape, self.configured_line(checks=checks, shapes=",".join(changed))))

        cases.append(("zero restarts must match", self.configured_line(checks="01111111111110", shapes=",".join(shapes))))
        for wrong_shape in ("missing", "null", "false", "integer", "number"):
            changed = shapes.copy()
            changed[11] = wrong_shape
            cases.append(("nonzero restart shape " + wrong_shape, self.configured_line(checks=checks, shapes=",".join(changed))))

        for label, bit, field, lengths in (("entrypoint", 11, 9, "01"), ("command", 12, 10, "10")):
            changed = shapes.copy()
            changed[field] = "string"
            nonmatch = checks[:bit] + "0" + checks[bit + 1:]
            cases.append((label + " nonarray cannot have matching length",
                          self.configured_line(checks=nonmatch, shapes=",".join(changed))))
            cases.append((label + " nonarray cannot match contents",
                          self.configured_line(checks=checks, shapes=",".join(changed), lengths=lengths)))
            cases.append((label + " wrong array length cannot match contents",
                          self.configured_line(checks=checks, shapes=",".join(shapes), lengths=lengths)))
        def invoke(case):
            _, line = case
            return self.wrapper(line, status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for (label, _), take in results:
                with self.subTest(label=label):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_configured_witness_rejects_incomplete_unknown_reordered_or_private_metadata(self):
        valid = self.configured_line()
        shapes = "string,string,string,string,false,string,string,sixteen,null,array,array,zero"
        malformed = [
            self.configured_line(slot="cli17"), self.configured_line(slot=SECRET),
            self.configured_line(checks="1" * 14), self.configured_line(checks="0" * 13),
            self.configured_line(checks="0" * 15), self.configured_line(checks="2" + "0" * 13),
            self.configured_line(shapes=shapes + ",null"), self.configured_line(shapes=",".join(shapes.split(",")[:-1])),
            self.configured_line(shapes=shapes.replace("sixteen", "sixteen:" + SECRET)),
            self.configured_line(shapes=shapes.replace("sixteen", "16")),
            self.configured_line(lengths="0"), self.configured_line(lengths="000"), self.configured_line(lengths="02"),
            valid.replace(" slot=cli16 checks=11111111110111", " checks=11111111110111 slot=cli16"),
            valid.replace(" slot=cli16", " slot=cli16 slot=cli16"),
            valid + " lengths=11", valid + " private=" + SECRET, valid + " ", valid + "\r" + SECRET,
            valid + "\0" + SECRET, valid + "x" * 400,
            valid.replace("code=pids-configured-fixture", "code=pids-info"),
            valid.replace("code=pids-configured-fixture", "code=unclassified"),
            valid.replace(" shapes=", "  shapes="),
        ]

        def invoke(line):
            return self.wrapper(line, status=101)

        with ordered_case_calls(self, malformed, invoke) as results:
            for line, take in results:
                with self.subTest(line=line):
                    result, _ = take()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
                    self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        result, _ = self.wrapper(valid, status=101, terminate_output=False)
        self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_configured_witness_retains_duplicate_mixed_success_and_foreign_selector_refusals(self):
        line = self.configured_line()
        for other in (line, PREFIX + "pids-configured-fixture", PREFIX + "pids-info",
                      SETUP_REFUSAL + "pids-outer", "DOCKERLENS_NATIVE_PIDS_IO: phase=ready kind=eof",
                      "DOCKERLENS_NATIVE_PIDS_START: s=s_imports k=import", "DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt"):
            for output in (line + "\n" + other, other + "\n" + line):
                result, _ = self.wrapper(output, status=101)
                self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
        for status in (0, 101):
            for positive in (SUCCESS, "DOCKERLENS_NATIVE_CHECK: pids_evidence"):
                result, _ = self.wrapper(line + "\n" + positive, status=status)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(line.encode(), result.stdout + result.stderr)
                self.assertNotIn(b"required native test passed:", result.stdout + result.stderr)
                self.assertNotIn(b"test result: ok.", result.stdout + result.stderr)
            result, _ = self.wrapper(line, status=status, test_name="different_native_pids_test")
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_configured_witness_keeps_original_panic_timeout_and_cleanup_dominance(self):
        line = self.configured_line()
        for status in (101, 124, 130, 143):
            output = ("DOCKERLENS_NATIVE_CHECK: pids_context\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line
                      + f"\nthread '{SELECTED}' panicked at src/native_pids_tests.rs:123:4:\n" + SECRET + "\n" + HANDOFF)
            result, _ = self.wrapper(output, status=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"(exit {status})".encode(), result.stderr)
            self.assertIn((line + "\n").encode(), result.stderr)
            self.assertIn(HANDOFF.encode(), result.stderr)
            self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        result, _ = self.wrapper(line, status=101, capture_failure="cleanup")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"private capture cleanup unavailable", result.stderr)
        for failure in ("create", "write"):
            result, _ = self.wrapper(line, status=101, capture_failure=failure)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)

    def test_bare_configured_phase_remains_available_when_no_witness_is_constructed(self):
        line = PREFIX + "pids-configured-fixture"
        result, _ = self.wrapper(line, status=101)
        self.assertIn((line + "\n").encode(), result.stderr)
        self.assertNotIn(b" slot=", result.stdout + result.stderr)


    def test_eof_caller_context_projects_only_for_eof_after_cleanup_and_closed_slot_phase(self):
        valid = [("locate_batch", "none", "none"), ("seal_measurements", "none", "none")]
        for slot in ("cli16", "cli64", "cli_unlimited", "rendered16", "rendered64", "rendered_unlimited"):
            valid.extend(("sample", slot, phase) for phase in ("before", "at_limit", "after_release",
                          "after_failure" if slot.endswith("16") else "control"))
        lines = (PREFIX + f"pids-eof caller={caller} slot={slot} phase={phase}"
                 for caller, slot, phase in valid)

        def invoke(line):
            return self.wrapper("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line, status=101)

        with ordered_case_calls(self, lines, invoke) as results:
            for line, take in results:
                result, trace = take()
                self.assertEqual(len(trace), 2)
                self.assertEqual(result.stderr.count((line + "\n").encode()), 1)
                self.assertNotEqual(result.returncode, 0)

    def test_eof_caller_context_refuses_stale_unknown_mixed_and_success_records(self):
        line = PREFIX + "pids-eof caller=sample slot=cli16 phase=after_failure"
        invalid = [line.replace("pids-eof", "pids-read"), line.replace("cli16", "cli64"),
                   line.replace("after_failure", "control"), line.replace("cli16", SECRET),
                   line.replace("sample", "locate_batch"), line + " " + SECRET,
                   line + "\r", line + "\0" + SECRET, line + "\n" + line,
                   line + "\n" + SETUP_REFUSAL + "pids-eof",
                   line + "\nDOCKERLENS_NATIVE_NOFILE_FAILURE: " + SECRET]
        for record in invalid:
            result, _ = self.wrapper("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + record, status=101)
            self.assertNotIn(b" caller=", result.stdout + result.stderr)
            self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        for output, status in [(line, 101), ("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line + "\n" + SUCCESS, 0),
                               ("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line + "\n" + SUCCESS, 101)]:
            result, _ = self.wrapper(output, status=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b" caller=", result.stdout + result.stderr)
        result, _ = self.wrapper("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + line, status=101, terminate_output=False)
        self.assertNotIn(b" caller=", result.stdout + result.stderr)

    def test_unlimited_passing_limit_bit_requires_null_without_minus_one_fallback(self):
        for slot in ("cli_unlimited", "rendered_unlimited"):
            for shape, projects in (("null", True), ("minus_one", False), ("missing", False)):
                shapes = "string,string,string,string,false,string,string," + shape + ",null,array,array,zero"
                line = self.configured_line(slot=slot, shapes=shapes)
                result, _ = self.wrapper(line, status=101)
                self.assertEqual((line + "\n").encode() in result.stderr, projects)

    def test_actual_closed_locate_parser_writer_and_eof_pairing_without_workspace_build(self):
        import subprocess
        import tempfile
        source = (ROOT / "src/native_pids_tests.rs").read_text()
        begin = source.index("#[derive(Clone, Copy, Debug, PartialEq, Eq)]\nenum CapturedConstructorObservation")
        end = source.index("#[derive(Clone, Copy, Debug, PartialEq, Eq)]\nstruct ClosedStartupFault", begin)
        definitions = source[begin:end]
        controls = r'''#[derive(Clone, Copy, Debug, PartialEq, Eq)] struct ClosedStartupFault;
#[derive(Clone, Copy, Debug, PartialEq, Eq)] struct ClosedBindSite;
#[derive(Clone, Copy)] enum MeasurementCaller { LocateBatch, Sample }
const STARTUP_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_START";
const BIND_PREFIX: &str = "DOCKERLENS_NATIVE_PIDS_BIND";
fn constructor_observation_from_capture(_: &[u8], _: bool) -> Option<CapturedConstructorObservation> { None }
fn main() {
    for stage in LOCATE_STAGES {
        for category in LOCATE_CATEGORIES {
            let record = format!("DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category={category}\n");
            assert!(record.len() <= 91);
            let captured = root_observation_from_capture(record.as_bytes(), false).unwrap();
            let closed = locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured)).unwrap();
            assert!(locate_failure_for_eof(Some(MeasurementCaller::Sample), Some(captured)).is_none());
            assert!(locate_failure_for_eof(None, Some(captured)).is_none());
            let mut written = Vec::new();
            write_locate_failure(&mut written, closed);
            assert_eq!(written, record.as_bytes());
            assert!(root_observation_from_capture(record.as_bytes(), true).is_none());
            for invalid in [record.repeat(2), record.trim_end().to_string(), format!("{record}\0"),
                            format!("{record}DOCKERLENS_NATIVE_PIDS_BIND: s=w_capture_adopt\n"),
                            record.replace(category, "PRIVATE_LOCATE_CANARY")] {
                assert!(root_observation_from_capture(invalid.as_bytes(), false).is_none());
            }
        }
    }
    for (role, check) in [("-", "adopt"), ("0", "pids_max"), ("3", "coverage_witness"),
                          ("5", "pids_current")] {
        for category in LOCATE_CATEGORIES {
            let record = format!("DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category={category} r={role} c={check}\n");
            assert!(record.len() <= 112);
            let captured = root_observation_from_capture(record.as_bytes(), false).unwrap();
            let closed = locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured)).unwrap();
            assert!(locate_failure_for_eof(Some(MeasurementCaller::Sample), Some(captured)).is_none());
            let mut written = Vec::new();
            write_locate_failure(&mut written, closed);
            assert_eq!(written, record.as_bytes());
        }
    }
    for (stage, detail) in [
        ("membership", " r=- c=leaf"), ("membership", " r=0 c=adopt"),
        ("membership", " r=6 c=pids_max"), ("membership", " r=00 c=pids_max"),
        ("membership", " r=0 c=PRIVATE_VALUE"), ("membership", " r=0"),
        ("membership", " r=0 c=pids_max /private"), ("discmatch", " r=0 c=leaf"),
    ] {
        let record = format!("DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category=BoundaryRefusal{detail}\n");
        assert!(root_observation_from_capture(record.as_bytes(), false).is_none());
    }
    let prefix = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal";
    for (role, value) in [("2", "76"), ("0", "max"), ("4", "0"), ("5", "9223372036854775807")] {
        let record = format!("{prefix} r={role} c=pids_max m={value}\n");
        assert!(record.len() <= 112);
        let captured = root_observation_from_capture(record.as_bytes(), false).unwrap();
        let closed = locate_failure_for_eof(Some(MeasurementCaller::LocateBatch), Some(captured)).unwrap();
        let mut written = Vec::new();
        write_locate_failure(&mut written, closed);
        assert_eq!(written, record.as_bytes());
    }
    for (role, check, value) in [
        ("2", "pids_max", "max"), ("0", "pids_max", "16"), ("4", "pids_max", "64"),
        ("2", "pids_max", "+76"), ("2", "pids_max", "-1"), ("2", "pids_max", "076"),
        ("2", "pids_max", "9223372036854775808"), ("2", "pids_max", "76 m=76"),
        ("-", "adopt", "76"), ("5", "leaf", "76"), ("2", "pids_current", "2"),
    ] {
        let record = format!("{prefix} r={role} c={check} m={value}\n");
        assert!(root_observation_from_capture(record.as_bytes(), false).is_none(), "{record}");
    }
    let contradiction = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=PeerExited r=2 c=pids_max m=76\n";
    assert!(root_observation_from_capture(contradiction.as_bytes(), false).is_none());
}'''
        with tempfile.TemporaryDirectory(prefix="dl-locate-parser-") as directory:
            root = Path(directory)
            (root / "locate.rs").write_text(definitions + controls)
            built = subprocess.run(["rustc", "--edition=2024", str(root / "locate.rs"), "-o", str(root / "locate")],
                                   cwd=ROOT, capture_output=True, timeout=30, check=False)
            self.assertEqual(built.returncode, 0, built.stderr)
            result = subprocess.run([str(root / "locate")], capture_output=True, timeout=3, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_locate_source_observation_projects_only_with_retained_locate_eof(self):
        caller = PREFIX + "pids-eof caller=locate_batch slot=none phase=none"
        stages = ("input", "inspect", "discovery", "membership", "distinctness", "recheck", "freeze", "transfer",
                  "namespace", "module", "epoch", "discwalk", "disccoverage", "discrecords", "discmatch", "discrecheck", "discrelease")
        categories = ("BindingFailed", "UnsupportedPeerPidfd", "PeerExited", "NamespaceUnreachable", "NoMatch",
                      "AmbiguousMatch", "UnsupportedEventSemantics", "ConfiguredOuterUnavailable", "BoundaryRefusal", "TopologyRefusal", "unclassified")
        stages += tuple(MATCHING_SITES)
        cases = [(stage, "BoundaryRefusal") for stage in stages]
        cases.extend(("discmatch", category) for category in categories)

        def invoke(case):
            stage, category = case
            source = f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category={category}"
            output = source + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller
            return source, self.wrapper(output, status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for (stage, category), take in results:
                expected = caller + f" source_stage={stage} source_category={category}"
                source, (result, _) = take()
                self.assertEqual(result.stderr.count((expected + "\n").encode()), 1)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(source.encode(), result.stdout + result.stderr)
    def test_membership_detail_requires_held_slot_and_chronological_locate_failure(self):
        caller = PREFIX + "pids-eof caller=locate_batch slot=none phase=none"
        context = "DOCKERLENS_NATIVE_CHECK: pids_context"
        cleanup = "DOCKERLENS_NATIVE_CHECK: pids_cleanup"
        source = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=membership category=BoundaryRefusal"
        panic = f"thread '{SELECTED}' (501) panicked at src/native_pids_tests.rs:5386:13:"
        reason = "private native PIDs observation refused"
        failed = f"test {SELECTED} ... FAILED"
        summary = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 515 filtered out; finished in 0.18s"
        opening = ["running 1 test", context, cleanup, caller, "", panic, reason]
        ending = [failed, "", "failures:", "", "failures:", f"    {SELECTED}", "", summary]
        # Direct Rust Drop stderr follows the panic and precedes libtest completion.
        cases = (
            ("r=- c=adopt", "none", "adopt"),
            ("r=0 c=pids_max", "cli16", "pids_max"),
            ("r=1 c=leaf", "cli64", "leaf"),
            ("r=1 c=descendant", "cli64", "descendant"),
            ("r=2 c=group", "cli_unlimited", "group"),
            ("r=3 c=pids_current", "rendered16", "pids_current"),
            ("r=4 c=local_witness", "rendered64", "local_witness"),
            ("r=4 c=controller", "rendered64", "controller"),
            ("r=5 c=coverage_witness", "rendered_unlimited", "coverage_witness"),
        )

        observations = ((f"{source} {detail}", slot, check) for detail, slot, check in cases)
        with ordered_case_calls(self, observations,
                                lambda case: self.wrapper("\n".join([*opening, case[0], *ending]), status=101)) as results:
            for (row, slot, check), take in results:
                result, _ = take()
                expected = caller + f" source_stage=membership source_category=BoundaryRefusal membership_slot={slot} membership_check={check}"
                self.assertIn((expected + "\n").encode(), result.stderr)
                self.assertIn(b"(exit 101)", result.stderr)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(row.encode(), result.stdout + result.stderr)
        cases = (
            ("membership", "r=- c=leaf", caller),
            ("membership", "r=0 c=adopt", caller),
            ("membership", "r=6 c=leaf", caller),
            ("membership", "r=00 c=leaf", caller),
            ("membership", "r=3 c="+SECRET, caller),
            ("membership", "r=0 c=leaf extra="+SECRET, caller),
            ("membership", "r=0 c=leaf", caller.replace("locate_batch","seal_measurements")),
            ("membership", "r=0 c=leaf", PREFIX+"pids-eof caller=sample slot=cli16 phase=before"),
            ("discovery", "r=0 c=leaf", caller),
        )

        def invoke(case):
            stage, detail, eof = case
            row = source.replace("stage=membership", f"stage={stage}") + " " + detail
            return self.wrapper("\n".join([*opening[:3], eof, *opening[4:], row, *ending]), status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for _, take in results:
                result, _ = take()
                output = result.stdout + result.stderr
                self.assertNotIn(b"membership_slot=", output)
                self.assertNotIn(SECRET.encode(), output)
                self.assertIn(b"(exit 101)", result.stderr)

        cases = (
            ("r=2 c=pids_max m=76", "cli_unlimited", "76"),
            ("r=0 c=pids_max m=max", "cli16", "max"),
            ("r=4 c=pids_max m=0", "rendered64", "0"),
            ("r=5 c=pids_max m=9223372036854775807", "rendered_unlimited", "9223372036854775807"),
        )

        def invoke(case):
            detail = case[0]
            return self.wrapper("\n".join([*opening, f"{source} {detail}", *ending]), status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for (_, slot, maximum), take in results:
                result, _ = take()
                self.assertEqual(result.returncode, 1)
                suffix = f" membership_slot={slot} membership_check=pids_max membership_maximum={maximum}\n"
                self.assertEqual(result.stderr.count(suffix.encode()), 1)

        cases = ("r=0 c=pids_max m=16", "r=2 c=pids_max m=max", "r=4 c=pids_max m=64",
                       "r=2 c=pids_max m=+76", "r=2 c=pids_max m=-1", "r=2 c=pids_max m=076",
                       "r=2 c=pids_max m=9223372036854775808", "r=2 c=pids_max m=76 m=76",
                       "r=- c=adopt m=76", "r=2 c=pids_current m=2", "r=2 c=pids_max m=" + SECRET)

        def invoke(detail):
            return self.wrapper("\n".join([*opening, f"{source} {detail}", *ending]), status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for _, take in results:
                result, _ = take()
                self.assertIn(b"(exit 101)", result.stderr)
                self.assertNotIn(b"membership_maximum=", result.stderr)
                self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
        contradictory_category = source.replace("BoundaryRefusal", "PeerExited") + " r=2 c=pids_max m=76"
        result, _ = self.wrapper("\n".join([*opening, contradictory_category, *ending]), status=101)
        self.assertNotIn(b"membership_maximum=", result.stderr)

        row = source + " r=2 c=pids_max m=76"
        valid = [*opening, row, *ending]
        legacy = (caller + " source_stage=membership source_category=BoundaryRefusal").encode()
        cases = (
            ([row, *opening, *ending], 101, True),
            ([*opening, *ending, row], 101, True),
            (valid, 124, True),
            (valid, 143, True),
            ([*opening[:3], row, *opening[3:], *ending], 101, True),
            ([*opening[:-1], row, reason, *ending], 101, True),
            ([*opening[:-1], SECRET, row, *ending], 101, True),
            ([*opening[:2], "thread \'unrelated\' panicked at src/native_pids_tests.rs:1:1:", SECRET,
              *valid[2:]], 101, True),
            ([*opening, row, failed.replace(SELECTED, "unrelated::test"), *ending[1:]], 101, True),
            (valid[:-1], 101, True),
            (valid, 101, False),
            ([*valid[:-1], summary[:-3]], 101, True),
            ([*valid, summary], 101, True),
        )

        def invoke(case):
            rows, status, terminate = case
            return self.wrapper("\n".join(rows), status=status, terminate_output=terminate)

        with ordered_case_calls(self, cases, invoke) as results:
            for (_, status, _), take in results:
                result, _ = take()
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"(exit {status})".encode(), result.stderr)
                self.assertIn(legacy + b"\n", result.stderr)
                self.assertIn(cleanup.encode() + b"\n", result.stderr)
                self.assertNotIn(b"membership_slot=", result.stderr)
                self.assertNotIn(b"membership_maximum=", result.stderr)
                self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)

        cases = (caller, row, row.replace("r=2", "r=0"), row.replace("m=76", "m=512"),
                            "DOCKERLENS_NATIVE_CHECK: pids_evidence", SUCCESS)

        def invoke(conflicting):
            return self.wrapper("\n".join([*valid, conflicting]), status=101)

        with ordered_case_calls(self, cases, invoke) as results:
            for _, take in results:
                result, _ = take()
                self.assertEqual(result.returncode, 1)
                self.assertIn(b"(exit 101)", result.stderr)
                self.assertNotIn(b"membership_slot=", result.stderr)
                self.assertNotIn(b"membership_maximum=", result.stderr)

    def test_pidfd_category_pairs_only_with_a_locate_syscall_escape(self):
        caller = PREFIX + "pids-eof caller=locate_batch slot=none phase=none"
        categories = ("PidfdEsrch", "PidfdEperm", "PidfdEacces", "PidfdEbadf", "PidfdEmfile",
                      "PidfdEnfile", "PidfdEnomem", "PidfdEnosys", "PidfdEnodev", "PidfdEinval",
                      "PidfdEintr", "PidfdOtherOs")
        for category in categories:
            source = f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage=mprocpidfd category={category}"
            out, _ = self.wrapper(source + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller, status=101)
            self.assertNotEqual(out.returncode, 0)
            self.assertIn(f"{caller} source_stage=mprocpidfd source_category={category}\n".encode(), out.stderr)
            self.assertNotIn(source.encode(), out.stdout + out.stderr)
        for stage in ("mpidfdreserve", "mpidfdadopt", "mbudgetfds", "discrelease"):
            source = f"DOCKERLENS_NATIVE_PIDS_LOCATE: stage={stage} category=PidfdEsrch"
            out, _ = self.wrapper(source + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller, status=101)
            self.assertNotEqual(out.returncode, 0)
            self.assertNotIn(b"source_category=", out.stdout + out.stderr)

    def test_locate_record_unknown_partial_duplicate_mixed_and_success_remain_failed(self):
        source = "DOCKERLENS_NATIVE_PIDS_LOCATE: stage=discovery category=NoMatch"
        caller = PREFIX + "pids-eof caller=locate_batch slot=none phase=none"
        for bad in (source + "\n" + source, source + "\r", source + " " + SECRET,
                    source.replace("discovery", SECRET), source.replace("NoMatch", SECRET),
                    "DOCKERLENS_NATIVE_PIDS_LOCATE", source + "\0" + SECRET):
            result, _ = self.wrapper(bad + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller, status=101)
            self.assertNotIn(b"source_stage=", result.stdout + result.stderr)
            self.assertNotIn(SECRET.encode(), result.stdout + result.stderr)
            self.assertNotEqual(result.returncode, 0)
        for context in (PREFIX + "pids-eof", PREFIX + "pids-read", PREFIX + "pids-version",
                        caller.replace("locate_batch", "seal_measurements"),
                        PREFIX + "pids-eof caller=sample slot=cli16 phase=before",
                        SETUP_REFUSAL + "pids-eof\nDOCKERLENS_NATIVE_PIDS_IO: phase=ready kind=eof\nDOCKERLENS_NATIVE_PIDS_START: s=s_imports k=import",
                        SETUP_REFUSAL + "pids-eof\nDOCKERLENS_NATIVE_PIDS_IO: phase=bind kind=eof\nDOCKERLENS_NATIVE_PIDS_BIND: s=w_endpoint"):
            result, _ = self.wrapper(source + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + context, status=101)
            self.assertNotIn(PREFIX.encode(), result.stdout + result.stderr)
            self.assertNotIn(SETUP_REFUSAL.encode(), result.stdout + result.stderr)
        for status in (0, 101):
            result, _ = self.wrapper(source + "\n" + SUCCESS, status=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"required native test passed", result.stdout + result.stderr)
        for output in ("DOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller + "\n" + source,
                       source + "\n" + caller):
            result, _ = self.wrapper(output, status=101, terminate_output=False)
            self.assertNotIn(b"source_stage=", result.stdout + result.stderr)
        output = source + "\nDOCKERLENS_NATIVE_CHECK: pids_cleanup\n" + caller + "\n" + HANDOFF
        for status in (101, 124, 130, 143):
            result, _ = self.wrapper(output, status=status)
            self.assertIn(f"(exit {status})".encode(), result.stderr)
            self.assertIn(HANDOFF.encode(), result.stderr)
            self.assertIn(b"source_stage=discovery source_category=NoMatch", result.stderr)
        result, _ = self.wrapper(output, status=101, capture_failure="cleanup")
        self.assertIn(b"private capture cleanup unavailable", result.stderr)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"required native test passed", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
