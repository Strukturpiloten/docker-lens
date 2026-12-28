"""Finite, same-START materialization projection; no native runtime."""

import unittest

import test_native_supplementary_http as http
import test_native_supplementary_stage as base


def row(step=61):
    return base.stage(step).replace("STAGE:", "MATERIALIZATION:") + (
        " image=match user=match command=match groups=match cleanup=owned"
        " state=created running=false dead=false oom=false error=unclassified reason=unclassified")


def transcript(serial=False, supplied=None):
    text = http.transcript(61, http.row(61, category="runtime", reason="unclassified"), serial)
    marker = "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup"
    return text.replace(marker, marker + "\n" + (row() if supplied is None else supplied))


class SupplementaryMaterializationTests(unittest.TestCase):
    def test_both_layouts_original_http_and_individual_comparisons(self):
        wrapper = base.SupplementaryStageTests()
        for serial in (False, True):
            for supplied in (row(), row().replace("image=match", "image=mismatch"),
                             row().replace("user=match", "user=mismatch"),
                             row().replace("command=match", "command=mismatch"),
                             row().replace("groups=match", "groups=mismatch"),
                             row().replace("=match", "=unavailable")):
                text = transcript(serial, supplied)
                expected = http.row(61, category="runtime", reason="unclassified") + "\n" + supplied
                self.assertEqual(base.reader.project(text.encode(), base.SELECTED, 101), expected)
                result = wrapper.raw_wrapper(text.encode())
                self.assertEqual(result.returncode, 1)
                self.assertIn(expected, result.stderr)
                self.assertIn("failed (exit 101)", result.stderr)
                self.assertNotIn("PRIVATE_CANARY", result.stdout + result.stderr)

    def test_unavailable_custody_and_state_are_truthful(self):
        for custody in ("unavailable", "identity_mismatch"):
            supplied = row().split(" cleanup=", 1)[0] + (
                f" cleanup={custody} state=unavailable running=unavailable dead=unavailable"
                " oom=unavailable error=unavailable reason=unavailable")
            for serial in (False, True):
                expected = http.row(61, category="runtime", reason="unclassified") + "\n" + supplied
                self.assertEqual(base.reader.project(transcript(serial, supplied).encode(), base.SELECTED, 101), expected)
                bad = supplied.replace("state=unavailable", "state=created")
                self.assertEqual(base.reader.project(transcript(serial, bad).encode(), base.SELECTED, 101), http.row(61, category="runtime", reason="unclassified"))
        for supplied in (row().replace("error=unclassified reason=unclassified", "error=empty reason=none"),
                         row().replace("state=created", "state=unknown")):
            self.assertIn(supplied, base.reader.project(transcript(supplied=supplied).encode(), base.SELECTED, 101))

    def test_conflicts_scope_chronology_truncation_and_wrong_panic_refuse(self):
        for serial in (False, True):
            good = transcript(serial)
            marker = "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup"
            terminal = "FAILED" if serial else f"test {base.SELECTED} ... FAILED"
            detail_bad = [
                good.replace(row(), row() + "\n" + row()),
                good.replace(row(), row().replace("case=named", "case=pair")),
                good.replace(row(), row().replace("role=rendered", "role=oracle")),
                good.replace(row(), row().replace("step=61", "step=53")),
                good.replace(row(), row().replace("op=start", "op=collect")),
                good.replace(row(), row() + " PRIVATE_CANARY"),
                good.replace(row(), row().replace("image=match", "image=sha256:PRIVATE")),
                good.replace(row(), row().replace("error=unclassified", "error=PRIVATE")),
                good.replace(row(), row().replace("reason=unclassified", "reason=none")),
                good.replace(row(), row().replace("error=unclassified", "error=unavailable")),
                good.replace(row() + "\n", "").replace(marker, row() + "\n" + marker),
                good.replace(row() + "\n", "").replace(terminal + "\n", terminal + "\n" + row() + "\n"),
                good.replace(marker, marker + "\n" + marker),
                good.replace(marker + "\n", ""),
            ]
            detail_bad.extend((
                good.replace(row(), row().replace("error=unclassified reason=unclassified", "error=runtime reason=unclassified")),
                good.replace(row(), row().replace("reason=unclassified", "reason=permission_denied")),
            ))
            original_http = http.row(61, category="runtime", reason="unclassified")
            for supplied in detail_bad:
                self.assertEqual(base.reader.project(supplied.encode(), base.SELECTED, 101), original_http)
            bad = [
                good.replace(row() + "\n", "").replace(http.PANIC, row() + "\n" + http.PANIC),
                good.replace(http.PAYLOAD, "foreign assertion"),
                good.replace(base.reader.START_SITE, "src/native_lifecycle_tests.rs:1065:9:"),
                good.replace("    " + base.SELECTED, "    foreign"),
                good.replace(base.EFFECTS, "---- foreign stdout ----"),
                good.replace("\n", "\v", 1), good.rstrip("\n"),
            ]
            for supplied in bad:
                self.assertEqual(base.reader.project(supplied.encode(), base.SELECTED, 101), "")
            no_http = good.replace(original_http + "\n", "")
            self.assertEqual(base.reader.project(no_http.encode(), base.SELECTED, 101),
                             base.stage(61) + " waited_status=unobserved")
            refused = base.SupplementaryStageTests().raw_wrapper(detail_bad[0].encode())
            self.assertIn(original_http, refused.stderr)
            self.assertNotIn("MATERIALIZATION:", refused.stdout + refused.stderr)
            for status in (0, 1, 124, 137, 143):
                self.assertEqual(base.reader.project(good.encode(), base.SELECTED, status), "")

    def test_wrapper_keeps_cleanup_failure_and_success_silence(self):
        wrapper = base.SupplementaryStageTests()
        good = transcript().replace(row(), row() + "\nDOCKERLENS_NATIVE_CHECK: lifecycle_cleanup_unverified\n"
                                  "DOCKERLENS_NATIVE_LIFECYCLE_CLEANUP: owner=native_conformance_outer_v1 scope=outer_container_and_data_volume state=required")
        result = wrapper.raw_wrapper(good.encode())
        self.assertIn(row(), result.stderr)
        self.assertIn("lifecycle_cleanup_unverified", result.stderr)
        self.assertIn("state=required", result.stderr)
        for data, status in ((transcript().encode(), 0), (transcript().encode(), 124),
                             (transcript().rstrip("\n").encode(), 101)):
            result = wrapper.raw_wrapper(data, status)
            self.assertNotIn(base.reader.PREFIX, result.stdout + result.stderr)

    def test_bad_optional_detail_cannot_discard_original_child_or_stage(self):
        marker = "DOCKERLENS_NATIVE_CHECK: supplementary_groups_cleanup"
        for original in (base.child(), None):
            text = base.transcript(row=original)
            expected = original or base.stage(6) + " waited_status=unobserved"
            for serial in (False, True):
                supplied = text.replace(marker, marker + "\n" + row())
                if serial:
                    supplied = supplied.replace("DOCKERLENS_NATIVE_CHECK: supplementary_groups_context",
                                                f"test {base.SELECTED} ... DOCKERLENS_NATIVE_CHECK: supplementary_groups_context")
                    supplied = supplied.replace(f"test {base.SELECTED} ... FAILED", "FAILED")
                self.assertEqual(base.reader.project(supplied.encode(), base.SELECTED, 101), expected)


if __name__ == "__main__":
    unittest.main()
