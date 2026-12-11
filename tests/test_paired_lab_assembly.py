# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from chameleon import paired_lab_assembly, paired_lab_config
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.direct_log_provider import DirectLogProviderPolicy, MonolithicDirectLogProviderPolicy
from chameleon.evidence_manifest import canonical_json
import test_paired_lab_config as fixture


class PairedLabAssemblyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.inputs = fixture.PairedLabConfigTests()
        self.addCleanup(self.inputs.doCleanups)
        self.inputs.setUp()
        self.native = sys.platform == "linux"
        self.inputs._populate(native=self.native)
        self.root = self.inputs.root
        self.prefix = Path(self.inputs.prefix)
        self.references = []
        if not self.native:
            for module in (paired_lab_assembly, paired_lab_config):
                self.enterContext(patch.object(module, "_require_linux"))
                self.enterContext(patch.object(module, "_read_operator_file", side_effect=self.read_protected_file))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("Unexpected subprocess")))
        self.enterContext(patch("socket.socket.connect", side_effect=AssertionError("Unexpected provider connection")))
        self.enterContext(patch("sqlite3.connect", side_effect=AssertionError("Unexpected lifecycle state")))

    def read_protected_file(self, path, *, limit, label):
        self.assertEqual(path.parent, self.prefix)
        self.references.append(path.name)
        raw = (self.root / path.name).read_bytes()
        if not 0 < len(raw) <= limit:
            raise ConfigurationError(f"Fixture {label} is out of bounds")
        return raw

    def save(self, name, value):
        self.inputs._json(name, value)
        return self.prefix / name

    def split_lab(self, version: int, *, evidence: bool = False) -> tuple[dict, dict]:
        original = self.inputs._monolithic_document() if version == 3 else deepcopy(self.inputs.document)
        original["schema_version"] = version
        original["analysis"]["lab_id"] = "enrolled-analysis"
        original["simulator"]["lab_id"] = "enrolled-simulator"
        if evidence:
            original["evidence_storage"] = deepcopy(fixture.EVIDENCE_VOLUME)

        prepared = {
            "schema_version": 1,
            "lab_schema_version": version,
            "lab_id": original["lab_id"],
            "deployment_sha256": original["deployment_sha256"],
            "link_enrollment": self.save("link.json", {
                "schema_version": 1, "topology": original["topology"], "sysfs_view": original["sysfs_view"],
            }).as_posix(),
            "logging_enrollment": self.save("logging.json", original["logging"]).as_posix(),
        }
        if evidence:
            prepared["evidence_storage"] = original["evidence_storage"]
        for role in ("analysis", "simulator"):
            baseline_keys = {"baseline_xml", "binding", "storage"}
            fields = original[role]
            baseline = self.save(f"{role}-baseline.json", {key: fields[key] for key in baseline_keys})
            prepared[role] = {"baseline": baseline.as_posix(), **{
                key: value for key, value in fields.items() if key not in baseline_keys
            }}
        return prepared, original

    def retained_files(self):
        return {path.name: path.read_bytes() for path in self.root.iterdir()}

    def invoke(self, path: Path) -> tuple[int, str, str]:
        output, error = StringIO(), StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(["paired", "assemble-lab", "--recipe", str(path)])
        return code, output.getvalue(), error.getvalue()

    def assert_refused(self, prepared, *, message=None):
        recipe = self.save("recipe.json", prepared)
        before = self.retained_files()
        code, output, error = self.invoke(recipe)
        self.assertEqual((code, output), (1, ""))
        problem = json.loads(error)
        self.assertIs(problem["ok"], False)
        if message is not None:
            self.assertIn(message, problem["error"])
        self.assertEqual(self.retained_files(), before)

    def test_existing_modular_and_monolithic_shapes_round_trip_with_same_typed_digest(self) -> None:
        for version, evidence in ((1, False), (2, True), (3, False), (3, True)):
            with self.subTest(version=version, evidence=evidence):
                prepared, original = self.split_lab(version, evidence=evidence)
                expected = paired_lab_config.load_paired_lab(self.save("original.json", original))
                recipe = self.save("recipe.json", prepared)
                before = self.retained_files()
                self.references.clear()
                code, output, error = self.invoke(recipe)
                self.assertEqual((code, error), (0, ""))
                self.assertEqual(output.encode("ascii"), canonical_json(original) + b"\n")
                assembled = json.loads(output)
                self.assertEqual(assembled, original)
                self.assertEqual(self.retained_files(), before)
                if not self.native:
                    self.assertEqual(set(self.references), {
                        "recipe.json", "link.json", "logging.json", "analysis-baseline.json", "simulator-baseline.json",
                        "analysis.xml", "simulator.xml", "analysis-image.json", "simulator-image.json", "simulator-boot.json",
                    })

                observed = paired_lab_config.load_paired_lab(self.save("assembled.json", assembled))
                self.assertEqual(observed.sha256, expected.sha256)
                self.assertEqual(observed.enrollment.sha256, expected.enrollment.sha256)
                self.assertEqual(observed.provenance, expected.provenance)
                daemon_type = MonolithicDirectLogProviderPolicy if version == 3 else DirectLogProviderPolicy
                self.assertIs(type(observed.analysis.log.provider.daemon), daemon_type)
                self.assertEqual(observed.analysis.lab_id, "enrolled-analysis")
                self.assertEqual(observed.simulator.lab_id, "enrolled-simulator")
                self.assertEqual(observed.evidence_storage is not None, evidence)

    def test_refuses_swapped_roles_and_malformed_fragments_without_output(self) -> None:
        prepared, _ = self.split_lab(1)
        crossed = deepcopy(prepared)
        crossed["analysis"]["baseline"], crossed["simulator"]["baseline"] = (
            crossed["simulator"]["baseline"], crossed["analysis"]["baseline"],
        )
        self.assert_refused(crossed)
        self.assert_refused(prepared | {"link_enrollment": "relative/link.json"}, message="canonical")
        self.assert_refused(prepared | {"schema_version": True})
        self.assert_refused(prepared | {"evidence_storage": fixture.EVIDENCE_VOLUME})
        self.assert_refused(prepared | {"lab_schema_version": 2})
        self.assert_refused(prepared | {"lab_schema_version": 3})

        baseline = json.loads((self.root / "simulator-baseline.json").read_bytes())
        baseline["snapshot_sha256"] = "c" * 64
        self.save("simulator-baseline.json", baseline)
        self.assert_refused(prepared)

    @unittest.skipUnless(sys.platform == "linux", "requires the Linux protected operator file reader")
    def test_rejects_unprotected_logging_fragment_with_original_bytes_left_in_place(self) -> None:
        prepared, _original = self.split_lab(3)
        logging = self.root / Path(prepared["logging_enrollment"]).name
        logging.chmod(0o620)
        self.assert_refused(prepared, message="protected regular file")
        self.assertEqual(logging.stat().st_mode & 0o777, 0o620)


if __name__ == "__main__":
    unittest.main()
