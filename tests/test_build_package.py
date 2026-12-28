# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
import errno
from io import StringIO
import os
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

from tools import build_package as package


_TRACKED = (
    "LICENSE", "README.md", "pyproject.toml", "chameleon/__init__.py", "chameleon/__main__.py", "chameleon/core.py",
)
_WHEEL = "chameleon_research-0.8.0.dev0-py3-none-any.whl"
_NOTICE = (package._ROOT / "web/licenses/react-MIT.txt").read_bytes()
_SCRIPT = b"void 0;\n/*\n" + _NOTICE + b"*/\n"


def _git_rows(names: tuple[str, ...], *, mode: str = "100644", stage: str = "0") -> bytes:
    return b"".join(f"{mode} {'a' * 40} {stage}\t{name}\0".encode("ascii") for name in names)


class PackageIndexTests(unittest.TestCase):
    def test_empty_git_settings_survive_environment_restoration(self):
        settings = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "example.value", "GIT_CONFIG_VALUE_0": ""}
        with patch.object(package.os, "environ", settings.copy()), patch.object(package.subprocess, "run") as run:
            run.return_value.stdout = _git_rows(_TRACKED)
            self.assertEqual(package._index(package._ROOT), _git_rows(_TRACKED))
            self.assertEqual(run.call_args.kwargs.get("env"), settings)


class PackageBuildTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = root / "source"
        self.output = root / "output"
        self.output.mkdir(mode=0o700)
        for name in (*_TRACKED, "chameleon/private.py", "chameleon/dev.json", "lab/notes.txt", "dist/old.whl",
                     "chameleon_research.egg-info/PKG-INFO", "tests/test_dev.py", "web/dist/extra.js",
                     "web/node_modules/react/LICENSE", *(f"web/dist/{name}" for name in package._WORKSPACE)):
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode("ascii"))
        self.index = self.enterContext(patch.object(
            package, "_index", return_value=_git_rows((*_TRACKED, "chameleon/dev.json")),
        ))
        self.enterContext(patch.object(package, "_ROOT", self.source))
        (self.source / "web/dist/workspace.js").write_bytes(_SCRIPT)

    def test_stages_only_selected_tracked_working_files_and_optional_workspace(self) -> None:
        for workspace in (False, True):
            with self.subTest(workspace=workspace), tempfile.TemporaryDirectory(dir=self.output) as temporary:
                stage = Path(temporary)
                package._stage_project(self.source, stage, workspace=workspace)
                found = {path.relative_to(stage).as_posix() for path in stage.rglob("*") if path.is_file()}
                expected = set(_TRACKED)
                if workspace:
                    expected.update(f"chameleon/_workspace/{asset}" for asset in package._WORKSPACE)
                    self.assertEqual((stage / "chameleon/_workspace/workspace.js").read_bytes(), _SCRIPT)
                self.assertEqual(found, expected)
                self.assertEqual((stage / "chameleon/core.py").read_bytes(), b"chameleon/core.py")
                if os.name == "posix":
                    self.assertEqual(stat.S_IMODE((stage / "chameleon/core.py").stat().st_mode), 0o644)

    def test_rejects_unmerged_linked_and_untracked_required_inputs(self) -> None:
        for row in (_git_rows(("pyproject.toml",), mode="120000"), _git_rows(("pyproject.toml",), stage="2"), b""):
            with self.subTest(row=row):
                self.index.return_value = _git_rows(tuple(name for name in _TRACKED if name != "pyproject.toml")) + row
                with self.assertRaises(package.PackageBuildError):
                    package._stage_project(self.source, self.output, workspace=False)
                self.assertEqual(list(self.output.iterdir()), [])

    def test_partial_notice_is_refused_before_wheel_build(self) -> None:
        script = self.source / "web/dist/workspace.js"
        script.write_bytes(_SCRIPT.replace(b"Meta Platforms, Inc. and affiliates.", b""))
        with patch.object(package, "_run_pip") as build:
            with self.assertRaisesRegex(package.PackageBuildError, "MIT license"):
                package.build_package(self.output, workspace=True)
            build.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_missing_workspace_asset_leaves_output_empty(self) -> None:
        (self.source / "web" / "dist" / "workspace.js").unlink()
        with patch.object(package, "_run_pip") as pip:
            with self.assertRaisesRegex(package.PackageBuildError, "three regular browser workspace assets"):
                package.build_package(self.output, workspace=True)
        pip.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_build_publishes_only_one_complete_wheel_without_overwriting(self) -> None:
        def offline_build(stage, artifacts):
            self.assertTrue((stage / "pyproject.toml").is_file())
            (stage / "build").mkdir()
            with ZipFile(artifacts / _WHEEL, "w") as wheel:
                wheel.writestr("chameleon/__init__.py", b"built package")

        with patch.object(package, "_run_pip", side_effect=offline_build):
            result = package.build_package(self.output)
            self.assertEqual(result, self.output / _WHEEL)
            original = result.read_bytes()
            with self.assertRaisesRegex(package.PackageBuildError, "already exists"):
                package.build_package(self.output)
            self.assertEqual(result.read_bytes(), original)
        self.assertEqual(list(self.output.iterdir()), [result])
        self.assertFalse((self.source / "build").exists())

    def test_cli_stdout_is_only_the_absolute_path_and_child_messages_go_to_stderr(self) -> None:
        run = subprocess.run

        def build_child(argv, **options):
            destination = Path(argv[argv.index("--wheel-dir") + 1])
            with ZipFile(destination / _WHEEL, "w") as wheel:
                wheel.writestr("chameleon/__init__.py", b"built package")
            return run((
                sys.executable, "-I", "-B", "-c",
                "import sys; print('wheel build progress'); print('wheel build warning', file=sys.stderr)",
            ), **options)

        with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as diagnostics:
            with (
                redirect_stdout(StringIO()) as output,
                redirect_stderr(diagnostics),
                patch.object(package.subprocess, "run", side_effect=build_child),
            ):
                self.assertEqual(package.main(["--wheel-dir", str(self.output)]), 0)
            diagnostics.seek(0)
            self.assertCountEqual(diagnostics.read().splitlines(), ["wheel build progress", "wheel build warning"])
        self.assertEqual(output.getvalue(), f"{self.output / _WHEEL}\n")

    def test_failure_cleans_partial_output_and_publish_error_never_creates_destination(self) -> None:
        def partial_build(_stage, artifacts):
            (artifacts / _WHEEL).write_bytes(b"unfinished")
            raise package.PackageBuildError("offline build failed")

        with patch.object(package, "_run_pip", side_effect=partial_build):
            with self.assertRaisesRegex(package.PackageBuildError, "offline build failed"):
                package.build_package(self.output)
        self.assertEqual(list(self.output.iterdir()), [])

        def offline_build(_stage, artifacts):
            with ZipFile(artifacts / _WHEEL, "w") as wheel:
                wheel.writestr("chameleon/__init__.py", b"built package")

        publish = "rename" if os.name == "nt" else "link"
        with (patch.object(package, "_run_pip", side_effect=offline_build),
              patch.object(package.os, publish, side_effect=OSError(errno.ENOSPC, "test output capacity"))):
            with self.assertRaisesRegex(package.PackageBuildError, "publish the complete wheel"):
                package.build_package(self.output)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_offline_pip_command_does_not_create_an_environment_or_resolve_dependencies(self) -> None:
        inherited = {name: value for name, value in os.environ.items() if name != "SOURCE_DATE_EPOCH"}
        with (patch.object(package.os, "environ", inherited),
              patch.object(package.subprocess, "run", return_value=subprocess.CompletedProcess((), 0)) as run):
            package._run_pip(self.source, self.output)
        argv = run.call_args.args[0]
        self.assertEqual(argv[1:5], ("-I", "-B", "-m", "pip"))
        for option in ("--no-index", "--no-deps", "--no-build-isolation", "--no-cache-dir", "--disable-pip-version-check"):
            self.assertIn(option, argv)
        self.assertEqual(run.call_args.kwargs["cwd"], self.source)
        for name in ("TMPDIR", "TEMP", "TMP"):
            self.assertEqual(run.call_args.kwargs["env"][name], str(self.source.parent))
        self.assertEqual(run.call_args.kwargs["env"]["SOURCE_DATE_EPOCH"], "315532800")
        self.assertNotIn("SOURCE_DATE_EPOCH", inherited)
        if os.name == "posix":
            self.assertEqual(run.call_args.kwargs["umask"], 0o022)

    def test_explicit_wheel_epoch_is_preserved_in_the_child_environment(self) -> None:
        for epoch in ("0", "1796820000", "4354819199"):
            with (self.subTest(epoch=epoch), patch.dict(package.os.environ, {"SOURCE_DATE_EPOCH": epoch}),
                  patch.object(package.subprocess, "run", return_value=subprocess.CompletedProcess((), 0)) as run):
                package._run_pip(self.source, self.output)
                self.assertEqual(run.call_args.kwargs["env"]["SOURCE_DATE_EPOCH"], epoch)
                self.assertEqual(os.environ["SOURCE_DATE_EPOCH"], epoch)

    def test_invalid_wheel_epoch_refuses_before_invoking_pip(self) -> None:
        for epoch in ("", "-1", "1.5", " 1", "4354819200", "9" * 21, "١"):
            with (self.subTest(epoch=epoch), patch.dict(package.os.environ, {"SOURCE_DATE_EPOCH": epoch}),
                  patch.object(package.subprocess, "run") as run):
                with self.assertRaisesRegex(package.PackageBuildError, "SOURCE_DATE_EPOCH"):
                    package._run_pip(self.source, self.output)
                run.assert_not_called()

    def test_project_metadata_matches_the_distribution_contract(self) -> None:
        path = Path(__file__).resolve().parents[1] / "pyproject.toml"
        document = tomllib.loads(path.read_text(encoding="utf-8"))
        project = document["project"]
        self.assertEqual((project["name"], project["version"], project["requires-python"]),
                         ("chameleon-research", "0.8.0.dev0", ">=3.12"))
        self.assertEqual(project["scripts"], {"chameleon": "chameleon.__main__:main"})
        self.assertEqual((project["license"], project["license-files"], project["dependencies"]),
                         ("GPL-3.0-or-later", ["LICENSE"], []))
        setuptools = document["tool"]["setuptools"]
        self.assertEqual(setuptools["packages"], ["chameleon"])
        self.assertEqual(setuptools["package-data"], {"chameleon": [f"_workspace/{name}" for name in package._WORKSPACE]})


if __name__ == "__main__":
    unittest.main()
