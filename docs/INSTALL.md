# Install Chameleon

Chameleon uses Python 3.12 or later with the standard-library `sqlite3` module. The local development distribution is `chameleon-research` and provides the `chameleon` command. It supports world configuration, verified evidence inspection, comparison, replay preparation, and serving the research API on a portable Python installation.

## Build a local wheel

Use the reviewed repository checkout with Git, pip, and setuptools 77.0.3 or newer already available in the build environment. Build the browser assets with Node.js 22 or later for a wheel that serves the workspace. [Setuptools packaging configuration](https://setuptools.pypa.io/en/latest/userguide/pyproject_config.html) · [Dependency inventory](DEPENDENCIES.md)

```sh
npm --prefix web ci --ignore-scripts
npm --prefix web run build
mkdir -p lab/wheels
python -m tools.build_package --wheel-dir lab/wheels --workspace
```

The packaging tool copies tracked working files into an isolated staging directory and runs the Python wheel build offline. Omit `--workspace` for a core CLI wheel. Build each variant into its own output directory because they use the same wheel filename. On Windows, use a short destination path if the build tools reach a path-length limit. Keep the matching source, including the browser source and lockfile, with any distributed wheel. The wheel includes the first-party GPL license. The browser JavaScript retains its runtime dependency notices.

The wheel uses 1980-01-01 UTC as its default archive timestamp. Set `SOURCE_DATE_EPOCH` to the UTC timestamp chosen for a release when needed. For a byte-for-byte check, build twice with the same Python, pip, setuptools, platform, tracked file contents, and built workspace assets if selected. Compare the two wheel SHA-256 digests.

## Install and verify

Install the explicit wheel into a fresh virtual environment. These commands can run outside the source checkout. Set `wheel` to the absolute path printed by the build tool. [Offline wheel installation](https://pip.pypa.io/en/stable/topics/repeatable-installs/#using-a-wheelhouse-aka-installation-bundles)

```sh
python -m venv chameleon-venv
chameleon-venv/bin/python -m pip install --no-index --no-deps "$wheel"
chameleon-venv/bin/chameleon --help
chameleon-venv/bin/chameleon world validate /path/to/blackout.v1.json
```

On Windows use `chameleon-venv\Scripts\python.exe` and `chameleon-venv\Scripts\chameleon.exe`. World files and evidence roots are explicit inputs. Example configurations are available in the [source checkout](../examples/).

For a workspace wheel, launch the authenticated loopback server with `chameleon research serve /path/to/private/evidence --workspace`. Open the reported workspace URL and enter the private bearer token. The installed workspace serves its bundled browser assets. [Research API and workspace](RESEARCH.md)

## Live Linux operations

Live operations require the separately configured Linux KVM/QEMU and libvirt lab, its exact VM and storage enrollments, and the reviewed guest boot artifacts. Use the operator procedures for the [Blackout lab](experiments/blackout-controller.md) or the [paired lab](experiments/paired-preflight.md). The source checkout contains the fixture and guest image builders. The release gates require native qualification of the intended deployment. [Release gates](ROADMAP.md#release-gates)
