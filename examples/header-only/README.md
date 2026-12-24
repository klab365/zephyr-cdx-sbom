# Header-only module example

This application registers two local Zephyr modules without library targets. It includes a header from `demo_header_used`; `demo_header_unused` is available but never included. The example checks whether SBOM discovery can distinguish a header-only dependency from an unused module.

Initialize the shared West workspace and toolchain as described in [`hello-world`](../hello-world/README.md), then from `examples/`:

```sh
../.venv/bin/python -m west build -b qemu_cortex_m3 header-only -d header-only/build
../.venv/bin/python -m west sbom header-only/build --verbose
../.venv/bin/python header-only/verify.py
```

The check requires a Ninja build, its dependency database and the final linker map. It verifies that both modules were registered, that the final map references the application object, and that the SBOM contains `demo_header_used` exactly once with `probable` confidence and Ninja inclusion evidence. `demo_header_unused` must not appear. The header inclusion is evidence of use, **not proof that the code survives linker garbage collection or LTO**.

The local modules are test fixtures inside this repository rather than independent Git checkouts. Their version, PURL, CPE and license are intentionally not invented. Running the firmware is not needed for this check; it would require QEMU.

An opt-in pytest integration test performs a fresh build in a temporary directory and runs the same check. From the repository root, after workspace and SDK setup:

```sh
ZEPHYR_SBOM_RUN_ZEPHYR_INTEGRATION=1 .venv/bin/python -m pytest -q tests/test_header_only_integration.py
```

The regular test suite skips this build-dependent test by default.
