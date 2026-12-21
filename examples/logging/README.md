# Logging example

A standalone Zephyr application with logging enabled. It uses the shared West workspace and pinned manifest from [`hello-world`](../hello-world/README.md); initialize that workspace first with `mise run setup` and `mise run west-update` from the repository root.

From `examples/`:

```sh
../.venv/bin/python -m west build -b qemu_cortex_m3 logging -d logging/build
../.venv/bin/python -m west sbom logging/build --verbose
```

The output is `logging/build/sbom.cdx.json`. The SBOM inventories discovered components, not every Zephyr subsystem: enabling logging does not necessarily add a separate component. Building requires the Zephyr toolchain; running the firmware requires QEMU.
