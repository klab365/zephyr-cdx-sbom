# In-repository Zephyr Hello World + SBOM

This example is configured so you can develop, build, and generate an SBOM **directly from the `zephyr-cdx-sbom` checkout**. Zephyr sources and West metadata are kept separately under `examples/_deps/` and `examples/.west`; the module remains the working tree at the repository root. No second clone of the SBOM repository is needed.

## One-time setup

From the `zephyr-cdx-sbom` repository root:

```sh
mise install
mise run setup
mise run west-update
```

- `mise install` installs the pinned tools and creates the project-local virtual environment.
- `mise run setup` installs West and the SBOM Python dependencies into `.venv`.
- `mise run west-update` initializes `examples/.west` from the local `west.yml` and downloads Zephyr **v3.7.0** and selected West modules into `examples/_deps/`.

The first West update requires network access. Subsequent builds use the existing checkouts; manifest revisions are pinned.

## Build from the repository and generate an SBOM

```sh
mise run build
mise run sbom
```

`mise run build` builds `qemu_cortex_m3` from `examples/hello-world`. CMake includes the module directory two levels above the example project through `ZEPHYR_EXTRA_MODULES`. This builds the code currently checked out in this repository.

`mise run sbom` runs the build and then writes:

```text
examples/hello-world/build/sbom.cdx.json
```

SBOM generation performs **no vulnerability analysis and no network access**. The command accepts the build directory as a positional argument:

```sh
cd examples
../.venv/bin/python -m west sbom hello-world/build
```

Because the West workspace is in `examples/`, run direct `west` commands from that directory. The mise tasks handle this automatically.

The example sets `CONFIG_ZEPHYR_SBOM=y`, so after a build you can also invoke the opt-in CMake target:

```sh
cd examples
../.venv/bin/python -m west build -d hello-world/build -t sbom
```

To clean the example build:

```sh
mise run clean
```

Building `qemu_cortex_m3` does not require a board. Running it requires a local QEMU installation:

```sh
cd examples
../.venv/bin/python -m west build -t run -d hello-world/build
```

The [`west.yml`](west.yml) manifest pins Zephyr to `v3.7.0`. The SBOM module itself is included as a local Zephyr module from the repository root; it is not checked out again as a West project.
