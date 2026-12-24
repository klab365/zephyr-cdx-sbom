# zephyr-cdx-sbom

`zephyr-sbom` is the Zephyr module and West extension command provided by this `zephyr-cdx-sbom` repository. It generates **one CycloneDX 1.6 JSON SBOM per product**. It supports regular Zephyr builds and Sysbuild product builds. The default output is `<build-dir>/sbom.cdx.json`; `west spdx` is not required. No configuration file is needed for normal use: `west sbom <build-dir>` is enough. Reviewed VEX decisions can optionally be supplied with `--vex-config <file.yml>`. See the [architecture and data-flow guide](docs/architecture.md) for how build evidence becomes an SBOM.

> **Current limitation:** Component discovery uses Sysbuild `domains.yaml`, `.config`, `CMakeCache.txt`, and linker maps. A map can show archives and members, but depending on the toolchain, LTO, and garbage collection, it does not always prove which code sections remain in the final image. Missing evidence is reported as unknown; West projects are not automatically treated as shipped software. Full CMake File API, ELF/DWARF, vendor, and prebuilt-library analysis is not implemented yet. Review diagnostics and results before using this for compliance or release decisions.

## 1. Integrating into a firmware project

This section describes **using the repository as a Zephyr module**. Repository development is covered separately in [Developing zephyr-cdx-sbom](#2-developing-zephyr-cdx-sbom).

### 1.1 Prerequisites

- Zephyr **3.7.0 LTS** as the documented target version
- Zephyr SDK **0.16.8**
- Python >= 3.10; this repository uses Python **3.13.18**
- West, invoked below from a project-local virtual environment

The SDK version matches the `SDK_VERSION` value (`0.16.8`) in the pinned Zephyr v3.7.0 checkout, binding the toolchain version to the Zephyr version in use. The `mise-zephyr-sdk` plugin documentation confirms support for macOS ARM64, Linux x86_64, and Linux ARM64. Optional SDK host tools are skipped (`ZEPHYR_SDK_SKIP_HOSTTOOLS=1`). The default compiler is `arm-zephyr-eabi`. Set `ZEPHYR_SDK_TOOLCHAINS` accordingly for other target architectures. Plugin source: <https://github.com/klab365/mise-zephyr-sdk>.

### 1.2 Register the module and West command in the workspace

Add `zephyr-cdx-sbom` as a **West project** in the firmware workspace manifest. The `west-commands` entry registers `west sbom`; `zephyr/module.yml` makes the repository available to Zephyr's module discovery.

Example manifest for a workspace using Zephyr and the SBOM module:

```yaml
# west.yml
manifest:
  version: "0.13"
  projects:
    - name: zephyr
      url: https://github.com/zephyrproject-rtos/zephyr
      revision: v3.7.0
      import: true
    - name: zephyr-cdx-sbom
      url: https://github.com/klab365/zephyr-cdx-sbom.git
      revision: <tagged-release-or-pinned-commit>
      west-commands: scripts/west-commands.yml
  self:
    path: manifest
```

For an existing workspace, add **only the `zephyr-cdx-sbom` project entry** to the existing manifest; keep the existing Zephyr, board, and vendor projects. The `west-commands` field belongs to the project entry. Pin it to a tag or commit, not a moving branch.

Initialize a workspace from your own manifest repository:

```sh
west init -m https://github.com/<organisation>/<manifest-repo> \
  --mr <manifest-commit-or-tag> workspace
cd workspace
west update
west zephyr-export
```

The local Hello World example is built directly from this `zephyr-cdx-sbom` repository. It uses `examples/hello-world/west.yml`, places Zephyr under `examples/_deps/`, and includes the module from the repository root. See [Developing zephyr-cdx-sbom](#2-developing-zephyr-cdx-sbom) and the [example guide](examples/hello-world/README.md) for the commands.

After changing the manifest in an existing workspace:

```sh
cd <workspace>
west update
west zephyr-export
```

West installs Zephyr and its modules from the manifest. The mise plugin installs **only the Zephyr SDK**, not Zephyr or West projects. You can save `west manifest --freeze` as build provenance; note that it does not capture the actual checked-out Git commits or local modifications.

### 1.3 West/Python environment for integration

The module uses a project-local virtual environment. Set it up as described in [Repository toolchain and virtual environment](#21-repository-toolchain-and-virtual-environment), then install the package in editable mode:

```sh
cd zephyr-cdx-sbom
mise install
uv venv --python 3.13.18
uv pip install --python .venv/bin/python -r requirements.txt
uv pip install --python .venv/bin/python -e .
source .venv/bin/activate
```

Activate the same virtual environment when invoking West in the firmware workspace. This lets West use both the installed extension and its Python dependencies. No global Python packages are required.

### 1.4 Generate an SBOM after the build

Build the firmware as usual, then run this from the West workspace:

```sh
west build -b <board> <app-path> -d build
west sbom build
# Output: build/sbom.cdx.json
```

The standalone [`examples/hello-world`](examples/hello-world/), [`examples/logging`](examples/logging/), [`examples/ble`](examples/ble/) and [`examples/header-only`](examples/header-only/) applications can be built and SBOM-scanned directly from this repository. They use the shared pinned West workspace. See [Developing zephyr-cdx-sbom](#2-developing-zephyr-cdx-sbom) for setup, the [BLE SPDX comparison](docs/ble-sbom-comparison.md) for inventory limitations, and the [BLE vulnerability triage walkthrough](docs/ble-vulnerability-triage.md) for reviewing scanner candidates.

For Sysbuild, first finish the product build, then invoke the command **once from the top-level Sysbuild directory**:

```sh
west build -b <board> <app-path> -d build --sysbuild
west sbom build
```

The tool detects Sysbuild through `domains.yaml`, reads the listed build directories, and analyzes each domain separately. Domain names are build contexts, not components. Missing or unanalyzable images are reported as diagnostics rather than silently presented as a complete analysis.

Other invocations:

```sh
west sbom build -o build/product.cdx.json
west sbom build --verbose  # per-image metadata coverage and missing fields
west sbom build --cpe-mappings path/to/reviewed-cpe-mappings.yml
west sbom build --vex-config path/to/vex-decisions.yml
```

- The default output is exactly one file: `build/sbom.cdx.json`.
- `--verbose` reports version, PURL, CPE, and license coverage for discovered components on stderr. Missing fields are not guessed; the report does not measure components that discovery missed. The built-in CPE catalog covers only clean, exact releases of the official Zephyr checkout. Additional reviewed mappings can be supplied with `--cpe-mappings`; see [`examples/cpe-mappings.example.yml`](examples/cpe-mappings.example.yml). CPE matches require a component name, repository and clean exact release tag; conflicting mappings emit a warning and no CPE. Invalid catalogs fail the command. Vulnerability matches require applicability review.
- When Ninja evidence is available, validated SPDX declarations in referenced module files are exported as `zephyr-sbom:license:file` properties with checkout-relative paths. They are not component-wide license conclusions. These paths may contain sensitive filenames; see [architecture](docs/architecture.md#understanding-evidence-and-limits).
- Exit codes: **0** SBOM generated (diagnostics may still be reported); **2** unreadable build, invalid VEX input, or output/validation failure.

### 1.5 Optional CMake integration

The module provides the Kconfig option `CONFIG_ZEPHYR_SBOM` (default `n`). For a regular Zephyr application build, enable it in `prj.conf` or a build overlay:

```conf
CONFIG_ZEPHYR_SBOM=y
```

Then run:

```sh
west build -b <board> <app-path> -d build
west build -d build -t sbom
```

The target is added only when the option is enabled. A normal build does not generate an SBOM and therefore makes no additional network requests. For Sysbuild, use `west sbom <top-level-build>` **after all images have finished**: a target in one child build cannot reliably guarantee completion of all independent Sysbuild CMake builds. Automatic post-build generation is not enabled.

### 1.6 Optional VEX output

Normal use needs no configuration file and produces only the inventory SBOM. No vulnerability scan or network request is performed. To add reviewed VEX decisions, pass a YAML decision file directly:

```sh
west sbom <build-dir> --vex-config vex-decisions.yml
```

When at least one decision matches the build, the command writes a separate CycloneDX 1.6 VEX document next to the SBOM, replacing the `.cdx.json` suffix with `.vex.json` (for example, `test.cdx.json` → `test.vex.json`). The inventory SBOM does not contain those manual VEX decisions. If no decision matches, no VEX document is written.

### 1.7 VEX decisions

VEX decisions are maintained in a version-controlled YAML file passed with `--vex-config` and exported separately next to the SBOM, using the same base name and a `.vex.json` suffix. Binding a decision to the component version and final ELF SHA-256 prevents it from silently remaining valid after relevant changes. Decisions are not applied when the final ELF is unavailable.

```yaml
version: 1
decisions:
  - vulnerability: CVE-2025-0001
    component: Zephyr
    revision: <component-version-from-SBOM>
    image: app
    image_sha256: <SHA-256-from-image-hashes-field>
    state: in_triage
    justification: "Investigation in progress"
    evidence:
      - "Security ticket SEC-123"
    reviewer: "Product Security"
    date: "2025-01-15"
```

Required fields are `vulnerability`, `component`, `revision`, `image`, `image_sha256`, `state`, `justification`, and non-empty `evidence`. `revision` must exactly match the component `version` in the SBOM. `image_sha256` must match the image's standard CycloneDX SHA-256 hash. Allowed CycloneDX analysis states are `in_triage`, `exploitable`, `not_affected`, and `resolved`. Unresolved findings should remain `in_triage`. Stale or unmatched decisions are ignored with a diagnostic; if no decisions match, no VEX output is written. Disabled Kconfig options alone do not justify `not_affected`; remediation is not inferred from a version number. Decisions must be backed by concrete, reviewed evidence. YAML is loaded with a safe loader.

### 1.8 What SBOM discovery does and does not establish

- A build context is discovered from a regular build layout or `domains.yaml`.
- An existing `.config` provides build evidence internally; its raw contents and configuration fingerprint are not emitted.
- The tool prefers the final linker map over intermediate maps. Components inferred from an intermediate map or Kconfig-only signals have weaker internal evidence, but the SBOM intentionally emits no confidence/evidence properties. Internal Zephyr archives are grouped into a Zephyr component instead of appearing as `libkernel.a`, `libdrivers_*.a`, etc. Recognized runtime libraries such as Picolibc and GCC runtime are listed separately. The application itself is the product and is not listed again as a `libapp.a` component.
- Linker-map archive/member entries are evidence of references in the link result, but do not prove on every toolchain that a section survived garbage collection or LTO.
- Without a map, usage is not claimed to be absent; missing evidence remains unknown.
- Module names are taken generically from Zephyr/Kconfig module identifiers; there is no curated alias allowlist. A `west.yml` import or `CONFIG_ZEPHYR_<MODULE>_MODULE=y` initially means only that a module is available in the workspace. It is not listed as shipped software on that basis alone. Enabled module-specific Kconfig signals without a separate linker archive may appear as `probable` (for example, CMSIS with `CONFIG_HAS_CMSIS_CORE`). In the Hello World build, `hal_nordic` and `zcbor` are available but not evidenced in the image, so they are not included. Header-only use cannot always be established without an include/dependency scanner.
- West projects are not automatically listed as shipped components.
- Zephyr is included when Zephyr configuration is present. MCUboot is detected when the domain's CMake source points to the MCUboot checkout; otherwise that attribution may be missing.
- Prebuilt libraries, vendored dependencies, standalone objects, arbitrary external images, and complete source/patch states are not comprehensively detected yet.

The firmware product in `metadata.component` and built images are CycloneDX components of type `firmware`. The product name comes from `CMAKE_PROJECT_NAME`; the version is taken only from an explicit literal `project(... VERSION x.y.z)`. The Zephyr kernel version is not emitted as the firmware version. For regular builds, the image context identifies the board; for Sysbuild, it identifies the domain. Image-specific components are nested under each image, allowing the same component in different images to have distinct `bom-ref` values and VEX assessments. The dependency graph contains only product → image → observed components; it does not claim unsupported library-to-library dependencies.

The SBOM uses CycloneDX standard identity fields (`type`, `name`, known `version`, PURL, VCS external reference, and `bom-ref`) without custom `zephyr:*` properties. Each image carries the ELF SHA-256 in CycloneDX's standard `hashes` field. Absolute build paths are not written to the SBOM. Unverified versions, PURLs, suppliers, and licenses are not invented. Documents are validated against the bundled official CycloneDX 1.6 schema and additional reference-integrity checks.

## 2. Developing zephyr-cdx-sbom

This section is for people who **modify this repository, run tests, or run CI locally**. It is not needed to use the module in an existing firmware project when a suitable Python environment and West extension are already set up.

### 2.1 Repository toolchain and virtual environment

The repository-local `mise.toml` pins Python, uv, CMake, Ninja, and the SDK plugin. The plugin source is explicitly `https://github.com/klab365/mise-zephyr-sdk.git`; the plugin manages the SDK, while West manages Zephyr and its modules.

From the cloned repository root (`zephyr-cdx-sbom`), run:

```sh
mise install
mise run setup
mise run west-update
```

`mise install` installs the pinned toolchain and creates the repository-local `.venv`. `mise run west-update` initializes the local workspace under `examples/.west` if needed and downloads Zephyr 3.7.0 and selected modules into `examples/_deps/`. The firmware source and module remain in the same checkout; `examples/hello-world/CMakeLists.txt` includes the module from the repository root.

Build the example and generate an SBOM directly from the repository:

```sh
mise run build
mise run sbom
```

`mise run sbom` builds the example first, then writes `examples/hello-world/build/sbom.cdx.json`. This workflow needs no second workspace clone and no `west init -m`. The West configuration is `examples/hello-world/west.yml`; workspace state (`examples/.west`) and West checkouts (`examples/_deps`) are local and not versioned. Python unit tests need neither a Zephyr workspace nor network access: `mise run test`.

### 2.2 Tests and project layout

```sh
mise run test
# or:
.venv/bin/pytest -q
```

The local fixtures cover regular builds, Sysbuild domains, schema/references, and separate VEX output.

```text
zephyr/
  module.yml                 Zephyr module and build registration
  CMakeLists.txt             opt-in CMake target
  Kconfig                    CONFIG_ZEPHYR_SBOM
scripts/
  west-commands.yml          West extension registration
  west_sbom.py               West command entry point
  zephyr_sbom/                independently testable core logic
    collector.py              build/image/component collection
    sysbuild.py               domains.yaml parsing
    linker.py                 conservative linker-map helpers
    identity.py               stable component references
    vex.py                    build-bound VEX decisions
    exporter.py               CycloneDX output
    validation.py             schema and reference checks
    data/bom-1.6.schema.json  bundled CycloneDX schema
 tests/                       offline unit tests and fixtures
 examples/                    Hello World project and VEX example
```

### 2.3 CI and integration checks

GitHub Actions runs unit tests and a schema check. The in-repository Hello World Zephyr build and SBOM generation have been run successfully for this repository state. A full Sysbuild/MCUboot integration build has **not** been run. Before changing Zephyr module or CMake integration, also build in a pinned Zephyr workspace and run `west sbom <build-dir>`. The integration-test workflow does not currently run a full MCUboot build.

CycloneDX output currently omits timestamps and serial numbers to make content more reproducible. No credentials or proprietary source code should be placed in VEX decisions or evidence.
