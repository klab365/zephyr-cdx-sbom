# BLE build: inventory and Zephyr SPDX comparison

This is a local, offline comparison using the pinned Zephyr v3.7.0 workspace and the `examples/ble` application. The observations below are for this specific build and toolchain, not general completeness guarantees.

## Method

From `examples/`, with the workspace and Zephyr SDK already installed:

```sh
# Build in a separate directory; the CMake file API must be enabled first.
../.venv/bin/python -m west spdx --init -d build/ble-spdx
../.venv/bin/python -m west build -b nrf52840dk_nrf52840 ble -d build/ble-spdx -- -DCONFIG_BUILD_OUTPUT_META=y
../.venv/bin/python -m west spdx -d build/ble-spdx --analyze-includes --include-sdk
../.venv/bin/python -m west sbom build/ble-spdx --verbose
ninja -C build/ble-spdx -t deps
```

`--analyze-includes` invokes the compiler to collect includes; `--include-sdk` includes SDK headers in the SPDX output. The SPDX build has `CONFIG_BUILD_OUTPUT_META=y` and a different build directory from the existing example build. Their ELF hashes differ, so they should not be treated as the identical binary. The comparison is of the same application and board configuration with the additional metadata setting, not a byte-for-byte comparison.

Syft was not installed locally and was not downloaded. No conclusion about its results can be drawn from this comparison.

## Observations

- Our CycloneDX inventory contains five logical components: Zephyr, CMSIS, `hal_nordic`, Picolibc and GCC runtime. It uses final linker-map references, Kconfig and source metadata. CMSIS was classified as probable rather than directly linked.
- `zephyr.spdx` contains 560 files under Zephyr, five CMSIS headers and 58 `hal_nordic` files. These are compiled and/or include-analysis results, **not** 623 separately shipped components. The five CMSIS headers provide additional evidence of header use; they do not prove that every header contributes code to the final ELF.
- `zcbor-sources` and `zephyr-sbom-sources` also appear in `zephyr.spdx`, but both say `FilesAnalyzed: false` and `Utility target; no files`. Likewise, `modules-deps.spdx` contains utility targets without files. Their presence alone is not evidence that those modules shipped.
- `build.spdx` contains 70 CMake target packages. They include Zephyr-internal and utility targets; counting them as independent upstream components would overstate the inventory. `sdk.spdx` contains 39 SDK header entries, not a complete inventory of all linked toolchain binaries.
- SPDX recorded file-level identifiers including Apache-2.0 and BSD-3-Clause in `hal_nordic`. One identifier was emitted literally as `BSD-3-Clause\\n`, illustrating that even tool-generated license findings require validation and review. Our missing `hal_nordic` license should not be filled by blindly copying a package-level expression.
- Only one `*.d` file was left in the original Ninja build directory, and it was `zephyr.dts.d`, not a comprehensive set of compiler dependency files. However, `ninja -t deps` reported the stored compiler dependencies, including the same five CMSIS and 58 `hal_nordic` paths for this build.

## Implications for implementation

The collector now uses Ninja's dependency database when available: only VALID records for existing objects matched unambiguously to archive members in the final linker map are considered. It maps included header paths to the most specific known checkout, excluding application and generated build files. Header-only modules receive `probable` confidence, and existing modules get additional evidence. It does not classify every dependency from all built targets as shipped; builds also produce intermediate targets and pre-link images. Missing metadata or a different generator leaves this evidence unavailable.

Zephyr's SPDX output is valuable for file-level analysis, but creating it requires additional pre-build configuration and `--analyze-includes` runs compiler commands again. It should not silently be treated as a complete final-firmware inventory or a definitive package-license conclusion. A direct SPDX comparison also requires matching it to the same build/image and preserving its evidence granularity.
