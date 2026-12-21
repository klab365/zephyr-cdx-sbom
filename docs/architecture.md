# Architecture and data flow

This document explains how `west sbom` turns an existing Zephyr build into an inventory SBOM and, optionally, a separate VEX document. Vulnerability analysis is performed by downstream tools, not by this command.

## End-to-end flow

```mermaid
flowchart TD
    User["west sbom BUILD_DIR<br/>optional: --vex-config file.yml"] --> West["West extension<br/>scripts/west_sbom.py"]
    West --> CLI["CLI parses build path<br/>and optional VEX input"]
    CLI --> Collect["Collect build evidence"]

    Collect --> Kind{"domains.yaml exists?"}
    Kind -- "No" --> Regular["Treat build directory as one image"]
    Kind -- "Yes" --> Sysbuild["Read Sysbuild domains<br/>and inspect each image directory"]
    Regular --> Evidence
    Sysbuild --> Evidence

    subgraph BuildEvidence["Evidence read from each image build"]
        Cache["CMakeCache.txt<br/>project, board, source paths"]
        Config["zephyr/.config<br/>enabled Kconfig settings"]
        Map["Linker map<br/>prefer zephyr_final.map"]
        ELF["zephyr/zephyr.elf<br/>artifact SHA-256"]
        Sources["Source checkouts<br/>Git commit, dirty state, PURL"]
    end

    Evidence["Collect per-image build evidence"] --> Cache
    Evidence --> Config
    Evidence --> Map
    Evidence --> ELF
    Evidence --> Sources
    Cache --> Inventory["Create product and image inventory"]
    Config --> Inventory
    Map --> Inventory
    ELF --> Inventory
    Sources --> Inventory
    Inventory --> Components["Add observed components<br/>and evidence/confidence"]
    Components --> Refs["Assign stable bom-refs"]

    Refs --> SBOM["Export inventory CycloneDX 1.6"]
    SBOM --> SBOMFile["BUILD_DIR/sbom.cdx.json"]
    SBOMFile --> SBOMValidate["Validate schema and bom-ref integrity"]

    Refs --> VexGate{"--vex-config supplied?"}
    VexGate -- "No" --> NoVEX["No VEX file is created"]
    VexGate -- "Yes" --> YAML["Read and validate reviewed YAML decisions"]
    YAML --> Match{"Decision matches component version<br/>and image ELF SHA-256?"}
    Match -- "No" --> Ignore["Ignore stale/unmatched decision;<br/>report diagnostic"]
    Match -- "Yes" --> VEXDoc["Export separate CycloneDX 1.6 VEX document"]
    VEXDoc --> VEXFile["SBOM directory/<same-base>.vex.json"]
    VEXFile --> VEXValidate["Validate schema and bom-ref integrity"]
```

## What the collection stages do

1. **Select build images.** A regular build is treated as one image. If `domains.yaml` is present, each Sysbuild domain is analyzed separately, with the declared default domain first.
2. **Read build evidence.** Per image, the collector reads CMake cache values, `.config`, available linker maps, and the final ELF. The ELF hash identifies the built artifact. It also checks source checkout metadata where the source path is available.
3. **Create component candidates.** Archive references in the final map provide link evidence. Zephyr's generated `zephyr_modules.txt` maps build module paths to source checkouts; this mapping identifies linked modules but is not itself evidence of use. Link and Kconfig evidence for the same mapped module are merged. When available, Ninja's local dependency database adds header-inclusion evidence for unambiguously matched archive members referenced by the final map; header-only modules can be added with `probable` confidence. Zephyr's internal archives are grouped as Zephyr; known runtime archives such as Picolibc and GCC runtime are separate. Enabled module-specific Kconfig settings can also add a component with `probable` confidence.
4. **Assign identities.** Components receive stable `bom-ref` values based on their image and component identity. Source commits, PURLs, versions, and local modifications are included only when they can be established.
5. **Export the inventory SBOM.** `sbom.cdx.json` contains product → image → observed-component relationships. It contains no vulnerability scan results or manual VEX decisions.
6. **Optionally export VEX.** `--vex-config <file.yml>` supplies reviewed decisions. A decision is accepted only when its component version and image ELF SHA-256 match the current build. If one or more decisions match, the command writes a sibling VEX file, replacing the SBOM's `.cdx.json` suffix with `.vex.json`. That CycloneDX document includes the component inventory so its vulnerability references resolve. No matching decisions means no VEX file is written.
7. **Validate outputs.** Each generated document is checked against the bundled CycloneDX schema and for reference integrity before success is reported.

`--verbose` prints diagnostics. Diagnostics do not prevent normal SBOM generation; invalid input, output, or schema/reference validation still causes an error.

## Understanding evidence and limits

- **Confirmed** means the collector has direct build evidence, such as an archive reference in the final linker map. It does not always prove every archive section survived linker garbage collection or LTO.
- **Probable** means the component was inferred from enabled module-specific Kconfig settings or a non-final linker map. It is a useful lead, not proof of shipped code. Components export `zephyr-sbom:confidence` and repeatable `zephyr-sbom:evidence` properties. Evidence has absolute paths redacted; it describes map references, not proof that sections survived garbage collection or LTO.
- A West manifest entry or `CONFIG_ZEPHYR_<MODULE>_MODULE=y` alone indicates availability, not use; neither is enough to add a component.
- Ninja header evidence is restricted to VALID dependency records for existing build objects matched via Ninja's archive inputs and an unambiguous member basename to a final-map archive reference. The most-specific checkout wins; application and build directories are excluded. Includes do not prove a header contributed shipped code, and a map reference does not prove sections survived GC or LTO. Ninja's VALID status is not a guarantee that the firmware and all inputs are up to date; regenerate from a completed, current build. Missing Ninja metadata, non-Ninja generators, non-final maps, ambiguous object names, vendored code and LTO can cause dependencies to be missed. The tool never builds or invokes the compiler when collecting this evidence.
- When known, `zephyr-sbom:source:commit`, `zephyr-sbom:source:revision`, and `zephyr-sbom:source:dirty-fingerprint` preserve checkout identity. A reported root project license does not establish the license of every included file; `zephyr-sbom:license:scope` records this limitation.
- For module source and header files associated with final-map archive members via Ninja, explicit `SPDX-License-Identifier` expressions are validated with `packaging` and exported as repeatable `zephyr-sbom:license:file` properties. Each JSON property records the checkout-relative path, line, source/header kind, expression and evidence type. `zephyr-sbom:license:file-scan` counts valid, missing, invalid/conflicting and unreadable files. Invalid or conflicting declarations do not become findings. These are current checkout declarations, not component-wide or distribution license conclusions; they do not prove code survives linking. The file list is not comprehensive and filenames may be sensitive. Use a freshly completed build; changes to source files after the build can invalidate attribution.
- Picolibc's version is read only from an installed `picolibc.h` under the same Picolibc directory as a referenced archive. Zephyr's Picolibc glue archive alone does not establish that the Picolibc library is linked.
- Missing package versions or PURLs remain unknown rather than being guessed. Git identity and locally available exact HEAD tags are read separately for each module only if its path is the root of its own checkout (including Git submodules whose `.git` is a file); tags from a surrounding repository are not inherited. No tags are fetched. A GitHub PURL uses the exact Git tag or commit for clean checkouts, while a leading `v` is omitted from the component version. Without a tag, the commit is currently used as the component version; it is a revision, not a release version. Dirty checkouts receive an unversioned PURL. The built-in CPE catalog covers clean, exact official Zephyr release tags. Optional reviewed catalogs extend it; a rule requires the named component, matching repository, clean checkout, and exact `v-semver` or `semver` tag. Conflicting rules produce a warning and no CPE, and invalid catalogs are rejected. CPE-based vulnerability matches are candidates, not proof that affected functionality is present. A valid CycloneDX document is not by itself proof that component discovery is complete.
- No network or vulnerability query occurs. The SBOM is an inventory artifact that can be passed to downstream analysis tools.
