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
3. **Create component candidates.** Archive references in the final map provide link evidence. Zephyr's internal archives are grouped as Zephyr; known runtime archives such as Picolibc and GCC runtime are separate. Enabled module-specific Kconfig settings can add a component with `probable` confidence when there is no standalone archive evidence.
4. **Assign identities.** Components receive stable `bom-ref` values based on their image and component identity. Source commits, PURLs, versions, and local modifications are included only when they can be established.
5. **Export the inventory SBOM.** `sbom.cdx.json` contains product → image → observed-component relationships. It contains no vulnerability scan results or manual VEX decisions.
6. **Optionally export VEX.** `--vex-config <file.yml>` supplies reviewed decisions. A decision is accepted only when its component version and image ELF SHA-256 match the current build. If one or more decisions match, the command writes a sibling VEX file, replacing the SBOM's `.cdx.json` suffix with `.vex.json`. That CycloneDX document includes the component inventory so its vulnerability references resolve. No matching decisions means no VEX file is written.
7. **Validate outputs.** Each generated document is checked against the bundled CycloneDX schema and for reference integrity before success is reported.

`--verbose` prints diagnostics. Diagnostics do not prevent normal SBOM generation; invalid input, output, or schema/reference validation still causes an error.

## Understanding evidence and limits

- **Confirmed** means the collector has direct build evidence, such as an archive reference in the final linker map. It does not always prove every archive section survived linker garbage collection or LTO.
- **Probable** means the component was inferred from enabled module-specific Kconfig settings, but a separate link archive was not observed. It is a useful lead, not proof of shipped code. Confidence and evidence are used internally and are not serialized as custom SBOM properties.
- A West manifest entry or `CONFIG_ZEPHYR_<MODULE>_MODULE=y` alone indicates availability, not use; neither is enough to add a component.
- Header-only, vendored, prebuilt, and other dependencies can be missed because the current collector does not comprehensively trace compiler include dependencies or all CMake targets.
- Missing package versions or PURLs remain unknown rather than being guessed. A valid CycloneDX document is not by itself proof that component discovery is complete.
- No network or vulnerability query occurs. The SBOM is an inventory artifact that can be passed to downstream analysis tools.
