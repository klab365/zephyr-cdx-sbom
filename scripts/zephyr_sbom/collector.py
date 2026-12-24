from pathlib import Path
import hashlib
import re
import shlex
from .enrichment.cpe import DEFAULT_CATALOG, apply_mappings, load_catalog
from .enrichment.file_licenses import scan_module
from .enrichment.git import component_for_root as _component_for_root, declared_license as _declared_license, github_purl as _github_purl
from .enrichment.toolchain import picolibc_version as _picolibc_version
from .linker import archive_members
from .models import Analysis, Component, Image
from .ninja_deps import linked_headers, read_ninja_deps
from .sysbuild import discover_images


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def _cache(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in _read(path).splitlines():
        match = re.match(r"^([^:#]+):[^=]*=(.*)$", line)
        if match:
            values[match.group(1)] = match.group(2)
    return values


def _configured_modules(config_text: str) -> list[tuple[str, Path, list[str]]]:
    """Return modules with enabled module-specific Kconfig, excluding mere availability."""
    result: list[tuple[str, Path, list[str]]] = []
    current_name: str | None = None
    current_path: Path | None = None
    enabled: list[str] = []
    for line in config_text.splitlines():
        start = re.match(r"^# ([A-Za-z0-9_-]+) \((.+)\)$", line)
        end = re.match(r"^# end of ([A-Za-z0-9_-]+) \((.+)\)$", line)
        if start:
            current_name = start.group(1)
            current_path = Path(start.group(2))
            enabled = []
        elif end and current_name == end.group(1):
            if current_path and enabled:
                result.append((current_name, current_path, enabled))
            current_name = None
            current_path = None
            enabled = []
        elif current_name:
            setting = re.match(r"^(CONFIG_[A-Z0-9_]+)=y$", line)
            if setting:
                symbol = setting.group(1)
                module_flag = "CONFIG_ZEPHYR_" + current_name.upper().replace("-", "_") + "_MODULE"
                # CONFIG_ZEPHYR_* is commonly module-presence/feature wiring, not evidence
                # that an independently identifiable runtime component was selected.
                if symbol != module_flag and not symbol.startswith("CONFIG_ZEPHYR_"):
                    enabled.append(symbol)
    return result

def _artifact_sha256(image_dir: Path) -> str | None:
    artifact = image_dir / "zephyr/zephyr.elf"
    digest = hashlib.sha256()
    try:
        with artifact.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return None
    return digest.hexdigest()

def _project_version(source: Path | None) -> str | None:
    """Read an explicitly declared literal CMake project VERSION, not Zephyr's inherited version."""
    if not source:
        return None
    cmake = _read(source / "CMakeLists.txt")
    cmake = re.sub(r"(?m)#.*$", "", cmake)
    match = re.search(r"\bproject\s*\(([^)]*)\)", cmake, re.IGNORECASE | re.DOTALL)
    if not match:
        return None
    try:
        tokens = shlex.split(match.group(1), posix=True)
    except ValueError:
        return None
    for index, token in enumerate(tokens[:-1]):
        if token.upper() == "VERSION":
            value = tokens[index + 1]
            return value if re.fullmatch(r"[0-9]+(?:\.[0-9A-Za-z+-]+)+", value) else None
    return None


def _module_roots(image_dir: Path) -> dict[str, Path]:
    """Read Zephyr's generated module-to-source mapping, not as usage evidence."""
    roots = {}
    for line in _read(image_dir / "zephyr_modules.txt").splitlines():
        match = re.match(r'^"([^"/\\]+)":"([^"]+)":', line)
        if match:
            root = Path(match.group(2))
            if root.is_absolute() and root.is_dir():
                roots[match.group(1)] = root.resolve()
    return roots


def _archive_components(archives: set[str], map_evidence: str, confidence: str,
                        module_roots: dict[str, Path] | None = None,
                        image_dir: Path | None = None) -> tuple[list[Component], bool]:
    """Collapse Zephyr's many internal archives to logical runtime components."""
    result: dict[tuple[str, str | None], Component] = {}
    application_linked = False
    for archive in sorted(archives):
        normalized = archive.replace("\\", "/")
        lower = normalized.lower()
        if lower.startswith("app/") or "/app/" in lower:
            application_linked = True
            continue  # The product itself represents its app objects.
        if "libgcc.a" in lower:
            match = re.search(r"/lib/gcc/[^/]+/([0-9]+(?:\.[0-9]+)+)/", normalized)
            version = match.group(1) if match else None
            key = ("GCC runtime", version)
            result.setdefault(key, Component(
                name=key[0], version=version, component_type="library",
                evidence=["libgcc archive referenced by " + map_evidence], confidence=confidence,
            ))
        elif re.search(r"(?:^|/)zephyr/lib/libc/picolibc/", lower):
            continue  # Zephyr glue code is not itself the Picolibc library.
        elif re.search(r"(?:^|/)picolibc/", lower):
            version = _picolibc_version(normalized, image_dir)
            key = ("Picolibc", version)
            result.setdefault(key, Component(
                name=key[0], version=version, component_type="library",
                evidence=["Picolibc archive referenced by " + map_evidence]
                         + (["Picolibc version from installed picolibc.h"] if version else []),
                confidence=confidence,
            ))
        elif (module_match := re.search(r"(?:^|/)(?:zephyr/)?modules/([^/]+)/", normalized, re.IGNORECASE)) and module_match.group(1) in (module_roots or {}):
            module_name = module_match.group(1)
            key = (module_name, None)
            evidence = f"external module archive referenced by {map_evidence}: {archive}"
            if key not in result:
                result[key] = _component_for_root(module_roots[module_name], module_name, [evidence])
                result[key].confidence = confidence
            else:
                result[key].evidence.append(evidence)
        elif re.search(r"(?:^|/)zephyr/modules/([^/]+)/", lower):
            module_match = re.search(r"(?:^|/)zephyr/modules/([^/]+)/", normalized, re.IGNORECASE)
            module_name = module_match.group(1) if module_match else Path(normalized).stem
            result.setdefault((module_name, None), Component(
                name=module_name, component_type="library",
                evidence=[f"external module archive referenced by {map_evidence}: {archive}"], confidence=confidence,
            ))
        elif lower == "zephyr/libzephyr.a" or lower.startswith(("zephyr/arch/", "zephyr/kernel/", "zephyr/lib/", "zephyr/soc/", "zephyr/drivers/", "zephyr/subsys/")) or re.search(r"/zephyr/(?:arch|kernel|lib|soc|drivers|subsys)/", lower):
            continue  # Known Zephyr core archive trees, not one component per CMake target.
        else:
            # Preserve genuinely external/unknown archives without exposing every Zephyr target archive.
            basename = Path(normalized).name
            name = basename[3:-2] if basename.startswith("lib") and basename.endswith(".a") else basename.removesuffix(".a")
            if not name:
                continue
            key = (name, None)
            result.setdefault(key, Component(
                name=name, component_type="library",
                evidence=[f"archive member referenced by {map_evidence}: {archive}"], confidence=confidence,
            ))
    return list(result.values()), application_linked


def collect(build_dir: Path, product_name: str | None = None, product_version: str | None = None,
            cpe_mappings: Path | None = None) -> Analysis:
    mappings = load_catalog(DEFAULT_CATALOG)
    if cpe_mappings:
        mappings.extend(load_catalog(cpe_mappings))
    build_dir = build_dir.resolve()
    if not build_dir.is_dir():
        raise FileNotFoundError(f"Build directory does not exist: {build_dir}")
    domains, sysbuild = discover_images(build_dir)
    result = Analysis([], product_name or "Zephyr Product", product_version)
    if sysbuild:
        result.diagnostics.append("Sysbuild domains discovered from domains.yaml")

    product_candidates: list[tuple[str | None, str | None]] = []
    for domain_name, image_dir in domains:
        if not image_dir.is_dir():
            result.images.append(Image(domain_name, str(image_dir), status="unavailable", evidence=["domain build directory missing"]))
            result.diagnostics.append(f"Image {domain_name}: build directory unavailable: {image_dir}")
            continue

        cache = _cache(image_dir / "CMakeCache.txt")
        app_source = Path(cache["APPLICATION_SOURCE_DIR"]).resolve() if cache.get("APPLICATION_SOURCE_DIR") else None
        source_path = cache.get("CMAKE_HOME_DIRECTORY") or cache.get("APPLICATION_SOURCE_DIR")
        source = Path(source_path).resolve() if source_path else app_source
        project_name = cache.get("CMAKE_PROJECT_NAME")
        if project_name and source and source.is_dir():
            product_candidates.append((project_name, _project_version(source)))
        board = cache.get("BOARD")
        image_name = domain_name if sysbuild else (board or project_name or domain_name)

        config = image_dir / "zephyr/.config"
        conf = _read(config)
        artifact_sha256 = _artifact_sha256(image_dir)
        image = Image(image_name, str(image_dir), is_sysbuild=sysbuild,
                      application=project_name, board=board,
                      artifact_sha256=artifact_sha256)
        if config.is_file():
            image.evidence.append("zephyr/.config")
        else:
            image.status = "incomplete"
            image.evidence.append("missing zephyr/.config")
        if artifact_sha256:
            image.evidence.append("final ELF fingerprinted")
        else:
            image.status = "incomplete"
            image.evidence.append("final ELF unavailable; firmware hash cannot be established")
            result.diagnostics.append(f"Image {image_name}: final ELF unavailable")

        map_evidence = None
        members: set[tuple[str, str]] = set()
        final_map = False
        module_roots = _module_roots(image_dir)
        # Prefer Zephyr's final link map: intermediate maps may list inputs not present in the final image.
        map_candidates = [
            image_dir / "zephyr/zephyr_final.map",
            image_dir / "zephyr/zephyr.map",
            image_dir / "zephyr/zephyr_pre0.map",
            image_dir / "zephyr_pre0.map",
            image_dir / "zephyr.map",
        ]
        map_file = next((candidate for candidate in map_candidates if candidate.is_file()), None)
        if map_file:
            members = archive_members(map_file)
            linked_archives = {archive for archive, _member in members}
            final_map = map_file.name == "zephyr_final.map"
            map_evidence = "final linker map" if final_map else f"non-final linker map {map_file.name}"
            image.evidence.append(f"{map_evidence} inspected")
            image.components, app_linked = _archive_components(linked_archives, map_evidence, "confirmed" if final_map else "probable", module_roots, image_dir)
            if app_linked:
                image.evidence.append(f"application archive is referenced by {map_evidence}")
        else:
            image.evidence.append("linker map unavailable; exact linked component attribution unknown")
            result.diagnostics.append(f"Image {image_name}: no linker map; component usage cannot be fully established")

        if config.is_file():
            for module_name, module_root, symbols in _configured_modules(conf):
                if not module_root.is_dir():
                    continue
                config_evidence = "enabled module-specific Kconfig: " + ", ".join(sorted(symbols))
                existing = next((component for component in image.components
                                 if component.name == module_name and module_roots.get(module_name) == module_root.resolve()), None)
                if existing:
                    existing.evidence.append(config_evidence)
                    continue
                module = _component_for_root(module_root, module_name, [
                    config_evidence,
                    "Kconfig establishes configured use; standalone linked archive not required or observed",
                ])
                module.confidence = "probable"
                image.components.append(module)

            zephyr_base = cache.get("ZEPHYR_BASE")
            zephyr_root = Path(zephyr_base).resolve() if zephyr_base else None
            if zephyr_root and zephyr_root.is_dir():
                zephyr_evidence = ["Zephyr image configuration present"]
                if map_evidence:
                    zephyr_evidence.append(f"Zephyr archive attribution from {map_evidence}")
                zephyr = _component_for_root(zephyr_root, "Zephyr", zephyr_evidence)
            else:
                zephyr = Component("Zephyr", evidence=["Zephyr image configuration present"], confidence="confirmed")
                version_header = _read(image_dir / "zephyr/include/generated/zephyr/version.h")
                version_match = re.search(r'^#define KERNEL_VERSION_STRING\s+"([^\"]+)"', version_header, re.M)
                if version_match:
                    zephyr.version = version_match.group(1)
            image.components.append(zephyr)

        # Identify a bootloader checkout only when the CMake source path itself provides evidence.
        home = cache.get("CMAKE_HOME_DIRECTORY")
        if home:
            root = Path(home).resolve()
            if root.is_dir() and (root / "boot/bootutil").is_dir():
                image.components.append(_component_for_root(root, "MCUboot", ["domain source contains MCUboot boot/bootutil tree"]))

        if final_map and members and module_roots:
            deps_text, query_text, deps_error = read_ninja_deps(image_dir, members)
            if deps_error:
                result.diagnostics.append(f"Image {image_name}: {deps_error}")
            if deps_text is not None and query_text is not None:
                excluded = [p for p in (app_source, Path(cache["ZEPHYR_BASE"]).resolve() if cache.get("ZEPHYR_BASE") else None) if p]
                for name, deps in linked_headers(deps_text, image_dir, members, module_roots, excluded, query_text).items():
                    evidence = (f"Ninja compiler dependencies: {len(deps.headers)} module headers and "
                                f"{len(deps.sources)} source files referenced by {deps.object_count} final-map "
                                "referenced archive objects; inclusion is not proof of shipped code")
                    component = next((item for item in image.components if item.name == name), None)
                    if component:
                        component.evidence.append(evidence)
                    else:
                        component = _component_for_root(module_roots[name], name, [evidence])
                        component.confidence = "probable"
                        image.components.append(component)
                    findings, counts = scan_module(module_roots[name], deps)
                    component.file_license_evidence.extend(findings)
                    component.file_license_scan = {"valid": len(findings), **counts}
                    if counts["invalid"] or counts["unreadable"]:
                        result.diagnostics.append(f"Image {image_name}, component {name}: file SPDX scan: "
                                                  f"{counts['invalid']} invalid or conflicting, "
                                                  f"{counts['unreadable']} unreadable")

        result.images.append(image)

    if product_name is None:
        result.product_name = next((name for name, _ in product_candidates if name), "Zephyr Product")
    if product_version is None:
        result.product_version = next((version for _, version in product_candidates if version), None)
    apply_mappings(result, mappings)
    return result
