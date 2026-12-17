from pathlib import Path
from typing import Any
import yaml


class BuildError(ValueError):
    pass


def discover_images(build_dir: Path) -> tuple[list[tuple[str, Path]], bool]:
    """Discover normal or Sysbuild images using Zephyr's domains.yaml schema.

    Zephyr domains.yaml is a mapping with a ``domains`` sequence, plus a
    ``default`` name and top-level build directory. Mapping-shaped domains are
    also accepted for compatibility with older/vendor-generated metadata.
    """
    domains_file = build_dir / "domains.yaml"
    if not domains_file.is_file():
        return [(build_dir.name or "application", build_dir)], False
    try:
        data: Any = yaml.safe_load(domains_file.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise BuildError(f"Cannot read Sysbuild domains file {domains_file}: {exc}") from exc
    if not isinstance(data, dict):
        raise BuildError(f"Invalid Sysbuild domains file: {domains_file}")

    entries = data.get("domains")
    if isinstance(entries, list):
        parsed: list[tuple[str, Any]] = []
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                raise BuildError(f"Invalid domain entry in {domains_file}: expected name and build_dir")
            parsed.append((str(entry["name"]), entry))
    elif isinstance(entries, dict):
        parsed = [(str(name), value) for name, value in entries.items()]
    else:
        # Backward compatibility with documents where domain names were top-level keys.
        parsed = [(str(name), value) for name, value in data.items()
                  if name not in {"default", "build_dir", "flash_order"}]

    result: list[tuple[str, Path]] = []
    seen: set[str] = set()
    for name, value in parsed:
        if not isinstance(value, dict):
            continue
        raw = value.get("build_dir") or value.get("build-dir") or value.get("build_directory")
        if not raw:
            raise BuildError(f"Domain {name!r} has no build_dir in {domains_file}")
        path = Path(str(raw))
        if not path.is_absolute():
            path = (build_dir / path).resolve()
        if name in seen:
            raise BuildError(f"Duplicate Sysbuild domain {name!r} in {domains_file}")
        seen.add(name)
        result.append((name, path))

    if not result:
        raise BuildError(f"No image build directories found in {domains_file}")

    default = data.get("default")
    if default:
        default_index = next((index for index, (name, _) in enumerate(result) if name == default), None)
        if default_index is None:
            raise BuildError(f"Default domain {default!r} is not listed in {domains_file}")
        result.insert(0, result.pop(default_index))
    return result, True
