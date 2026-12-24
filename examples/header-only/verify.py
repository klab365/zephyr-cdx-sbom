"""Check the example's generated SBOM and its build evidence."""
import argparse
import json
from pathlib import Path
import re
import sys


def verify(build: Path) -> None:
    manifest = (build / "zephyr_modules.txt").read_text()
    for name in ("demo_header_used", "demo_header_unused"):
        if f'"{name}":' not in manifest:
            raise ValueError(f"{name} is missing from the build module registry")
    linker_map = (build / "zephyr/zephyr_final.map").read_text(errors="replace")
    if "app/libapp.a(main.c.obj)" not in linker_map:
        raise ValueError("final linker map does not reference the application object")
    if re.search(r"[^\s()]*demo_header_used[^\s()]*\.a\(", linker_map):
        raise ValueError("example no longer demonstrates a header-only module")
    document = json.loads((build / "sbom.cdx.json").read_text())
    components = [component for image in document.get("components", [])
                  for component in image.get("components", [])]
    used = [component for component in components if component.get("name") == "demo_header_used"]
    if len(used) != 1 or any(c.get("name") == "demo_header_unused" for c in components):
        raise ValueError("expected exactly one used module and no unused module")
    properties = used[0].get("properties", [])
    if not any(p.get("name") == "zephyr-sbom:confidence" and p.get("value") == "probable" for p in properties):
        raise ValueError("used module must have probable confidence")
    if not any(p.get("name") == "zephyr-sbom:evidence" and "Ninja compiler dependencies" in p.get("value", "") for p in properties):
        raise ValueError("missing Ninja header-inclusion evidence")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path, nargs="?", default=Path(__file__).parent / "build")
    args = parser.parse_args()
    try:
        verify(args.build)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"Header-only example check failed: {exc}", file=sys.stderr)
        return 1
    print("Header-only example check passed: used module found; unused module absent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
