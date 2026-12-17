import argparse
import sys
from pathlib import Path

from .collector import collect
from .exporter import write
from .identity import assign_ref
from .models import Analysis
from .vex import apply_decisions, merge_vulnerabilities
from .validation import validate


def parser():
    command = argparse.ArgumentParser(
        prog="west sbom",
        description="Generate a CycloneDX SBOM from Zephyr build output",
    )
    command.add_argument("build_dir", type=Path, help="Zephyr build directory")
    command.add_argument("-o", "--output", type=Path)
    command.add_argument("--vex-config", type=Path, help="YAML file with reviewed VEX decisions")
    command.add_argument("--verbose", action="store_true")
    return command


def vex_output_path(sbom_path: Path) -> Path:
    name = sbom_path.name
    if name.endswith(".cdx.json"):
        stem = name[:-len(".cdx.json")]
    else:
        stem = sbom_path.stem or name
    return sbom_path.with_name(stem + ".vex.json")


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        analysis = collect(args.build_dir)
    except (OSError, ValueError) as exc:
        print(f"Cannot analyze build: {exc}", file=sys.stderr)
        return 2

    for image in analysis.images:
        for component in image.components:
            assign_ref(component, image.name)

    vex_findings = []
    if args.vex_config:
        try:
            apply_decisions(analysis, args.vex_config)
        except ValueError as exc:
            print(exc, file=sys.stderr)
            return 2
        vex_findings = list(analysis.vulnerabilities)
        analysis.vulnerabilities.clear()
        if not vex_findings:
            analysis.diagnostics.append("No applicable VEX decisions; no VEX document written")

    output = args.output or args.build_dir / "sbom.cdx.json"
    try:
        write(analysis, output)
    except (OSError, ValueError) as exc:
        print(f"Cannot write SBOM: {exc}", file=sys.stderr)
        return 2
    errors = validate(output)
    if errors:
        print("SBOM validation failed: " + "; ".join(errors), file=sys.stderr)
        return 2

    if vex_findings:
        vex_analysis = Analysis(
            images=analysis.images,
            product_name=analysis.product_name,
            product_version=analysis.product_version,
            vulnerabilities=vex_findings,
        )
        merge_vulnerabilities(vex_analysis)
        vex_output = vex_output_path(output)
        try:
            write(vex_analysis, vex_output)
        except (OSError, ValueError) as exc:
            print(f"Cannot write VEX: {exc}", file=sys.stderr)
            return 2
        vex_errors = validate(vex_output)
        if vex_errors:
            print("VEX validation failed: " + "; ".join(vex_errors), file=sys.stderr)
            return 2
        print(f"VEX written: {vex_output}")

    if args.verbose:
        for diagnostic in analysis.diagnostics:
            print(f"Warning: {diagnostic}", file=sys.stderr)
    print(f"SBOM written: {output}")
    return 0
