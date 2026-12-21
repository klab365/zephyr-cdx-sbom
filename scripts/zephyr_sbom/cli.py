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
    command.add_argument("--cpe-mappings", type=Path, help="Additional reviewed CPE mappings YAML")
    command.add_argument("--verbose", action="store_true")
    return command


def vex_output_path(sbom_path: Path) -> Path:
    name = sbom_path.name
    if name.endswith(".cdx.json"):
        stem = name[:-len(".cdx.json")]
    else:
        stem = sbom_path.stem or name
    return sbom_path.with_name(stem + ".vex.json")


def _metadata_report(analysis: Analysis) -> list[str]:
    """Summarize exported component metadata without inferring missing values."""
    lines = []
    fields = (("Version", "version"), ("PURL", "purl"), ("CPE", "cpe"), ("License", "license_id"))
    for image in analysis.images:
        total = len(image.components)
        lines.append(f"Image {image.name} ({image.status}): {total} components")
        for label, attribute in fields:
            count = sum(bool(getattr(component, attribute)) for component in image.components)
            lines.append(f"  {label}: {count}/{total}")
        missing_components = []
        for component in image.components:
            missing = [label for label, attribute in fields if not getattr(component, attribute)]
            if missing:
                missing_components.append(f"  {component.name}: {', '.join(missing)}")
                for label, attribute in fields:
                    if not getattr(component, attribute):
                        reason = component.metadata_reasons.get(attribute, "not established from available build evidence")
                        missing_components.append(f"    {label}: {reason}")
        if missing_components:
            lines.append("  Missing metadata (not established from collected evidence):")
            lines.extend(missing_components)
        scanned = [component for component in image.components if component.file_license_scan]
        if scanned:
            lines.append("  File SPDX declarations (not component license conclusions):")
            for component in scanned:
                counts = component.file_license_scan
                lines.append(f"    {component.name}: {counts['valid']} valid, {counts['missing']} missing, "
                             f"{counts['invalid']} invalid/conflicting, {counts['unreadable']} unreadable")
    return lines


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        analysis = collect(args.build_dir, cpe_mappings=args.cpe_mappings)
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

    if not args.verbose:
        for diagnostic in analysis.diagnostics:
            if "conflicting CPE mappings" in diagnostic:
                print(f"Warning: {diagnostic}", file=sys.stderr)
    if args.verbose:
        for diagnostic in analysis.diagnostics:
            print(f"Warning: {diagnostic}", file=sys.stderr)
        for line in _metadata_report(analysis):
            print(line, file=sys.stderr)
    print(f"SBOM written: {output}")
    return 0
