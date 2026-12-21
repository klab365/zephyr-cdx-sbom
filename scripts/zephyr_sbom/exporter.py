import json
import re
import uuid
from pathlib import Path

from .identity import assign_ref
from .models import Analysis, Vulnerability


def _component(component):
    result = {
        "type": component.component_type,
        "name": component.name,
        "bom-ref": component.bom_ref,
    }
    if component.version:
        result["version"] = component.version
    if component.purl:
        result["purl"] = component.purl
    if component.cpe:
        result["cpe"] = component.cpe
    if component.license_id:
        result["licenses"] = [{"license": {"id": component.license_id}}]
    if component.repository:
        result["externalReferences"] = [{"type": "vcs", "url": component.repository}]
    properties = []
    def add(name, value):
        if value:
            properties.append({"name": "zephyr-sbom:" + name, "value": value})
    add("confidence", component.confidence if component.confidence != "unknown" else None)
    add("source:commit", component.commit)
    add("source:revision", component.source_revision)
    add("source:dirty-fingerprint", component.source_fingerprint)
    if component.license_id:
        add("license:scope", "root project license; individual files may differ")
    if component.file_license_scan:
        add("license:file-scan", json.dumps(component.file_license_scan, sort_keys=True))
    for finding in sorted(component.file_license_evidence, key=lambda item: (item.path, item.line, item.expression)):
        add("license:file", json.dumps({"path": finding.path, "line": finding.line,
                                        "expression": finding.expression, "kind": finding.kind,
                                        "evidence": "Ninja compiler dependency; final-map archive reference"},
                                       sort_keys=True))
    for evidence in sorted(set(component.evidence)):
        # Linker maps can contain local build paths; do not disclose them in the SBOM.
        evidence = re.sub(r'(?<!\S)(?:/\S+|[A-Za-z]:[/\\]\S+)', '[absolute path redacted]', evidence)
        add("evidence", evidence)
    if properties:
        result["properties"] = properties
    return result


def document(analysis: Analysis, schema_version: str = "1.6") -> dict:
    if schema_version != "1.6":
        raise ValueError("Only CycloneDX 1.6 is supported")

    root_ref = "product-" + uuid.uuid5(
        uuid.NAMESPACE_URL,
        analysis.product_name + (analysis.product_version or ""),
    ).hex
    components = []
    dependencies = [{"ref": root_ref, "dependsOn": []}]
    refs = set()

    for image in analysis.images:
        image_key = "|".join((
            image.name,
            image.application or "",
            image.board or "",
            image.artifact_sha256 or "",
        ))
        image_ref = "image-" + uuid.uuid5(uuid.NAMESPACE_URL, image_key).hex
        image_component = {
            "type": "firmware",
            "name": image.name,
            "bom-ref": image_ref,
            "components": [],
        }
        if image.artifact_sha256:
            image_component["hashes"] = [{"alg": "SHA-256", "content": image.artifact_sha256}]
        dependencies[0]["dependsOn"].append(image_ref)
        image_dependencies = []

        for component in image.components:
            assign_ref(component, image.name)
            if component.bom_ref in refs:
                raise ValueError(f"Duplicate bom-ref: {component.bom_ref}")
            refs.add(component.bom_ref)
            image_component["components"].append(_component(component))
            image_dependencies.append(component.bom_ref)

        components.append(image_component)
        dependencies.append({"ref": image_ref, "dependsOn": image_dependencies})

    vulnerabilities = []
    for vulnerability in analysis.vulnerabilities:
        if vulnerability.affected_ref not in refs:
            continue
        entry = {"id": vulnerability.vuln_id, "source": {"name": vulnerability.source}}
        if vulnerability.aliases:
            entry["references"] = [
                {
                    "id": alias,
                    "source": {
                        "name": "CVE" if alias.startswith("CVE-")
                        else "GHSA" if alias.startswith("GHSA-")
                        else "OSV",
                    },
                }
                for alias in vulnerability.aliases
            ]
        if vulnerability.summary:
            entry["description"] = vulnerability.summary
        if vulnerability.references:
            entry["advisories"] = [{"url": url} for url in vulnerability.references]
        entry["affects"] = [{"ref": vulnerability.affected_ref}]
        if vulnerability.state:
            entry["analysis"] = {"state": vulnerability.state}
            if vulnerability.detail:
                entry["analysis"]["detail"] = vulnerability.detail
        elif vulnerability.detail:
            entry["detail"] = vulnerability.detail
        vulnerabilities.append(entry)

    metadata_component = {
        "type": "firmware",
        "name": analysis.product_name,
        "bom-ref": root_ref,
    }
    if analysis.product_version:
        metadata_component["version"] = analysis.product_version

    result = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": metadata_component},
        "components": components,
        "dependencies": dependencies,
    }
    if vulnerabilities:
        result["vulnerabilities"] = vulnerabilities
    return result


def write(analysis: Analysis, path: Path, schema_version: str = "1.6") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document(analysis, schema_version), indent=2, sort_keys=True) + "\n")
