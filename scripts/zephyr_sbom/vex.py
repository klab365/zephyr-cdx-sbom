from pathlib import Path
import yaml
from .models import Analysis, Vulnerability

_STATES = {"in_triage", "exploitable", "not_affected", "resolved"}
_ALLOWED_KEYS = {
    "vulnerability", "component", "revision", "image", "image_sha256",
    "state", "justification", "evidence", "reviewer", "date", "fix_commit", "advisory",
}


def component_revision(component) -> str:
    return component.version or component.source_revision or component.commit or "unknown"


def apply_decisions(analysis: Analysis, path: Path | None) -> None:
    if not path:
        return
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Cannot read VEX decisions {path}: {exc}") from exc
    if not isinstance(data, dict) or set(data) - {"decisions", "version"}:
        raise ValueError("VEX file must contain only version and decisions")
    decisions = data.get("decisions", [])
    if not isinstance(decisions, list):
        raise ValueError("VEX decisions must be a list")

    seen: dict[tuple[str, str, str], str] = {}
    for decision in decisions:
        required = {"vulnerability", "component", "revision", "image", "image_sha256", "state", "justification", "evidence"}
        if not isinstance(decision, dict) or not required.issubset(decision):
            raise ValueError(f"VEX decision requires {sorted(required)}")
        unknown = set(decision) - _ALLOWED_KEYS
        if unknown:
            raise ValueError(f"Unknown VEX decision keys: {sorted(unknown)}")
        if not isinstance(decision["state"], str) or decision["state"] not in _STATES:
            raise ValueError(f"Unsupported VEX state: {decision['state']}")
        if not isinstance(decision["evidence"], list) or not decision["evidence"] or not str(decision["justification"]).strip():
            raise ValueError("VEX decision needs non-empty justification and evidence")

        image = next((item for item in analysis.images if item.name == decision["image"]), None)
        component = next((item for item in image.components if item.name == decision["component"]), None) if image else None
        if (not image or not component
                or component_revision(component) != decision["revision"]
                or not image.artifact_sha256
                or image.artifact_sha256 != decision["image_sha256"]):
            analysis.diagnostics.append(
                f"Ignored stale or unmatched VEX decision for {decision.get('vulnerability')} / {decision.get('image')}"
            )
            continue

        key = (str(decision["vulnerability"]), component.bom_ref, image.name)
        previous = seen.get(key)
        if previous and previous != decision["state"]:
            raise ValueError(f"Conflicting VEX decisions for {key[0]} in image {key[2]}")
        seen[key] = decision["state"]
        detail_parts = [str(decision["justification"]), "Evidence: " + "; ".join(map(str, decision["evidence"]))]
        if decision.get("reviewer"):
            detail_parts.append("Reviewer: " + str(decision["reviewer"]))
        if decision.get("date"):
            detail_parts.append("Decision date: " + str(decision["date"]))
        if decision.get("fix_commit"):
            detail_parts.append("Fix commit: " + str(decision["fix_commit"]))
        if decision.get("advisory"):
            detail_parts.append("Advisory: " + str(decision["advisory"]))
        analysis.vulnerabilities.append(Vulnerability(
            str(decision["vulnerability"]), affected_ref=component.bom_ref,
            state=decision["state"], detail="; ".join(detail_parts), source="manual",
        ))


def merge_vulnerabilities(analysis: Analysis) -> None:
    """Coalesce duplicate VEX decisions for the same component/image finding."""
    merged: list[Vulnerability] = []
    for finding in analysis.vulnerabilities:
        identifiers = {finding.vuln_id, *finding.aliases}
        target = next((existing for existing in merged
                       if existing.affected_ref == finding.affected_ref
                       and identifiers.intersection({existing.vuln_id, *existing.aliases})), None)
        if target is None:
            merged.append(finding)
            continue

        if target.state and finding.state and target.state != finding.state:
            raise ValueError(f"Conflicting VEX states for {finding.vuln_id} / {finding.affected_ref}")
        all_ids = {target.vuln_id, *target.aliases, finding.vuln_id, *finding.aliases}
        all_ids.discard(target.vuln_id)
        target.aliases = sorted(all_ids)
        target.references = sorted(set(target.references + finding.references))
        target.summary = target.summary or finding.summary
        target.state = target.state or finding.state
        target.detail = target.detail or finding.detail
    analysis.vulnerabilities = merged
