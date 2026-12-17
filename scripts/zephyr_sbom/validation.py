import json
from pathlib import Path
from jsonschema import Draft7Validator

def validate(path: Path) -> list[str]:
    """Check required CycloneDX fields and all internal references."""
    try: d=json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc: return [f"Invalid JSON: {exc}"]
    errors=[]
    if d.get("bomFormat")!="CycloneDX" or d.get("specVersion")!="1.6": errors.append("Expected CycloneDX 1.6")
    schema_path=Path(__file__).resolve().parent/"data/bom-1.6.schema.json"
    try:
        schema=json.loads(schema_path.read_text())
        errors.extend(f"CycloneDX schema: {e.message} at {list(e.absolute_path)}" for e in Draft7Validator(schema).iter_errors(d))
    except (OSError,json.JSONDecodeError) as exc: errors.append(f"Cannot load bundled CycloneDX schema: {exc}")
    refs=set()
    def walk(items):
        for x in items or []:
            ref=x.get("bom-ref")
            if ref:
                if ref in refs: errors.append(f"Duplicate bom-ref: {ref}")
                refs.add(ref)
            walk(x.get("components"))
    if d.get("metadata",{}).get("component",{}).get("bom-ref"): refs.add(d["metadata"]["component"]["bom-ref"])
    walk(d.get("components"))
    for dep in d.get("dependencies",[]):
        if dep.get("ref") not in refs: errors.append(f"Unknown dependency ref: {dep.get('ref')}")
        for ref in dep.get("dependsOn",[]):
            if ref not in refs: errors.append(f"Unknown dependsOn ref: {ref}")
    for vuln in d.get("vulnerabilities",[]):
        for affected in vuln.get("affects",[]):
            if affected.get("ref") not in refs: errors.append(f"Unknown affects ref: {affected.get('ref')}")
        state=vuln.get("analysis",{}).get("state")
        if state and state not in {"in_triage","exploitable","not_affected","resolved","false_positive"}: errors.append(f"Invalid VEX state: {state}")
    return errors
