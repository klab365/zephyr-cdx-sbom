import hashlib, re
from .models import Component

def assign_ref(component: Component, image: str) -> str:
    identity = "|".join((image, component.name, component.version or "unknown", component.commit or "", component.source_fingerprint or ""))
    slug = re.sub(r"[^A-Za-z0-9.-]+", "-", component.name).strip("-") or "component"
    component.bom_ref = f"{slug}-{hashlib.sha256(identity.encode()).hexdigest()[:16]}"
    return component.bom_ref
