from dataclasses import dataclass, field
@dataclass
class Component:
    name: str
    version: str | None = None
    purl: str | None = None
    bom_ref: str = ""
    component_type: str = "library"
    commit: str | None = None
    source_revision: str | None = None
    source_fingerprint: str | None = None
    repository: str | None = None
    evidence: list[str] = field(default_factory=list)
    confidence: str = "unknown"

@dataclass
class Image:
    name: str
    build_dir: str
    components: list[Component] = field(default_factory=list)
    status: str = "analyzed"
    evidence: list[str] = field(default_factory=list)
    is_sysbuild: bool = False
    application: str | None = None
    board: str | None = None
    artifact_sha256: str | None = None

@dataclass
class Vulnerability:
    vuln_id: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    affected_ref: str = ""
    state: str | None = None
    detail: str = ""
    source: str = "manual"

@dataclass
class Analysis:
    images: list[Image]
    product_name: str = "Zephyr Product"
    product_version: str | None = None
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
