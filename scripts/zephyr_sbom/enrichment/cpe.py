"""Validated, conservative CPE mappings for known source repositories."""
from pathlib import Path
import re
from urllib.parse import urlsplit
import yaml

from ..models import Analysis, Component

DEFAULT_CATALOG = Path(__file__).resolve().parent.parent / "data/cpe-mappings.yml"


class _UniqueLoader(yaml.SafeLoader):
    pass


def _mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str) or key in result:
            raise ValueError(f"duplicate or non-string YAML key: {key!r}")
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _mapping)


def normalize_repository(url: str | None) -> str | None:
    if not url or not isinstance(url, str):
        return None
    scp = re.fullmatch(r'[^@/:\s]+@([^/:\s]+):([^\s]+)', url)
    if scp:
        host, path = scp.groups()
    else:
        try:
            parsed = urlsplit(url)
            if parsed.scheme not in {"https", "http", "ssh", "git"} or not parsed.hostname or parsed.port or parsed.query or parsed.fragment:
                return None
            host, path = parsed.hostname, parsed.path.lstrip("/")
        except ValueError:
            return None
    host = host.lower()
    path = path.rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not path or any(part in {"", ".", ".."} for part in path.split("/")) or not re.fullmatch(r'[A-Za-z0-9_.\-/]+', path):
        return None
    if host == "github.com":
        path = path.lower()
    return host + "/" + path


def _keys(value, keys, label):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"{label} must contain exactly: {', '.join(keys)}")


def load_catalog(path: Path) -> list[dict]:
    try:
        data = yaml.load(path.read_text(), Loader=_UniqueLoader)
    except (OSError, UnicodeError, yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"Cannot read CPE mappings {path}: {exc}") from exc
    try:
        _keys(data, ("version", "mappings"), "catalog")
        if type(data["version"]) is not int or data["version"] != 1 or not isinstance(data["mappings"], list):
            raise ValueError("catalog must have version 1 and a mappings list")
        ids = set()
        for item in data["mappings"]:
            _keys(item, ("id", "match", "cpe", "references"), "mapping")
            if not isinstance(item["id"], str) or not re.fullmatch(r'[A-Za-z0-9_.-]+', item["id"]) or item["id"] in ids:
                raise ValueError("mapping IDs must be unique nonempty identifiers")
            ids.add(item["id"])
            match, cpe = item["match"], item["cpe"]
            _keys(match, ("component", "repository", "tag_format"), "match")
            if not isinstance(match["component"], str) or not match["component"] or not normalize_repository(match["repository"]) or match["tag_format"] not in ("v-semver", "semver"):
                raise ValueError("match requires component, repository URL and tag_format v-semver or semver")
            _keys(cpe, ("part", "vendor", "product"), "cpe")
            if cpe["part"] not in ("a", "o", "h") or any(not isinstance(cpe[k], str) or not re.fullmatch(r'[a-z0-9_]+', cpe[k]) for k in ("vendor", "product")):
                raise ValueError("invalid CPE part, vendor or product")
            if not isinstance(item["references"], list) or not item["references"] or any(not isinstance(u, str) or not u.startswith("https://") or any(c.isspace() for c in u) for u in item["references"]):
                raise ValueError("references must be a nonempty list of HTTPS URLs")
        return data["mappings"]
    except (ValueError, TypeError, KeyError) as exc:
        raise ValueError(f"Invalid CPE mappings {path}: {exc}") from exc


def apply_mappings(analysis: Analysis, mappings: list[dict]) -> None:
    for image in analysis.images:
        for component in image.components:
            _apply(component, image.name, analysis.diagnostics, mappings)


def _apply(component: Component, image: str, diagnostics: list[str], mappings: list[dict]) -> None:
    component.cpe = None
    if not component.commit or component.checkout_dirty is not False or not component.release_tag:
        return
    repository = normalize_repository(component.repository)
    if not repository:
        return
    candidates = {}
    for rule in mappings:
        if rule["match"]["component"] != component.name or normalize_repository(rule["match"]["repository"]) != repository:
            continue
        tag = component.release_tag
        prefix = 'v' if rule["match"]["tag_format"] == "v-semver" else ''
        if not re.fullmatch(re.escape(prefix) + r'[0-9]+\.[0-9]+\.[0-9]+', tag):
            continue
        version = tag[len(prefix):]
        cpe = rule["cpe"]
        value = f"cpe:2.3:{cpe['part']}:{cpe['vendor']}:{cpe['product']}:{version}:*:*:*:*:*:*:*"
        candidates.setdefault(value, []).append(rule)
    if len(candidates) > 1:
        message = f"Image {image}, component {component.name}: conflicting CPE mappings; no CPE emitted"
        diagnostics.append(message)
        component.metadata_reasons["cpe"] = "conflicting CPE mappings"
    elif candidates:
        component.cpe, rules = next(iter(candidates.items()))
        for rule in rules:
            component.evidence.append("CPE mapping " + rule["id"] + ": " + ", ".join(rule["references"]))
