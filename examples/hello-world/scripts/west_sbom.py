"""West extension shim for running this repository's SBOM command in-place."""
from pathlib import Path
import sys

# This example is a West self-project below examples/; the module's source
# package stays at the repository root so contributors edit one working tree.
_repository_root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(_repository_root / "scripts"))

from west_sbom import SbomCommand  # noqa: E402,F401
