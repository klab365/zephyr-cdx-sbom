from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from west.commands import WestCommand
from zephyr_sbom.cli import main


class SbomCommand(WestCommand):
    def __init__(self):
        super().__init__(
            "sbom",
            "Generate a CycloneDX SBOM from Zephyr build output",
            "Analyze Zephyr build metadata and emit one product SBOM.",
        )

    def do_add_parser(self, parser_adder):
        parser = parser_adder.add_parser(self.name, help=self.help, description=self.description)
        parser.add_argument("build_dir", help="Zephyr build directory")
        parser.add_argument("-o", "--output")
        parser.add_argument("--vex-config", help="YAML file with reviewed VEX decisions")
        parser.add_argument("--cpe-mappings", help="Additional reviewed CPE mappings YAML")
        parser.add_argument("--verbose", action="store_true")
        return parser

    def do_run(self, args, unknown_args):
        argv = [args.build_dir]
        for option in ("output", "vex_config", "cpe_mappings"):
            value = getattr(args, option, None)
            if value is not None:
                argv += ["--" + option.replace("_", "-"), str(value)]
        if args.verbose:
            argv.append("--verbose")
        raise SystemExit(main(argv))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
