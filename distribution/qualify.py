"""Local qualification requires all independently verified private prerequisites."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_release
import drill


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("expected verified private input directory")
    packages = drill.sites.inputs(Path(sys.argv[1]).resolve(strict=True))
    qualify_release.accept(drill.prepare(), packages)
    print("Verified all eleven package scenarios and removal", flush=True)
