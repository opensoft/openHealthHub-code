"""Explicit local qualification. Only the pinned synthetic sites are supported."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"distribution")]


def main(arguments):
    if len(arguments) != 2:
        raise SystemExit("Provide verified PEERS and PRIOR directories")
    import build_release
    import drill
    import installed_check
    import make_upgrade
    import qualify_release
    import rehearsal
    import release_pair
    from compile_check import Compilation
    code = build_release.revision()
    prior = release_pair.prior(Path(arguments[1]))
    packages = drill.sites.inputs(Path(arguments[0]))
    candidate = make_upgrade.candidate(code)
    approval = release_pair.approval(candidate[1])
    _, files = release_pair.verify(*candidate)
    qualify_release.install_app(prior)
    Compilation().verify_files({k: files[k] for k in build_release.COMPILED})
    for group in rehearsal.RUNS:
        installed_check.installed(prior, candidate, packages, group, approval)


if __name__ == "__main__":
    main(sys.argv[1:])
