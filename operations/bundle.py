"""Build the approved controller and both signed releases twice without private keys."""
import fcntl
import json
import os
import re
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ASSEMBLY = HERE.parents[1]
sys.path[:0] = [str(HERE), str(HERE.parent/"distribution"), str(HERE.parent/"upgrades")]
import build_release
import intake
import procedures
import sandbox
import seal
from intake import canonical, digest, require

LAUNCHER = "intake.py"
ARCHIVE = "operations.tar"
APPROVAL = "approval.json"
STORAGE = ASSEMBLY/".git/offline/openhealthhub"
PREVIOUS = {
    "base": ("0.12.0", "e484df1a202ad7ab2b8f1acee78af8686518f116",
             "2f0f6ec5669c0fd7fceace1d08de7a689c75f551ef32d69906d61f99eb9394de",
             "d10e437f0360f1ef94f6eed0da2d05ef77616977af1635b32145a4ae5d45b115"),
    "delta": ("0.13.0", "b946b8b5b9eacdf263d016069416a1805511f821",
              "438314fe1a577f0cac69aeb6477fa6221936284a029f9b22e95f12b3d609bda5",
              "f55b6db3c90cf2cd4ef0ab1796f93e5a06663718226d2efe9a5ce948a3e9de15")
}


def encode(source, files):
    result = seal.archive(files | {intake.INDEX: canonical(intake.describe(source, files))})
    require(len(result) <= intake.LIMIT)
    return result


def private(path, maximum):
    return intake.private_bytes(path, maximum)


def predecessor(name):
    version, commit, approved, signer = PREVIOUS[name]
    folder = STORAGE/version/commit
    raw = private(folder/("openhealthhub-"+version+".tar"), intake.LIMIT)
    public = private(folder/"signer.der", 44)
    proof = {"digest": digest(raw), "signer": public.hex(),
             "signature": private(folder/"signature", 128).decode("ascii")}
    intake.signature(raw, proof, {"digest": approved, "signer": signer})
    return {name+".tar": raw, name+".json": canonical(proof)}


def sources(code):
    files = {}
    for name in sorted(intake.MODULES | {intake.GUIDE}):
        path = ASSEMBLY/name
        raw = build_release.read(code, name.removeprefix("code/"))
        require(path.resolve() == path and raw == path.read_bytes())
        files[name] = raw
    for name, pin in zip(intake.CONTRACTS, (seal.INPUTS["upstreams"], seal.CONTRACTS["mapping_pin"]),
                         strict=True):
        files[name] = (ASSEMBLY/name).read_bytes()
        require(digest(files[name]) == pin)
    procedures.parse(files[intake.GUIDE])
    return files


def build(code):
    return encode(code, sources(code) | predecessor("base") | predecessor("delta"))


def release(code):
    launcher = build_release.read(code, "operations/intake.py")
    require(launcher == Path(intake.__file__).read_bytes())
    raw = build(code)
    require(raw == build(code))
    script = build_release.read(code, "distribution/signing.py")
    proof = json.loads(sandbox.private_job("sign", script, digest(raw).encode()))
    approval = intake.authorize(proof)
    meta, _ = intake.opened(raw, proof, approval)
    require(meta["source"] == code and meta["digests"][intake.GUIDE] == procedures.GUIDE)
    record = {"launcher": digest(launcher), "guide": procedures.GUIDE,
              "proof": proof, "approval": approval}
    return {LAUNCHER: launcher, ARCHIVE: raw, APPROVAL: canonical(record)}


def save(root, source, contents):
    require(re.fullmatch("[0-9a-f]{40}", source) and source != "0"*40)
    require(contents.keys() == {APPROVAL, ARCHIVE, LAUNCHER})
    require(root.resolve() == root and root.is_dir())
    version = root/"0.14.0"
    version.mkdir(mode=0o700, exist_ok=True)
    require(version.resolve() == version and version.stat().st_uid == os.getuid()
            and not version.stat().st_mode & 0o077)
    output = version/source
    with tempfile.TemporaryDirectory(dir=version) as stage:
        prepare(Path(stage), contents)
        directory = os.open(version, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            if os.path.lexists(output):
                raise FileExistsError("candidate exists")
            os.rename(stage, output)
        finally:
            os.close(directory)
    return output


def prepare(output, contents):
    for filename, data in contents.items():
        with os.fdopen(os.open(output/filename, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
                       "wb") as artifact:
            artifact.write(data)
        require(private(output/filename, intake.LIMIT) == data)


if __name__ == "__main__":
    os.umask(0o077)
    source = build_release.revision()
    contents = release(source)
    save(STORAGE, source, contents)
    print(source, digest(contents[ARCHIVE]), digest(contents[LAUNCHER]),
          digest(contents[APPROVAL]))
