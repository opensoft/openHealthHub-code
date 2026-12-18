"""Launch a five-minute, loopback-only manual check from an approved WSL selection."""
from hashlib import sha256
import json
from pathlib import Path
import re
import select
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from persistent.qualification import require, token

NODE = Path("/mnt/c/Program Files/nodejs/node.exe")
NODE_HASH = "f13ac3ca23248dc389507e8fe38c34489ab7edb3e6d6700eb6da6a0b7e128eaf"
SCRIPT = Path(__file__).with_name("comet_contact.cjs")
SCRIPT_HASH = "fb0d5e96018cc202ed0647effc45798b0eecc543af2c622caf79102ae2ce0edd"


def program(scope):
    require(token(scope) and sha256(NODE.read_bytes()).hexdigest() == NODE_HASH)
    script = SCRIPT.read_bytes()
    require(sha256(script).hexdigest() == SCRIPT_HASH)
    return script+b'\nrunDesk("'+scope.encode()+b'")\n'


def local_address(line,scope):
    matched = re.fullmatch(r"Eagle contact (http://127\.0\.0\.1:([1-9][0-9]{3,4})/) "+scope[:12],line)
    require(matched and 1024 <= int(matched.group(2)) <= 65535)
    return matched.group(1)


def checked(exit_status,result):
    expected = dict(contacts=3,overlap=True,attendance=False,grants=0,qualification_seconds=0)
    require(exit_status==0 and type(result) is dict and set(result)==set(expected))
    require(all(type(result[key]) is type(value) and result[key]==value for key,value in expected.items()))
    return True


def receive(stream,timeout):
    require(select.select([stream], [], [], timeout)[0])
    data=stream.readline(257)
    require(0 < len(data) <= 256 and data.endswith(b"\n"))
    return data.decode("ascii").strip()


def run(scope):
    body=program(scope)
    with subprocess.Popen([str(NODE),"--disable-proto=throw","-"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0) as child:
        try:
            with child.stdin as pipe:
                rest=memoryview(body)
                while rest:
                    count=pipe.write(rest)
                    require(count and count>0)
                    rest=rest[count:]
            address=local_address(receive(child.stdout,12),scope)
            print("Local contact",address,scope[:12],flush=True)
            result=json.loads(receive(child.stdout,320))
            require(checked(child.wait(timeout=14),result))
            return result
        finally:
            if child.poll() is None:
                child.terminate()


if __name__=="__main__":
    try:
        import qualify
        heads=qualify.revisions()
        require(len(sys.argv)==1)
        scope=sha256(("\n".join(heads)+SCRIPT_HASH+qualify.uuid4().hex).encode()).hexdigest()
        result=run(scope)
        require(qualify.revisions()==heads)
        print(json.dumps(result,sort_keys=True))
    except Exception:
        raise SystemExit("Profile contact held") from None
