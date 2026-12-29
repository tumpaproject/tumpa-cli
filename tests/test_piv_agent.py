"""Linux integration test: cargo build, then python3 tests/test_piv_agent.py.

Requires OpenSSH, a C compiler, libpcsclite headers and python3-cryptography.
The child processes see only two simulated PC/SC readers and disposable keys.
"""

import base64
import contextlib
import datetime
import gzip
import hashlib
import os
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

HERE = Path(__file__).resolve().parent
TCLI = HERE.parent / "target/debug/tcli"
OK = b"\x90\x00"
MISSING = b"\x6a\x82"


def tlv(tag, data):
    n = len(data)
    length = bytes([n]) if n < 128 else b"\x82" + struct.pack(">H", n)
    return bytes([tag]) + length + data


def certificate(key):
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "PIV test")])
    now = datetime.datetime.now(datetime.UTC)
    der = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .public_key(key.public_key())
        .sign(key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    return tlv(0x53, tlv(0x70, gzip.compress(der)) + tlv(0x71, b"\x01"))


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        while cmd := self.request.recv(1024):
            reply = self.server.exchange(cmd)
            if reply is None:
                return
            self.request.sendall(reply)


class Reader(socketserver.ThreadingUnixStreamServer):
    socket_type = socket.SOCK_SEQPACKET
    daemon_threads = True

    def __init__(self, path, slot, serial):
        super().__init__(str(path), Handler)
        self.path = path
        self.slot = slot
        self.serial = serial
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.cert = None
        self.metadata = True
        self.mode = ""
        self.origin = 1
        self.policies = b"\x02\x02"
        self.verified = self.selected = self.active = False
        self.piv_selections = 0
        self.pin_checks = self.verifies = self.signatures = 0
        self.started = threading.Event()
        self.touch = threading.Event()
        self.touch.set()
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def exchange(self, cmd):
        if cmd == b"[":
            assert not self.active
            if self.mode == "reset":
                self.verified = self.selected = False
                self.mode = ""
                return b"R"
            self.active = True
            return b"."
        if cmd == b"R":
            return b"."
        assert self.active
        if cmd == b"]":
            self.active = False
            return b"."
        if cmd[1] == 0xA4:
            self.verified = False
            self.selected = cmd[5:10] == bytes.fromhex("a000000308")
            self.piv_selections += self.selected
            return OK if self.selected else MISSING
        if cmd[1] == 0xFD:
            return b"\x05\x07\x01" + OK if self.selected else b"\x6d\x00"
        assert self.selected
        if cmd[1] == 0xF8:
            return struct.pack(">I", self.serial) + OK
        if cmd[1] == 0xF7:
            if not self.metadata:
                return b"\x6d\x00"
            if cmd[3] != self.slot:
                return b"\x6a\x88"
            if self.mode == "rsa":
                return tlv(1, b"\x07") + OK
            point = self.key.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
            if self.mode == "invalid":
                point = bytes(len(point))
            return (
                tlv(1, b"\x11")
                + tlv(2, self.policies)
                + tlv(3, bytes([self.origin]))
                + tlv(4, tlv(0x86, point))
                + OK
            )
        if cmd[1] == 0xCB:
            tags = {0x9A: b"\x5f\xc1\x05", 0x9E: b"\x5f\xc1\x01"}
            if self.cert is None or cmd[7:10] != tags.get(self.slot):
                return MISSING
            self.remaining = self.cert[190:]
            return self.cert[:190] + (b"\x61\x00" if self.remaining else OK)
        if cmd[1] == 0xC0:
            return self.remaining + OK
        if cmd[:4] == bytes.fromhex("00200080"):
            if len(cmd) == 4:
                self.pin_checks += 1
                if self.mode == "blocked":
                    return b"\x69\x83"
                return OK if self.verified else b"\x63\xc3"
            self.verifies += 1
            self.verified = cmd[4:] == b"\x08" + b"816234\xff\xff"
            return OK if self.verified else b"\x63\xc2"
        assert cmd[:4] == bytes([0, 0x87, 0x11, self.slot])
        assert cmd[4:11] == bytes.fromhex("267c2482008120")
        self.signatures += 1
        if not self.verified and self.policies[0] != 1:
            return b"\x69\x82"
        self.started.set()
        assert self.touch.wait(10)
        if self.mode == "removed":
            self.active = False
            return None
        if self.mode == "timeout":
            return b"\x69\x82"
        key = (
            self.key
            if self.mode != "wrong-key"
            else ec.generate_private_key(ec.SECP256R1())
        )
        sig = key.sign(cmd[11:43], ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        if self.mode == "malformed":
            sig = sig[:-1]
        return tlv(0x7C, tlv(0x82, sig)) + OK

    def public(self):
        return self.key.public_key().public_bytes(
            serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH
        )

    def fingerprint(self):
        digest = hashlib.sha256(base64.b64decode(self.public().split()[1])).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def run(*cmd, env=None, success=True):
    p = subprocess.run(cmd, env=env, check=False, capture_output=True, timeout=5)
    assert (p.returncode == 0) == success, (cmd, p.stdout, p.stderr)
    return p.stdout if success else p.stderr


@contextlib.contextmanager
def agent(env, *args):
    sock = Path(os.environ["SSH_AUTH_SOCK"])
    with (
        tempfile.TemporaryFile() as logs,
        subprocess.Popen(
            [TCLI, *args, "-H", f"unix://{sock}"], env=env, stderr=logs
        ) as process,
    ):
        try:
            deadline = time.monotonic() + 5
            while not sock.is_socket():
                assert process.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)
            yield
        finally:
            process.terminate()
            process.wait(timeout=5)
            logs.seek(0)
            log = logs.read()
            sock.unlink(missing_ok=True)
            assert b"816234" not in log and b"wrongpin" not in log
            if process.returncode != -15:
                raise RuntimeError(log)


def reject(public, flags=0):
    def string(data):
        return struct.pack(">I", len(data)) + data

    blob = base64.b64decode(public.split()[1])
    request = b"\x0d" + string(blob) + string(b"challenge") + struct.pack(">I", flags)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(os.environ["SSH_AUTH_SOCK"])
        sock.sendall(string(request))
        assert sock.recv(5, socket.MSG_WAITALL) == string(b"\x05")


def setup(home):
    os.chdir(home)
    os.environ.update(HOME=str(home), SSH_AUTH_SOCK=str(home / "agent"))
    run(
        "cc",
        "-shared",
        "-fPIC",
        "-I/usr/include/PCSC",
        HERE / "piv_pcsc.c",
        "-o",
        "pcsc.so",
    )
    Path("pinentry").write_text(
        """#!/bin/sh
echo OK
while read -r line; do
    case "$line" in
        'SETDESC '*) desc=$line ;;
        'SETPROMPT PIV PIN') prompt=1 ;;
        GETPIN)
            test "$prompt" = 1 || exit 1
            echo "$desc" >> prompts
            read -r pin < pin
            if test "$pin" = cancel; then
                echo 'D 816234'
                echo 'ERR 99'
                continue
            fi
            echo "D $pin" ;;
        BYE) exit ;;
    esac
    echo OK
done
"""
    )
    Path("pinentry").chmod(0o700)
    env = dict(
        os.environ,
        LD_PRELOAD=str(home / "pcsc.so"),
        PINENTRY_PROGRAM=str(home / "pinentry"),
        TUMPA_PASSPHRASE="wrongpin",
        TUMPA_KEYSTORE=str(home / "keys.db"),
        TUMPA_SSH_DIR=str(home / ".ssh"),
        RUST_LOG="debug",
    )
    env.pop("TUMPA_PIV_KEYS", None)
    Path(".ssh").mkdir()
    return env


def exercise(home):
    env = setup(home)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ".ssh/login")
    a = Reader(home / "A", 0x9A, 10)
    b = Reader(home / "B", 0x82, 20)
    public = a.public()
    selection = "9a=" + a.fingerprint()
    backup = "82=" + b.fingerprint()
    Path("a.pub").write_bytes(public + b"\n")
    Path("b.pub").write_bytes(b.public() + b"\n")
    run("ssh-keygen", "-q", "-s", ".ssh/login", "-I", "test", "-V", "+1h", "a.pub")
    Path("pin").write_text("816234\n")

    def piv(*args, success=True):
        return run(TCLI, "piv", *args, env=env, success=success)

    status = piv("status", "9A")
    assert all(
        v in status
        for v in (a.fingerprint().encode(), b"GENERATED", b"ONCE", b"ALWAYS")
    )
    assert piv("ssh-export", "82").startswith(b.public())
    piv("status", "9B", success=False)
    piv("ssh-export", "9A", "SHA256:bad", success=False)
    for args in (["ssh-agent"], ["agent", "--ssh"]):
        opts = [TCLI, *args, "--piv-key", selection, "-H"]
        run(*opts, "tcp://127.0.0.1:0", env=env, success=False)
        run(*opts, f"unix://{home}/a.pub", env=env, success=False)
        assert Path("a.pub").read_bytes().startswith(public)
    assert b"--ssh" in run(
        TCLI, "agent", "--piv-key", selection, env=env, success=False
    )
    # The credential listener is already bound when the SSH listener starts.
    Path("alias").symlink_to(home / ".tumpa", target_is_directory=True)
    for path in (
        home / ".tumpa/agent.sock",
        ".tumpa/agent.sock",
        home / "alias/agent.sock",
    ):
        error = run(
            TCLI, "agent", "--ssh", "-H", f"unix://{path}", env=env, success=False
        )
        assert b"sockets must be separate" in error
    for a.mode in ("invalid", "rsa"):
        piv("status", "9a", success=False)
    a.mode = ""
    a.cert = certificate(b.key)
    assert b"disagree" in piv("status", "9a", success=False)
    a.metadata = False
    point = a.key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    a.cert = tlv(0x53, bytes.fromhex("8001117f4943") + tlv(0x86, point))
    assert piv("ssh-export", "9a").startswith(public)
    a.cert = certificate(a.key)
    assert piv("status", "9a").count(b"unknown") == 3
    assert piv("ssh-export", "9a", a.fingerprint()).startswith(public)
    selections = a.piv_selections
    with agent(env, "ssh-agent"):
        assert public not in run("ssh-add", "-L")
        assert a.piv_selections == selections
    Path(".ssh/duplicate").write_bytes(
        a.key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
    )
    Path(".ssh/duplicate").chmod(0o600)
    with agent(env, "ssh-agent", "--piv-key", selection, "--piv-key", backup):
        keys = run("ssh-add", "-L")
        assert keys.count(public) == keys.count(b.public()) == 1
        reject(public, 2)
        # Only the plain key was advertised. A certificate for the same
        # key must not prompt for a PIN or trigger a signing operation.
        reject(Path("a-cert.pub").read_bytes())
        assert not Path("prompts").exists() and a.verifies == a.signatures == 0
        run("ssh-add", "-T", "a.pub")
        # Without metadata, the first command asks the token to sign. Only
        # an authorization refusal can lead to a user-approved second try.
        assert (a.signatures, a.verifies) == (2, 1)
        a.metadata = True
        a.cert = None
        run("ssh-add", "-l")
        run("ssh-add", "-T", "a.pub")
        assert (a.verifies, a.signatures) == (1, 3), (a.verifies, a.signatures)
        for mode in ("timeout", "wrong-key", "malformed"):
            a.mode = mode
            reject(public)
        assert a.signatures == 6 and a.verifies == 1
        a.mode = "reset"
        Path("pin").write_text("cancel\n")
        reject(public)
        assert a.verifies == 1
        Path("pin").write_text("wrongpin\n")
        reject(public)
        assert a.verifies == 2
        a.mode = "blocked"
        reject(public)
        assert len(Path("prompts").read_text().splitlines()) == 3
        a.mode = ""
        Path("pin").write_text("816234\n")
        run("ssh-add", "-T", "a.pub")
        # A PIN prompt must not hold a transaction or authorize a replacement.
        a.verified = False
        os.rename("pin", "saved")
        os.mkfifo("pin")
        before = a.verifies
        prompts = Path("prompts")
        size = prompts.stat().st_size
        with (
            ThreadPoolExecutor() as pool,
            os.fdopen(os.open("pin", os.O_RDWR), "w") as pipe,
        ):
            request = pool.submit(reject, public)
            while prompts.stat().st_size == size:
                assert not request.done()
                time.sleep(0.01)
            assert not a.active
            a.serial += 1
            pipe.write("816234\n")
            pipe.flush()
            request.result(timeout=5)
        os.replace("saved", "pin")
        assert a.verifies == before
        reject(public)
        a.serial -= 1
        old = a.key
        a.key = b.key
        reject(public)
        assert public not in run("ssh-add", "-L")
        a.key = old
        assert public in run("ssh-add", "-L")
        a.mode = "removed"
        reject(public)
        a.mode = ""
        run("ssh-add", "-T", "a.pub")
        a.path.rename("absent")
        keys = run("ssh-add", "-L")
        assert public not in keys and b.public() in keys
        reject(public)
        run("ssh-add", "-T", ".ssh/login.pub")
        Path("absent").rename(a.path)
        assert public in run("ssh-add", "-L")
    b.slot = a.slot
    backup = "9A=" + b.fingerprint()
    b.origin = 2
    a.policies = b"\x03\x02"
    b.policies = b"\x01\x01"
    status = piv("status", "9a")
    assert b"IMPORTED" in status and status.count(b"NEVER") == 2
    assert b"multiple" in piv("ssh-export", "9a", success=False)
    assert piv("ssh-export", "9a", b.fingerprint()).startswith(b.public())
    with agent(dict(env, TUMPA_PIV_KEYS=f"{selection},{backup}"), "agent", "--ssh"):
        keys = run("ssh-add", "-L")
        assert keys.count(public) == keys.count(b.public()) == 1
        before = a.verifies
        a.started.clear()
        a.touch.clear()
        with subprocess.Popen(["ssh-add", "-T", "a.pub"]) as first:
            assert a.started.wait(5)
            with subprocess.Popen(["ssh-add", "-T", "a.pub"]) as second:
                try:
                    assert public in run("ssh-add", "-L")
                    run("ssh-add", "-T", "b.pub", ".ssh/login.pub")
                    run(TCLI, "cache", "clear")
                finally:
                    a.touch.set()
                assert first.wait(5) == second.wait(5) == 0
        assert a.verifies == before + 2 and b.verifies == 0
        Path("exclusive").touch()
        assert public not in run("ssh-add", "-L")
        reject(public)
        assert b"busy" in piv("status", "9a", success=False)
    for reader in a, b:
        reader.shutdown()
        reader.server_close()


def certificate_only(home, slot):
    env = setup(home)
    with Reader(home / "A", slot, 30) as card:
        card.metadata = False
        card.cert = certificate(card.key)
        card.policies = b"\x01\x01"
        card.mode = "blocked"
        Path("auth.pub").write_bytes(card.public() + b"\n")
        pin = Path("pin")
        prompts = Path("prompts")
        pin.write_text("cancel\n")
        with agent(env, "ssh-agent", "--piv-key", f"{slot:02X}=" + card.fingerprint()):
            run("ssh-add", "-T", "auth.pub")
            assert card.pin_checks == 0 and not prompts.exists()

            card.mode = "timeout"
            reject(card.public())
            assert card.signatures == 2 and card.verifies == 0
            (description,) = prompts.read_text().splitlines()
            assert "touch may have timed out" in description
            assert "retry this signature once" in description

            card.policies = b"\x02\x01"
            card.mode = "blocked"
            reject(card.public())
            assert len(prompts.read_text().splitlines()) == 1

            card.mode = ""
            pin.write_text("123456\n")
            reject(card.public())
            assert (card.signatures, card.verifies) == (4, 1)
            pin.write_text("816234\n")
            run("ssh-add", "-T", "auth.pub")
            assert (card.signatures, card.verifies) == (6, 2)

            card.mode = "timeout"
            reject(card.public())
            assert (card.signatures, card.verifies) == (7, 2)
            card.verified = False
            reject(card.public())
            assert (card.signatures, card.verifies) == (9, 3)
            assert len(prompts.read_text().splitlines()) == 4
        card.shutdown()


def move_reader(home):
    env = setup(home)
    with Reader(home / "A", 0x9A, 40) as card:
        card.policies = b"\x01\x01"
        Path("key.pub").write_bytes(card.public() + b"\n")
        with agent(env, "ssh-agent", "--piv-key", "9a=" + card.fingerprint()):
            assert card.public() in run("ssh-add", "-L")
            card.path.rename("B")
            # A direct request must find B even without an intervening listing.
            run("ssh-add", "-T", "key.pub")
            assert card.signatures == 1
            Path("B").rename("absent")
            reject(card.public())
            assert card.signatures == 1
        card.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(tmp))
    for slot in (0x9A, 0x9E):
        with tempfile.TemporaryDirectory() as tmp:
            certificate_only(Path(tmp), slot)
    with tempfile.TemporaryDirectory() as tmp:
        move_reader(Path(tmp))
    print("PIV status, export, standalone and combined agents: OK")
