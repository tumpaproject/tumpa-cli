"""Linux mixed-token test. Also requires Git and GnuPG with gpg-connect-agent."""

import os
import struct
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import unquote_to_bytes

from test_piv_agent import OK, TCLI, Reader, agent, run, setup, tlv


def gpg(*args):
    return run(
        "gpg", "--batch", "--pinentry-mode", "loopback", "--passphrase", "", *args
    )


def fields(tag):
    listing = gpg("--with-colons", "--with-keygrip", "--list-keys")
    return [
        row.split(":")[9]
        for row in listing.decode().splitlines()
        if row.startswith(tag + ":")
    ]


def rsa_signature(grip, digest_info):
    # GnuPG holds the simulator's throwaway RSA keys. Tumpa only sees
    # their public certificate and the card's INTERNAL AUTHENTICATE / PSO.
    algorithm = {51: 8, 83: 10}[len(digest_info)]  # SHA-256 or SHA-512
    reply = run(
        "gpg-connect-agent",
        "SIGKEY " + grip,
        f"SETHASH {algorithm} " + digest_info[19:].hex(),
        "PKSIGN",
        "/bye",
    )
    sexp = b"".join(
        unquote_to_bytes(line[2:])
        for line in reply.split(b"\n")
        if line.startswith(b"D ")
    )
    prefix = b"(7:sig-val(3:rsa(1:s"
    assert sexp.startswith(prefix) and sexp.endswith(b")))")
    size, value = sexp[len(prefix) : -3].split(b":", 1)
    assert len(value) == int(size)
    return value.rjust(256, b"\0")


class DualReader(Reader):
    def __init__(self, path):
        signing, auth = fields("fpr")
        self.grips = fields("grp")
        self.fingerprints = bytes.fromhex(signing) + bytes(20) + bytes.fromhex(auth)
        self.openpgp = False
        self.authentications = self.git_signatures = 0
        super().__init__(path, 0x9A, 12345)

    def exchange(self, cmd):
        if len(cmd) == 1:
            return super().exchange(cmd)
        assert self.active
        if cmd[1] == 0xA4:
            self.openpgp = cmd[5:11] == bytes.fromhex("d27600012401")
            self.pin_ref = None
            if self.openpgp:
                self.verified = self.selected = False
                return OK
        if not self.openpgp or cmd[1] == 0xFD:
            return super().exchange(cmd)
        if cmd[1] == 0xCA:
            if cmd[2:4] != b"\x00\x6e":
                return b"\x6a\x88"
            if self.mode == "read-failure":
                return b"\x6f\x00"
            aid = bytes.fromhex("d2760001240103040006") + struct.pack(
                ">IH", self.serial, 0
            )
            history = bytes.fromhex("5f52080073000080059000")
            caps = (
                tlv(0xC0, bytes(10))
                + tlv(0xC4, bytes.fromhex("017f7f7f030003"))
                + tlv(0xC5, self.fingerprints)
                + b"".join(tlv(tag, b"\0\x20") for tag in (0xD6, 0xD7, 0xD8))
            )
            return tlv(0x6E, tlv(0x4F, aid) + history + tlv(0x73, caps)) + OK
        if cmd[1] == 0x20:
            if cmd[5:] != b"wrongpin":  # TUMPA_PASSPHRASE, distinct from PIV
                return b"\x63\xc2"
            self.pin_ref = cmd[3]
            return OK
        if cmd[1] == 0x88:
            assert self.pin_ref == 0x82
            self.authentications += 1
            grip = self.grips[1]
        else:
            assert cmd[1:4] == bytes.fromhex("2a9e9a") and self.pin_ref == 0x81
            self.git_signatures += 1
            grip = self.grips[0]
        return rsa_signature(grip, cmd[5 : 5 + cmd[4]]) + OK


def check_pin_eviction(env, card):
    # Count local PIN prompts, including after a discovery failure loses
    # the public snapshot and the reader subsequently disappears.
    env = env.copy()
    env.pop("TUMPA_PASSPHRASE")
    helper = Path("openpgp-pinentry").resolve()
    helper.write_text(
        """#!/bin/sh
echo OK
while read -r line; do
    case "$line" in
        GETPIN) echo prompt >> pgp-prompts; echo 'D wrongpin' ;;
        BYE) exit ;;
    esac
    echo OK
done
"""
    )
    helper.chmod(0o700)
    env["PINENTRY_PROGRAM"] = str(helper)
    with agent(env, "ssh-agent"):
        run("ssh-add", "-T", "login.pub", "login.pub")
        prompts = Path("pgp-prompts")
        assert prompts.read_text().splitlines() == ["prompt"]
        card.mode = "read-failure"
        run("ssh-add", "-L", success=False)
        card.mode = ""
        card.path.rename("absent")
        run("ssh-add", "-L", success=False)
        Path("absent").rename(card.path)
        run("ssh-add", "-T", "login.pub")
        assert prompts.read_text().splitlines() == ["prompt", "prompt"]


def check_slot_changes(env, card):
    full = card.fingerprints
    empty = full[:40] + bytes(20)
    card.fingerprints = empty
    with agent(env, "ssh-agent", "--piv-key", "9a=" + card.fingerprint()):
        assert b"ssh-rsa" not in run("ssh-add", "-L")
        card.fingerprints = full
        assert b"ssh-rsa" in run("ssh-add", "-L")
        card.fingerprints = empty
        assert b"ssh-rsa" not in run("ssh-add", "-L")

        # A signing miss must also refresh the slot during a PIV session.
        run("ssh-add", "-T", "piv.pub")
        card.fingerprints = full
        run("ssh-add", "-T", "login.pub", "piv.pub")
        card.fingerprints = empty
        run("ssh-add", "-T", "login.pub", success=False)
        assert b"ssh-rsa" not in run("ssh-add", "-L")
        card.fingerprints = full
        run("ssh-add", "-T", "login.pub")
        # A reset ends the PIN ONCE session. The next listing must read
        # the OpenPGP slot even if the PIV identity and reader did not change.
        run("ssh-add", "-T", "piv.pub")
        card.fingerprints = empty
        card.mode = "reset"
        assert b"ssh-rsa" not in run("ssh-add", "-L")
        card.fingerprints = full


def exercise(home):
    for key in list(os.environ):
        if key.startswith("GIT_"):
            del os.environ[key]
    os.environ.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    env = setup(home)
    gpg(
        "--quick-generate-key",
        "Tester <test@example.invalid>",
        "rsa2048",
        "sign,cert",
        "1d",
    )
    fp = fields("fpr")[0]
    gpg("--quick-add-key", fp, "rsa2048", "auth", "1d")
    Path("login.pub").write_bytes(gpg("--export-ssh-key", fp))
    Path("public.pgp").write_bytes(gpg("--export", fp))
    run("git", "init", "-q")
    run("git", "config", "user.name", "Tester")
    run("git", "config", "user.email", "test@example.invalid")
    run("git", "config", "gpg.program", TCLI.with_name("tclig"))
    tree = subprocess.check_output(["git", "mktree"], input=b"").strip()
    with DualReader(home / "A") as card:
        Path("pin").write_text("816234\n")
        Path("piv.pub").write_bytes(card.public() + b"\n")
        with agent(env, "agent", "--ssh", "--piv-key", "9a=" + card.fingerprint()):
            identities = run("ssh-add", "-L")
            assert b"ssh-rsa" not in identities and card.public() in identities
            run("ssh-add", "-T", "piv.pub")
            run(TCLI, "import", "public.pgp", env=env)
            identities = run("ssh-add", "-L")
            assert b"ssh-rsa" in identities and card.public() in identities
            run("ssh-add", "-T", "piv.pub")
            assert (card.verifies, card.signatures) == (1, 2)

            # A direct signing request can arrive before the next listing.
            run(TCLI, "delete", "--force", fp, env=env)
            assert b"ssh-rsa" not in run("ssh-add", "-L")
            run(TCLI, "import", "public.pgp", env=env)
            run("ssh-add", "-T", "login.pub", "piv.pub", "piv.pub")
            assert (card.authentications, card.verifies, card.signatures) == (1, 2, 4)
            commit = run("git", "commit-tree", "-S" + fp, tree, "-m", "test", env=env)
            run("git", "-c", "gpg.program=gpg", "verify-commit", commit.strip())
            assert card.git_signatures == 1
            run("ssh-add", "-T", "piv.pub", "login.pub")
            assert (card.authentications, card.verifies, card.signatures) == (2, 3, 5)
        with agent(env, "ssh-agent", "--piv-key", "9a=" + card.fingerprint()):
            card.mode = "read-failure"
            assert b"ssh-rsa" not in run("ssh-add", "-L")
            card.mode = ""
            run("ssh-add", "-T", "login.pub")
        check_slot_changes(env, card)
        check_pin_eviction(env, card)
        card.shutdown()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["GNUPGHOME"] = tmp
        try:
            exercise(Path(tmp))
        finally:
            run("gpgconf", "--kill", "gpg-agent")
    print("OpenPGP login, PIV, Git signing and SSH reuse on one token: OK")
