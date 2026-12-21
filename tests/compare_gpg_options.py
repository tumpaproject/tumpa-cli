"""Compare advertised GnuPG option names with the tclig parser, including hidden flags."""

import argparse
import os
import re
import subprocess
import textwrap


def output(program, *args):
    return subprocess.check_output(
        [program, *args], text=True, env={**os.environ, "LC_ALL": "C"}
    )


def tclig_options(program):
    # Clap's Bash completion includes the compatibility flags omitted by --help.
    script = output(program, "--completions", "bash")
    match = re.search(r'^\s*opts="(-[^"]+)"$', script, re.MULTILINE)
    if not match or "--status-fd" not in match[1].split():
        raise SystemExit(f"Could not read the full option list from {program}")
    return set(match[1].split())


def gpg_options(program):
    advertised = set(output(program, "--dump-options").splitlines())
    options = set()
    for row in output(program, "--dump-option-table").splitlines():
        name, code, flags, _ = row.split(":", 3)
        # GnuPG includes help section headings in --dump-options (ARGPARSE_OPT_HEADER).
        if int(flags) & 512 or "--" + name not in advertised:
            continue
        options.add("--" + name)
        if 33 <= int(code) <= 126:
            options.add("-" + chr(int(code)))
    # Short-only switches such as -z appear in --help but not the option table.
    options.update(re.findall(r"^ +(-\w)\b", output(program, "--help"), re.MULTILINE))
    return options


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tclig", help="path to the tclig binary to check")
    parser.add_argument("gpg", nargs="+", help="paths to genuine GnuPG binaries")
    args = parser.parse_args()
    accepted = tclig_options(args.tclig)
    print(
        output(args.tclig, "--version").strip(), "(names only, including ignored flags)"
    )
    seen = {}
    for program in args.gpg:
        version = output(program, "--version").splitlines()[0]
        if "(GnuPG)" not in version:
            raise SystemExit(f"{program} is not GnuPG: {version}")
        print(f"\n{program}: {version}")
        options = frozenset(gpg_options(program))
        if options in seen:
            print(f"Same option names as {seen[options]}")
            continue
        seen[options] = program
        long_names = {name for name in options if name.startswith("--")}
        for label, names in [("long", long_names), ("short", options - long_names)]:
            missing = names - accepted
            print(f"Missing {len(missing)} of {len(names)} {label} names:")
            print(textwrap.fill(" ".join(sorted(missing)), break_on_hyphens=False))


if __name__ == "__main__":
    main()
