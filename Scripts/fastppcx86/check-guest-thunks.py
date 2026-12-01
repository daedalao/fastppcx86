#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Verify x86_64 and i686 guest thunk .so artifacts.

Checks:
1. No `fexfn_pack_*` internal symbols leak into the dynamic symbol table.
2. In every 64-bit guest thunk library, every `CallHostFunction` instantiation:
   - contains no `%fs:0x28` stack-canary load (`__stack_chk_fail`), and
   - reads/saves `%r11` (the host target pointer passed by LinkAddressToFunction)
     before any instruction writes `%r11` / `%r11d` / `%r11w` / `%r11b` or executes `callq`.
"""

import glob
import os
import re
import subprocess
import sys


R11_REG_RE = re.compile(r"%r11(?:[dwb])?\b")


def check_leaked_exports(so_path):
    out = subprocess.check_output(
        ["llvm-nm", "-D", "--defined-only", so_path], text=True
    )
    leaked = [ln for ln in out.splitlines() if "fexfn_pack_" in ln]
    return leaked


def check_r11_preservation_64(so_path):
    nm_out = subprocess.check_output(["llvm-nm", so_path], text=True)
    callers = []
    for ln in nm_out.splitlines():
        parts = ln.split()
        if len(parts) == 3 and "CallHostFunction" in parts[2]:
            callers.append(parts[2])
    if not callers:
        return [], 0

    dis = subprocess.check_output(
        ["llvm-objdump", "-d", *(f"--disassemble-symbols={s}" for s in callers), so_path],
        text=True,
    )

    bad = []
    cur_sym = None
    saved_r11 = False
    for line in dis.splitlines():
        hdr = re.match(r"^[0-9a-f]+\s+<([^>]+)>:$", line.strip())
        if hdr:
            cur_sym = hdr.group(1)
            saved_r11 = False
            continue
        if cur_sym is None or "\t" not in line:
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        ins = parts[2].strip()
        if not ins:
            continue
        if "%fs:0x28" in ins or "__stack_chk_fail" in ins:
            bad.append(f"{os.path.basename(so_path)}:{cur_sym}: stack protector present ({ins})")
            cur_sym = None
            continue
        if not saved_r11:
            toks = ins.split(None, 1)
            mnem = toks[0]
            ops = toks[1] if len(toks) > 1 else ""
            if mnem.startswith("call") or mnem.startswith("jmp"):
                bad.append(f"{os.path.basename(so_path)}:{cur_sym}: {mnem} before saving %r11 ({ins})")
                cur_sym = None
                continue
            if R11_REG_RE.search(ops):
                # AT&T syntax: source first, destination last.
                operands = [o.strip() for o in ops.split(",")]
                if len(operands) >= 2 and R11_REG_RE.fullmatch(operands[0]) and not R11_REG_RE.search(operands[-1]):
                    saved_r11 = True
                else:
                    bad.append(f"{os.path.basename(so_path)}:{cur_sym}: %r11 clobbered before save ({ins})")
                    cur_sym = None
    return bad, len(callers)


def main():
    if len(sys.argv) < 2:
        print("usage: check-guest-thunks.py <dir64> [<dir32>]", file=sys.stderr)
        return 2

    dir64 = sys.argv[1]
    dir32 = sys.argv[2] if len(sys.argv) > 2 else None

    so64 = sorted(glob.glob(os.path.join(dir64, "lib*-guest.so")))
    if not so64:
        print(f"error: no lib*-guest.so found in {dir64}", file=sys.stderr)
        return 1

    errors = []
    total_callers = 0
    for p in so64:
        leaked = check_leaked_exports(p)
        if leaked:
            errors.append(f"{os.path.basename(p)}: {len(leaked)} leaked fexfn_pack_* symbols")
        bad, n_callers = check_r11_preservation_64(p)
        total_callers += n_callers
        errors.extend(bad)

    so32 = []
    if dir32:
        so32 = sorted(glob.glob(os.path.join(dir32, "lib*-guest.so")))
        if not so32:
            print(f"error: no lib*-guest.so found in {dir32}", file=sys.stderr)
            return 1
        for p in so32:
            leaked = check_leaked_exports(p)
            if leaked:
                errors.append(f"32-bit {os.path.basename(p)}: {len(leaked)} leaked fexfn_pack_* symbols")

    if errors:
        for e in errors[:25]:
            print(f"FAIL  {e}", file=sys.stderr)
        if len(errors) > 25:
            print(f"... and {len(errors) - 25} more failures", file=sys.stderr)
        return 1

    print(
        f"ok   guest thunks verified: {len(so64)} x86_64 libs ({total_callers} CallHostFunction prologues %r11-clean)"
        + (f", {len(so32)} i686 libs" if so32 else "")
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
