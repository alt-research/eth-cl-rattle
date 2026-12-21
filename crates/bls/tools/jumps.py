#!/usr/bin/env python3
"""Lists the conditional jumps in all code that a function can reach, as `objdump` shows it.

    crates/bls/tools/jumps.py PROGRAM 'impl-SecretKey::sign$' bls::

The second argument finds the function (as a regular expression), and the third says which
ones to list. Jumps back are those of loops. Each jump forward in what `mul_secret` calls has
to be looked at, since none may depend on the key. In a program that Rattle built, each function
has one more, with `jl` right at its start, which looks whether the stack is full.
"""

import re
import subprocess
import sys


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    program, start, shown = sys.argv[1:]
    text = subprocess.run(["objdump", "-d", "--no-show-raw-insn", program], capture_output=True, text=True, check=True)
    code, names, name = {}, {}, None
    for line in text.stdout.splitlines():
        if found := re.match(r"^([0-9a-f]+) <(.*)>:$", line):
            name = found[2]
            code[name] = []
            names[int(found[1], 16)] = name
        elif name and (found := re.match(r"^\s*([0-9a-f]+):\s+(\S+)\s*([0-9a-f]*)(.*)", line)):
            code[name].append((int(found[1], 16), found[2], found[3], found[4]))
    todo = [name for name in code if re.search(start, name)]
    seen = set(todo)
    while todo:
        for _, action, place, _ in code[todo.pop()]:
            if action.startswith(("call", "jmp")) and place:
                called = names.get(int(place, 16))
                if called and called not in seen:
                    seen.add(called)
                    todo.append(called)
    for name in sorted(name for name in seen if shown in name):
        jumps = [one for one in code[name] if one[1].startswith("j") and one[1] != "jmp" and one[2]]
        forward = ["%s at %x" % (one[1], one[0]) for one in jumps if int(one[2], 16) > one[0]]
        print("%s: %d instructions, %d jumps back, forward: %s"
              % (name, len(code[name]), len(jumps) - len(forward), ", ".join(forward) or "none"))


if __name__ == "__main__":
    main()
