import re
hdr = open(r"tools\schubfach\schubfach_pow10_table.hpp").read()
pairs = [(int(a,16), int(b,16)) for a,b in re.findall(r"\{0x([0-9a-f]{16})ULL, 0x([0-9a-f]{16})ULL\}", hdr)]
print("parsed", len(pairs))
with open(r"tools\schubfach\schubfach_table.py", "w") as f:
    f.write("TABLE = [\n")
    for g1,g0 in pairs:
        f.write(f"    (0x{g1:016x}, 0x{g0:016x}),\n")
    f.write("]\n")
