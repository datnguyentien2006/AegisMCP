
import pathlib, sys
text = pathlib.Path("artifacts/_l1_recon_dump.txt").read_text(encoding="utf-8")
parts = text.split("\n"+"="*80+"\n")
needle = sys.argv[1]
for p in parts:
    if p.startswith(needle) or (needle in p[:200]):
        # only first matching header exactly-ish
        if needle in p.splitlines()[0] if p.splitlines() else False:
            print("="*80)
            print(p)
            print()
