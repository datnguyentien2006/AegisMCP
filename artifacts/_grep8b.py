import pathlib
for name in ("README.md", "paper/aegismcp_paper.tex", "paper/aegismcp_paper.md", "docs/SPECIFICATION.md"):
    text = pathlib.Path(name).read_text(encoding="utf-8")
    for needle in ("1135", "unforgeable"):
        start = 0
        while True:
            i = text.find(needle, start)
            if i < 0:
                break
            line_no = text[:i].count("\n") + 1
            print(name, line_no, needle, ":", repr(text[max(0, i-70): i+80]))
            start = i + len(needle)
    if "aegismcp_paper" in name:
        for i, line in enumerate(text.splitlines(), 1):
            if "1296307" in line or ("---" in line and 415 <= i <= 435):
                print(name, i, "TOKENCELL:", line.strip()[:200])
            if "420" <= str(i) <= "435" and "token" in line.lower():
                print(name, i, "TOKLINE:", line.strip()[:200])
