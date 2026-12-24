# PATH-T080 docs: Trim the PATH entries over the word limit

Task detail for **PATH-T080** in [TODO.md](../../TODO.md), which keeps the ID,
title and checkbox. What a trim keeps and shows first is in
[Length and shape](../decisions.md#length-and-shape).

## What a trial on PATH-013 found

At `751f223f` PATH-013 made 109 claims in 2,493 words: a case shows 41, a Rust
test alone 25, nothing 13 ([path-t079.md](path-t079.md)); another entry holds
15, and 15 are reference readings or history. Its rule, decider and reasons fit
in 249 words. The trial took the reference readings as the entry gives them;
the trim reads each one it keeps at its source, unless PATH-T055 has.
