"""Score the checks on practice machines (hardened /etc + random mistakes + harmless twists).
Seeds 1-100 were used while writing the checks; 1001-1500 are held out."""
import json
import random
import sys
import tempfile
from collections import Counter

from . import checks, simulate


def run(seeds):
    hit, total, false_fail, clean_fail = Counter(), Counter(), Counter(), 0
    for s in seeds:
        rng = random.Random(s)
        with tempfile.TemporaryDirectory() as root:
            simulate.build(root, rng)
            names = rng.sample(sorted(simulate.MISTAKES), rng.randint(0, 4))
            expect = set()
            for n in names:
                fn, ids = simulate.MISTAKES[n]
                fn(root, rng)
                expect |= ids
            for h in rng.sample(sorted(simulate.HARMLESS), rng.randint(1, 5)):
                simulate.HARMLESS[h](root, rng)
            res = checks.run_all(root, use_live=False)
        failed = {r.id for r in res if r.status == "fail"}
        for n in names:
            total[n] += 1
            hit[n] += simulate.MISTAKES[n][1] <= failed
        extra = failed - expect
        false_fail.update(extra)
        clean_fail += bool(extra)
    return {"machines": len(seeds), "mistakes_found": f"{sum(hit.values())}/{sum(total.values())}",
            "missed": {n: f"{hit[n]}/{total[n]}" for n in total if hit[n] < total[n]},
            "machines_with_a_false_fail": clean_fail, "false_fails": dict(false_fail)}


if __name__ == "__main__":
    print(json.dumps(run(range(1, 101) if (sys.argv[1:] or ["dev"])[0] == "dev" else range(1001, 1501)), indent=1))
