"""Fail when an FHE parameter set drops below 128-bit security.

Usage: PYTHONPATH=<lattice-estimator> sage -python check-lattice-security.py <params file>

The params file comes from `cargo run -p cofhe-keys --example export_lwe_params`.
Any error is a failure: an estimator exception ends the script with a traceback.
"""

import math
import runpy
import sys
from concurrent.futures import ProcessPoolExecutor
from itertools import product

from estimator import LWE, ND, RC

FAIL_BELOW_BITS = 128
WARN_BELOW_BITS = 132
EXPECTED_TAGS = ["small_lwe", "glwe", "compact_pke"]
ATTACKS = {"primal_usvp": LWE.primal_usvp, "dual_hybrid": LWE.dual_hybrid}


def attack_bits(name, params):
    bits = math.log2(ATTACKS[name](params, red_cost_model=RC.MATZOV)["rop"])
    if not math.isfinite(bits):
        raise ValueError(f"{params.tag}: {name} gave no finite cost")
    return bits


def main(path):
    all_params = runpy.run_path(path, init_globals={"LWE": LWE, "ND": ND})["all_params"]
    tags = [params.tag for params in all_params]
    if tags != EXPECTED_TAGS:
        sys.exit(f"FAIL: expected parameter sets {EXPECTED_TAGS}, got {tags}")

    # A worker that raises or dies makes `list` raise here, which fails the check.
    with ProcessPoolExecutor() as pool:
        all_bits = list(pool.map(attack_bits, *zip(*product(ATTACKS, all_params))))

    failed = False
    for index, params in enumerate(all_params):
        costs = dict(zip(ATTACKS, all_bits[index :: len(all_params)]))
        bits = min(costs.values())
        verdict = "FAIL" if bits < FAIL_BELOW_BITS else "WARN" if bits < WARN_BELOW_BITS else "OK"
        failed |= verdict == "FAIL"
        detail = ", ".join(f"{name} {cost:.2f}" for name, cost in costs.items())
        line = f"{verdict} {params.tag}: {bits:.2f} bits ({detail}; n={params.n}, Xe={params.Xe})"
        print(line, flush=True)
        if verdict != "OK":
            print(f"::{'error' if verdict == 'FAIL' else 'warning'}::{line}", flush=True)

    if failed:
        sys.exit(f"FAIL: at least one parameter set is under {FAIL_BELOW_BITS} bits")


if __name__ == "__main__":
    main(sys.argv[1])
