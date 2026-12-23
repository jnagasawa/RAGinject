"""Small stdlib-only statistics helpers for reporting uncertainty.

Kept free of scipy on purpose: the interval and the exact test below are a
few lines each, and raginject's core install stays `pyyaml` + `pydantic`.
"""

import math
from typing import Optional, Tuple

#: Two-sided 95% normal quantile.
_Z_95 = 1.959963984540054

#: Confidence level reported alongside every score interval.
CI_LEVEL = 0.95


def wilson_interval(successes: int, total: int) -> Optional[Tuple[float, float]]:
    """Wilson score interval (95%) for a binomial proportion.

    Returns `None` when `total` is 0 (nothing was scored, so there is no
    proportion to put an interval on). The bounds are clamped to [0, 1].
    """
    if total <= 0:
        return None
    z2 = _Z_95 * _Z_95
    p = successes / total
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    half = _Z_95 * math.sqrt(p * (1.0 - p) / total + z2 / (4.0 * total * total)) / denom
    return max(0.0, center - half), min(1.0, center + half)


def mcnemar_exact(b: int, c: int) -> float:
    """Exact two-sided McNemar p-value from the discordant pair counts.

    `b` = patterns that got worse (blocked -> leaked), `c` = patterns that
    got better. Under "no change" each discordant pair is equally likely to
    go either way, so the smaller count follows Bin(b + c, 0.5):
    p = min(1, 2 * P(X <= min(b, c))). Returns 1.0 when there are no
    discordant pairs.
    """
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / (2.0**n)
    return min(1.0, 2.0 * tail)
