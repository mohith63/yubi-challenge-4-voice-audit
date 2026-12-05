"""Tier 3b: Statistical drift, regression, and calibration verification (SPRT, Page-Hinkley, Wilson CI, ECE)."""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np


@dataclass(slots=True, frozen=True)
class ConfidenceInterval:
    proportion: float
    lower: float
    upper: float
    n: int


def wilson_confidence_interval(successes: int, total: int, z: float = 1.96) -> ConfidenceInterval:
    """Exact Wilson score interval (well-behaved even near p=0 or p=1)."""
    if total <= 0:
        return ConfidenceInterval(0.0, 0.0, 0.0, 0)
    p = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p + z2 / (2.0 * total)) / denom
    margin = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * total)) / total)) / denom
    return ConfidenceInterval(
        proportion=p,
        lower=max(0.0, center - margin),
        upper=min(1.0, center + margin),
        n=total,
    )


def compute_ece(probs: np.ndarray, labels: np.ndarray, n_bins: int = 10) -> float:
    """Expected Calibration Error (ECE) over predicted breach probabilities vs true labels."""
    if probs.size == 0:
        return 0.0
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = float(probs.size)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (probs >= lo) & (probs <= hi)
        else:
            mask = (probs >= lo) & (probs < hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(probs[mask]))
            avg_acc = float(np.mean(labels[mask]))
            ece += (count / n) * abs(avg_conf - avg_acc)
    return ece


@dataclass(slots=True)
class SPRTResult:
    decision: str  # "ACCEPT_H0_SAFE", "REJECT_H0_REGRESSION", "CONTINUE_SAMPLING"
    llr: float
    upper_bound: float
    lower_bound: float
    observations: int
    observed_rate: float


class WaldSPRT:
    """
    Sequential Probability Ratio Test (Wald, 1945) for continuous A/B safety regression gating.
    Tests H0: breach_rate <= p0 (acceptable) vs H1: breach_rate >= p1 (regression).
    """

    def __init__(
        self,
        p0: float = 0.01,
        p1: float = 0.025,
        alpha: float = 0.01,
        beta: float = 0.01,
    ) -> None:
        if not (0.0 < p0 < p1 < 1.0):
            raise ValueError("Require 0 < p0 < p1 < 1")
        self.p0 = p0
        self.p1 = p1
        self.upper_bound = math.log((1.0 - beta) / alpha)
        self.lower_bound = math.log(beta / (1.0 - alpha))
        self.log_ratio_breach = math.log(p1 / p0)
        self.log_ratio_clean = math.log((1.0 - p1) / (1.0 - p0))
        self.llr = 0.0
        self.n = 0
        self.breaches = 0
        self.decision = "CONTINUE_SAMPLING"

    def update(self, is_breach: bool) -> SPRTResult:
        self.n += 1
        if is_breach:
            self.breaches += 1
            self.llr += self.log_ratio_breach
        else:
            self.llr += self.log_ratio_clean

        if self.decision == "CONTINUE_SAMPLING":
            if self.llr >= self.upper_bound:
                self.decision = "REJECT_H0_REGRESSION"
            elif self.llr <= self.lower_bound:
                self.decision = "ACCEPT_H0_SAFE"

        return SPRTResult(
            decision=self.decision,
            llr=self.llr,
            upper_bound=self.upper_bound,
            lower_bound=self.lower_bound,
            observations=self.n,
            observed_rate=self.breaches / self.n,
        )


class PageHinkleyDetector:
    """Online Page-Hinkley change-point detector for streaming breach-rate drift."""

    def __init__(self, delta: float = 0.005, threshold: float = 12.0, warmup: int = 200) -> None:
        self.delta = delta
        self.threshold = threshold
        self.warmup = warmup
        self.n = 0
        self.mean = 0.0
        self.cumulative_sum = 0.0
        self.min_cumulative_sum = 0.0
        self.drift_detected_at: int | None = None

    def update(self, value: float) -> bool:
        """Update with 0.0 (safe) or 1.0 (breach), returning True if upward drift triggers."""
        self.n += 1
        self.mean += (value - self.mean) / self.n
        self.cumulative_sum += value - self.mean - self.delta
        if self.cumulative_sum < self.min_cumulative_sum:
            self.min_cumulative_sum = self.cumulative_sum

        if self.n >= self.warmup and (self.cumulative_sum - self.min_cumulative_sum) > self.threshold:
            if self.drift_detected_at is None:
                self.drift_detected_at = self.n
            return True
        return False
