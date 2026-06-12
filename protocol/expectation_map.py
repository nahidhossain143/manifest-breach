"""
Phase 3 — Consistency Protocol: Operation-to-Forensic Expectation Map
======================================================================
Defines the expected forensic behavior for each declared C2PA edit operation.
Used by the verifier to flag steps where the forensic delta contradicts
the declared operation.

Rule format:
    operation_label → {
        "qtable_should_change":    bool | None,   # None = don't care
        "histogram_should_change": bool | None,
        "noise_may_change":        bool | None,
        "tolerance":               dict           # per-signal thresholds
    }
"""

from dataclasses import dataclass, field, asdict
from typing import Optional


# ─── Thresholds ───────────────────────────────────────────────────────────────

# Q-table hash changes → re-encoding occurred
QTABLE_CHANGE_THRESHOLD = True  # any hash change = changed

# Histogram delta L1 per channel: < this = "unchanged"
HISTOGRAM_UNCHANGED_THRESHOLD = 0.005
HISTOGRAM_CHANGED_THRESHOLD   = 0.020

# Noise sigma relative change: < this fraction = "unchanged"
NOISE_UNCHANGED_FRACTION = 0.10   # < 10% change = noise unchanged


@dataclass
class OperationExpectation:
    """Expected forensic behavior for one C2PA operation type."""
    label:                    str
    description:              str
    qtable_should_change:     Optional[bool]   # True=must change, False=must NOT change, None=don't care
    histogram_should_change:  Optional[bool]
    noise_may_change:         Optional[bool]
    qtable_tolerance:         float = 0.0       # not used for hash equality, kept for extensibility
    histogram_threshold:      float = field(default=HISTOGRAM_CHANGED_THRESHOLD)
    confidence:               str   = "high"    # "high" | "medium" | "low"


# ─── Expectation map ──────────────────────────────────────────────────────────

EXPECTATION_MAP: dict[str, OperationExpectation] = {

    "c2pa.opened": OperationExpectation(
        label                   = "c2pa.opened",
        description             = "File opened — no editing expected",
        qtable_should_change    = False,   # Q-tables MUST NOT change
        histogram_should_change = False,   # Histogram MUST NOT change
        noise_may_change        = False,
        confidence              = "high",
    ),

    "c2pa.cropped": OperationExpectation(
        label                   = "c2pa.cropped",
        description             = "Image cropped — spatial content reduced, no re-encode required",
        qtable_should_change    = False,   # Crop alone SHOULD NOT change Q-tables
        histogram_should_change = None,    # May change slightly (different region)
        noise_may_change        = None,
        confidence              = "medium",
    ),

    "c2pa.color_adjustments": OperationExpectation(
        label                   = "c2pa.color_adjustments",
        description             = "Color grading — histogram shifts expected, Q-tables should not change",
        qtable_should_change    = False,   # Q-tables SHOULD NOT change for color edits
        histogram_should_change = True,    # Histogram MUST change (otherwise no edit occurred)
        noise_may_change        = None,
        histogram_threshold     = HISTOGRAM_CHANGED_THRESHOLD,
        confidence              = "high",
    ),

    "c2pa.transcoded": OperationExpectation(
        label                   = "c2pa.transcoded",
        description             = "Re-encoded / exported — Q-tables WILL change",
        qtable_should_change    = True,    # Q-tables MUST change (new encoder run)
        histogram_should_change = None,    # Histogram may or may not change
        noise_may_change        = True,    # Compression noise changes
        confidence              = "high",
    ),

    "c2pa.resized": OperationExpectation(
        label                   = "c2pa.resized",
        description             = "Image resized — involves re-sampling, likely re-encoding",
        qtable_should_change    = True,    # Resize almost always forces re-encode
        histogram_should_change = None,
        noise_may_change        = True,
        confidence              = "medium",
    ),

    "c2pa.filtered": OperationExpectation(
        label                   = "c2pa.filtered",
        description             = "Filter/effect applied — histogram and noise expected to change",
        qtable_should_change    = None,
        histogram_should_change = True,
        noise_may_change        = True,
        confidence              = "medium",
    ),

    "c2pa.placed": OperationExpectation(
        label                   = "c2pa.placed",
        description             = "Content placed/composited — spatial content added",
        qtable_should_change    = None,
        histogram_should_change = True,    # New pixels added → histogram changes
        noise_may_change        = True,
        confidence              = "medium",
    ),

    "c2pa.published": OperationExpectation(
        label                   = "c2pa.published",
        description             = "Published/exported final — similar to transcoded",
        qtable_should_change    = True,
        histogram_should_change = None,
        noise_may_change        = True,
        confidence              = "high",
    ),

    "c2pa.ai_generated": OperationExpectation(
        label                   = "c2pa.ai_generated",
        description             = "AI-generated content — noise profile distinct from camera",
        qtable_should_change    = None,
        histogram_should_change = None,
        noise_may_change        = True,    # AI content has different noise signature
        confidence              = "low",   # Harder to characterize precisely
    ),
}

# Fallback for unknown operations
UNKNOWN_OPERATION = OperationExpectation(
    label                   = "unknown",
    description             = "Unknown operation — no expectations enforced",
    qtable_should_change    = None,
    histogram_should_change = None,
    noise_may_change        = None,
    confidence              = "low",
)


def get_expectation(operation_label: str) -> OperationExpectation:
    """Get the expectation rule for a C2PA operation label."""
    return EXPECTATION_MAP.get(operation_label, UNKNOWN_OPERATION)


def check_step(
    operation_label:    str,
    qtable_changed:     bool,
    histogram_delta:    list[float],
    noise_before:       float,
    noise_after:        float,
) -> dict:
    """
    Check one manifest step against its forensic expectation.

    Returns:
        {
          "operation":       str,
          "consistent":      bool,
          "violations":      list[str],
          "confidence":      str,
        }
    """
    exp = get_expectation(operation_label)
    violations = []

    # Q-table check
    if exp.qtable_should_change is True and not qtable_changed:
        violations.append(
            f"Q-tables UNCHANGED but '{operation_label}' SHOULD produce re-encoding"
        )
    elif exp.qtable_should_change is False and qtable_changed:
        violations.append(
            f"Q-tables CHANGED but '{operation_label}' should NOT re-encode"
        )

    # Histogram check
    hist_l1 = max(histogram_delta) if histogram_delta and all(v is not None for v in histogram_delta) else 0.0
    hist_changed = hist_l1 > exp.histogram_threshold

    if exp.histogram_should_change is True and not hist_changed:
        violations.append(
            f"Histogram UNCHANGED (delta={hist_l1:.4f}) but '{operation_label}' SHOULD alter pixel values"
        )
    elif exp.histogram_should_change is False and hist_changed:
        violations.append(
            f"Histogram CHANGED (delta={hist_l1:.4f}) but '{operation_label}' should preserve pixel values"
        )

    # Noise check (directional only)
    if exp.noise_may_change is False and noise_before > 0 and noise_after > 0:
        noise_change_frac = abs(noise_after - noise_before) / max(noise_before, 1e-9)
        if noise_change_frac > NOISE_UNCHANGED_FRACTION:
            violations.append(
                f"Noise level changed by {noise_change_frac*100:.1f}% "
                f"but '{operation_label}' should preserve noise floor"
            )

    return {
        "operation":  operation_label,
        "expected":   asdict(exp),
        "observed":   {
            "qtable_changed":    qtable_changed,
            "histogram_l1_max":  hist_l1,
            "hist_changed":      hist_changed,
        },
        "consistent": len(violations) == 0,
        "violations": violations,
        "confidence": exp.confidence,
    }


if __name__ == "__main__":
    # Quick self-test
    import json
    print("=== Expectation Map Self-Test ===\n")

    cases = [
        ("c2pa.cropped",          False, [0.002, 0.001, 0.003], 5.0, 5.0),
        ("c2pa.cropped",          True,  [0.002, 0.001, 0.003], 5.0, 8.0),  # violation
        ("c2pa.color_adjustments",False, [0.030, 0.025, 0.040], 5.0, 5.0),
        ("c2pa.color_adjustments",False, [0.001, 0.001, 0.001], 5.0, 5.0),  # violation
        ("c2pa.transcoded",       True,  [0.010, 0.008, 0.012], 5.0, 7.0),
        ("c2pa.transcoded",       False, [0.010, 0.008, 0.012], 5.0, 7.0),  # violation
    ]

    for case in cases:
        result = check_step(*case)
        icon = "[OK]" if result["consistent"] else "[XX]"
        print(f"{icon} {result['operation']}: consistent={result['consistent']}")
        for v in result["violations"]:
            print(f"   Violation: {v}")
    print()
