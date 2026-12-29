"""Minimal CLI entrypoint for generating a single-report detection pack via sigma_engine."""

from __future__ import annotations

import os
from pathlib import Path

from sigma_engine import convert_sigma_yaml, generate_kill_chain_package, save_package_to_disk


def main() -> None:
    input_path = Path("samples") / "sample_cti.txt"
    if not input_path.exists():
        print(f"[ERROR] Sample input not found: {input_path}")
        return

    cti_text = input_path.read_text(encoding="utf-8")
    pkg, status_msg = generate_kill_chain_package(
        cti_text=cti_text,
        source_label=str(input_path),
        on_status=print,
    )
    if not pkg:
        print(f"[ERROR] {status_msg}")
        return

    out_dir = save_package_to_disk(pkg)
    print(f"\n[OK] Saved {len(pkg.rules)} validated rule(s) to {out_dir}")
    for idx, rule in enumerate(pkg.rules, start=1):
        print(f"\n=== Rule {idx}: [{rule.kill_chain_phase}] {rule.mitre_technique} ===")
        print(f"Hunt Hypothesis: {rule.hunt_hypothesis}")
        compiled = convert_sigma_yaml(rule.sigma_rule_yaml, target="lucene", pipeline="ecs_windows")
        print(f"Compiled Lucene Query:\n{compiled}")


if __name__ == "__main__":
    main()
