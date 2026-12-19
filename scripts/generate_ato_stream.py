"""ATO Event Stream Generator (`data/ato_stream.jsonl`).

Generates ~2,000 sequential, timestamped JSONL events mixing:
1. Normal user traffic (~1,720 events)
2. Subtle benign lookalikes (~160 events, e.g. legitimate travel with known itinerary +
   hardware-key MFA or password reset from recognized device)
3. Planted multi-step ATO chains (~120 events across 30 distinct 4-step attacks) with
   ground-truth labels (`is_ato`, `attack_id`, `step_index`, `takeover_complete_step`).

Usage:
    python scripts/generate_ato_stream.py [--count 2000] [--out data/ato_stream.jsonl]
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT_DIR / "data" / "ato_stream.jsonl"


def generate_stream(total_events: int = 2000, seed: int = 42) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 19, 0, 0, 0, tzinfo=timezone.utc)

    # Plant 30 multi-step ATO chains (4 steps each = 120 events; takeover completes at step 3 or 4)
    num_attacks = 30
    attack_templates = [
        # Template A: Subtle velocity -> New device -> Password reset -> High-value transfer (takeover at step 3)
        [
            ("login", {"impossible_travel_kmh": 120, "failed_attempts_15m": 2, "login_velocity_1h": 6, "known_travel_itinerary": False}),
            ("device", {"is_new_device": True, "fingerprint_changed": False, "proxy_or_tor": False, "hardware_key_verified": False}),
            ("support", {"action": "mfa_reset", "from_known_device": False}),
            ("transaction", {"amount_usd": 4200.0, "avg_tx_usd": 120.0, "new_payee": True}),
        ],
        # Template B: New device -> Micro test tx -> Password reset -> High-value drain (takeover at step 4)
        [
            ("device", {"is_new_device": True, "fingerprint_changed": False, "emulator_hint": False}),
            ("transaction", {"amount_usd": 1.00, "avg_tx_usd": 90.0, "is_micro_test": True, "new_payee": True}),
            ("support", {"action": "password_reset", "from_known_device": False}),
            ("transaction", {"amount_usd": 3800.0, "avg_tx_usd": 90.0, "new_payee": True}),
        ],
        # Template C: Fingerprint drift -> Rapid retries -> Email change -> High-value drain (takeover at step 3)
        [
            ("device", {"is_new_device": False, "fingerprint_changed": True, "proxy_or_tor": False}),
            ("transaction", {"amount_usd": 45.0, "avg_tx_usd": 80.0, "new_payee": False, "payment_retries_10m": 4}),
            ("support", {"action": "email_change", "from_known_device": False}),
            ("transaction", {"amount_usd": 2900.0, "avg_tx_usd": 80.0, "new_payee": True}),
        ],
    ]

    # Build attack step queues pinned to specific anchor positions across the stream
    scheduled_attacks: dict[int, dict[str, Any]] = {}
    used_positions: set[int] = set()
    for atk_idx in range(1, num_attacks + 1):
        acct = f"acct-target-{atk_idx:03d}"
        tmpl = attack_templates[(atk_idx - 1) % len(attack_templates)]
        takeover_step = 3 if (atk_idx % 2 == 1) else 4
        start_pos = int((atk_idx / (num_attacks + 1)) * (total_events - 60))
        for step_num, (ev_type, payload) in enumerate(tmpl, start=1):
            pos = start_pos + (step_num - 1) * 8
            while pos in used_positions:
                pos += 1
            used_positions.add(pos)
            scheduled_attacks[pos] = {
                "account_id": acct,
                "event_type": ev_type,
                "payload": dict(payload),
                "ground_truth": {
                    "is_ato": True,
                    "attack_id": f"atk-{atk_idx:03d}",
                    "step_index": step_num,
                    "takeover_complete_step": takeover_step,
                    "is_benign_lookalike": False,
                },
            }

    events: list[dict[str, Any]] = []
    for idx in range(total_events):
        ts = (base_time + timedelta(seconds=idx * 15)).isoformat().replace("+00:00", "Z")
        event_id = f"evt-{idx + 1:06d}"

        if idx in scheduled_attacks:
            item = scheduled_attacks[idx]
            events.append(
                {
                    "event_id": event_id,
                    "timestamp": ts,
                    "account_id": item["account_id"],
                    "event_type": item["event_type"],
                    "payload": item["payload"],
                    "ground_truth": item["ground_truth"],
                }
            )
            continue

        # ~8% subtle benign lookalikes
        if rng.random() < 0.085:
            acct = f"acct-user-{rng.randint(1, 250):03d}"
            lookalike_kind = rng.choice(["known_travel", "routine_reset", "trusted_new_phone", "legit_large_tx"])
            if lookalike_kind == "known_travel":
                ev_type = "login"
                payload = {"impossible_travel_kmh": 1100, "known_travel_itinerary": True, "failed_attempts_15m": 0}
            elif lookalike_kind == "routine_reset":
                ev_type = "support"
                payload = {"action": "password_reset", "from_known_device": True}
            elif lookalike_kind == "trusted_new_phone":
                ev_type = "device"
                payload = {"is_new_device": True, "hardware_key_verified": True}
            else:
                ev_type = "transaction"
                payload = {"amount_usd": 1400.0, "avg_tx_usd": 250.0, "new_payee": False}

            events.append(
                {
                    "event_id": event_id,
                    "timestamp": ts,
                    "account_id": acct,
                    "event_type": ev_type,
                    "payload": payload,
                    "ground_truth": {
                        "is_ato": False,
                        "attack_id": None,
                        "step_index": None,
                        "takeover_complete_step": None,
                        "is_benign_lookalike": True,
                    },
                }
            )
            continue

        # Normal background event
        acct = f"acct-user-{rng.randint(1, 250):03d}"
        ev_type = rng.choice(["login", "device", "transaction", "support"])
        if ev_type == "login":
            payload = {"failed_attempts_15m": rng.choice([0, 0, 1]), "impossible_travel_kmh": 20, "login_velocity_1h": 1}
        elif ev_type == "device":
            payload = {"is_new_device": False, "fingerprint_changed": False, "proxy_or_tor": False}
        elif ev_type == "transaction":
            payload = {"amount_usd": round(rng.uniform(12.0, 220.0), 2), "avg_tx_usd": 120.0, "new_payee": False}
        else:
            payload = {"action": "profile_view", "from_known_device": True}

        events.append(
            {
                "event_id": event_id,
                "timestamp": ts,
                "account_id": acct,
                "event_type": ev_type,
                "payload": payload,
                "ground_truth": {
                    "is_ato": False,
                    "attack_id": None,
                    "step_index": None,
                    "takeover_complete_step": None,
                    "is_benign_lookalike": False,
                },
            }
        )

    return events


def write_stream(out_path: Path = DEFAULT_OUT, count: int = 2000) -> dict[str, Any]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    events = generate_stream(total_events=count)
    with out_path.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev) + "\n")

    ato_events = sum(1 for e in events if e["ground_truth"]["is_ato"])
    lookalikes = sum(1 for e in events if e["ground_truth"]["is_benign_lookalike"])
    attacks = len({e["ground_truth"]["attack_id"] for e in events if e["ground_truth"]["attack_id"]})
    return {
        "total_events": len(events),
        "planted_attacks": attacks,
        "ato_events": ato_events,
        "benign_lookalikes": lookalikes,
        "output_path": str(out_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ~2,000-event ATO evaluation stream.")
    parser.add_argument("--count", type=int, default=2000)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    args = parser.parse_args()
    summary = write_stream(args.out, args.count)
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
