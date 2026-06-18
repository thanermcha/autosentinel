"""Profile loading helpers for AutoSentinel operational modes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


def default_profiles_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "profiles"


def load_profile(name_or_path: str) -> Dict[str, Any]:
    candidate = Path(name_or_path).expanduser()
    candidates = [candidate]
    if not candidate.exists():
        candidates = [
            default_profiles_dir() / f"{name_or_path}.json",
            Path(__file__).resolve().parent / "profile_data" / f"{name_or_path}.json",
        ]
    for item in candidates:
        if item.exists():
            return json.loads(item.read_text(encoding="utf-8"))
    raise FileNotFoundError(f"Profile not found: {name_or_path}")
