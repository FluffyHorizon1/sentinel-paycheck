"""Small helpers for the replay tests.

Synthetic documents only. These tests never open ``data/corpus`` (the 1,000-invoice evaluation set).
"""

from __future__ import annotations

import hashlib
from typing import Any

from paycheck.replay.simulate import SimUser


def sim_user(user: Any) -> SimUser:
    """A :class:`SimUser` over a kit user (password and TOTP stay on the object; they are not logged)."""
    return SimUser(username=user.username, user_id=user.user_id, public_id=user.public_id,
                   display_name=user.display_name, roles=frozenset(user.roles), password=user.password,
                   totp_secret=user.totp_secret, last_step=user.last_step)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
