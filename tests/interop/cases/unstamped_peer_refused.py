#!/usr/bin/env python3
"""fwdsvc refuses a peer's unstamped announce and unstamped link request
(SPEC §4.7, §6.1.1), and accepts the same peer once it stamps them.

Since reticulum-go tracks RNS 1.6.2, fwdsvc drops inbound announces and
link requests that carry no valid stamp. That is the change operators
feel: a member on a pre-1.6 RNS can no longer reach the group. Without
this case, the only evidence was reticulum-go's own unit tests, so a
library regression in either direction (letting unstamped traffic in,
or refusing stamped traffic) would pass fwdsvc's CI.

Runs against a case-private, NON-enforcing rnsd (unstamped_peer_refused
.harness.json). The shared rnsd would drop the unstamped announce
itself and the case would pass without fwdsvc ever seeing it. Each
refusal is also pinned to fwdsvc's own log line via [expect-fwdsvc-log],
so a pass means fwdsvc received the traffic and refused it.

Phases, each negative followed by its positive control so a pass can't
come from a path that is simply broken:

  1. Unstamped announce. The peer announces with STAMP_DESTINATIONS off
     and sends an OPPORTUNISTIC /version. fwdsvc can't learn our
     identity, holds the message for our announce (HeldMessageTTL, 30s)
     and drops it. No reply may arrive.
  2. Unstamped link request. STAMP_LRS off, with a key pair chosen so
     the LR also fails by chance: a random key clears fwdsvc's 3.25-bit
     link cost about 1 time in 10, so an unchosen one would make this
     flaky. The link must never become ACTIVE.
  3. Controls. STAMP_LRS back on: a link to fwdsvc comes up. Then
     STAMP_DESTINATIONS back on and re-announce (a real 25-bit grind):
     /version is answered.
"""

from __future__ import annotations
import os
import sys
import time

import LXMF
import RNS
from RNS.Cryptography import Ed25519PrivateKey, X25519PrivateKey
from RNS.Stamps import stamp_valid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common  # noqa: E402

# Longer than reticulum-go's 30s HeldMessageTTL, so a message held for
# our (refused) announce has been dropped, not merely delayed, by the
# time we stop listening.
UNSTAMPED_ANNOUNCE_WAIT = 40.0
# Well past a loopback link's establishment timeout.
UNSTAMPED_LINK_WAIT = 15.0


def is_version_reply(text: str) -> bool:
    return "fwdsvc" in text.lower() and "github.com" in text.lower()


def failing_lr_keys(dest_hash: bytes):
    """Return an (X25519, Ed25519) pair whose link-request stamp fails.

    With STAMP_LRS off, RNS sends the X25519 public key unground, and the
    responder checks it as a stamp over dest_hash || Ed25519 public key
    (RNS/Link.py validate_request; SPEC §6.1.1). Pick a pair that fails
    even at cost 1.0, so it fails at fwdsvc's 3.25 with no luck involved.
    """
    while True:
        x = X25519PrivateKey.generate()
        e = Ed25519PrivateKey.generate()
        material = dest_hash + e.public_key().public_bytes()
        if not stamp_valid(x.public_key().public_bytes(), 1.0, material):
            return x, e


class _FixedKey:
    """Stands in for a key class whose generate() must return `key`."""

    def __init__(self, key) -> None:
        self._key = key

    def generate(self):
        return self._key


def open_link_with_keys(dest: RNS.Destination, x, e) -> RNS.Link:
    """RNS.Link(dest), with the given key pair instead of fresh ones.

    RNS.Link draws both keys from the module-level classes in its
    constructor; swap those for the duration of the call only.
    """
    linkmod = sys.modules["RNS.Link"]
    saved = (linkmod.X25519PrivateKey, linkmod.Ed25519PrivateKey)
    linkmod.X25519PrivateKey, linkmod.Ed25519PrivateKey = _FixedKey(x), _FixedKey(e)
    try:
        return RNS.Link(dest)
    finally:
        linkmod.X25519PrivateKey, linkmod.Ed25519PrivateKey = saved


def wait_link_active(link: RNS.Link, timeout: float) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if link.status == RNS.Link.ACTIVE:
            return True
        if link.status == RNS.Link.CLOSED:
            return False
        time.sleep(0.2)
    return link.status == RNS.Link.ACTIVE


def main() -> int:
    args = _common.parse_args()
    fwd_prefix = args.fwdsvc_hash[:4].hex()

    # Before Reticulum starts: Destination() loads or grinds a stamp at
    # registration only while STAMP_DESTINATIONS is on, and Peer
    # announces from its constructor.
    RNS.Transport.STAMP_DESTINATIONS = False
    peer = _common.Peer(args, display_name="unstamped-peer")
    my_prefix = peer.delivery.hash[:4].hex()
    peer.wait_for_fwdsvc()

    # ---- 1. unstamped announce --------------------------------------
    print("[case] phase 1: unstamped announce, then OPPORTUNISTIC /version")
    peer.send_cmd("/version", method=LXMF.LXMessage.OPPORTUNISTIC)
    try:
        text = peer.wait_for_reply(match=is_version_reply, timeout=UNSTAMPED_ANNOUNCE_WAIT)
    except TimeoutError:
        print(f"[case]   OK — no reply in {UNSTAMPED_ANNOUNCE_WAIT:.0f}s")
    else:
        print(f"[case] FAIL: fwdsvc answered a peer whose announce was unstamped: {text!r}",
              file=sys.stderr)
        return 1
    print(f"{_common.EXPECT_FWDSVC_LOG}announce dropped: dest={my_prefix} .*SPEC §4\\.7")

    # ---- 2. unstamped link request ----------------------------------
    fwd = peer.fwdsvc_destination()
    cost = RNS.Identity.recall_link_cost(fwd.hash)
    print(f"[case] phase 2: unstamped link request (fwdsvc announces link cost {cost})")
    if cost is None or cost < 1.0:
        print(f"[case] FAIL: fwdsvc announced link cost {cost!r}; "
              f"expected lxmf.DeliveryLinkCost (3.25)", file=sys.stderr)
        return 1
    RNS.Transport.STAMP_LRS = False
    x, e = failing_lr_keys(fwd.hash)
    link = open_link_with_keys(fwd, x, e)
    if wait_link_active(link, UNSTAMPED_LINK_WAIT):
        print("[case] FAIL: fwdsvc accepted a link request whose stamp fails",
              file=sys.stderr)
        link.teardown()
        return 1
    link.teardown()
    print(f"[case]   OK — link never became active in {UNSTAMPED_LINK_WAIT:.0f}s")
    print(f"{_common.EXPECT_FWDSVC_LOG}LINKREQUEST for {fwd_prefix} refused: stamp value")

    # ---- 3. controls --------------------------------------------------
    print("[case] phase 3a: stamped link request")
    RNS.Transport.STAMP_LRS = True
    link = RNS.Link(fwd)
    # The stamped LR grinds 3.25 bits before it is sent; trivial, but it
    # runs on a thread, so allow the normal case budget.
    if not wait_link_active(link, args.timeout):
        print("[case] FAIL: stamped link request was not accepted either — "
              "phase 2 proves nothing", file=sys.stderr)
        return 1
    link.teardown()
    print("[case]   OK — link active")

    print("[case] phase 3b: stamped announce (25-bit grind), then OPPORTUNISTIC /version")
    RNS.Transport.STAMP_DESTINATIONS = True
    peer.delivery.announce()
    _common.wait_for_own_announces(peer.delivery)
    time.sleep(3.0)  # let the announce reach fwdsvc, as wait_for_fwdsvc does
    peer.send_cmd("/version", method=LXMF.LXMessage.OPPORTUNISTIC)
    text = peer.wait_for_reply(match=is_version_reply)
    print(f"[case]   OK — got reply: {text!r}")

    print("[case] PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"[case] FAIL: {e!r}", file=sys.stderr)
        sys.exit(1)
