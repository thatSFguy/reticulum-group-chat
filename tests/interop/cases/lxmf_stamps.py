#!/usr/bin/env python3
"""LXMF 1.3.2 message stamps (SPEC §5.7.2), both directions, against
the real upstream stamper.

LXMF 1.3.2 changed the stamp workblock: senders now grind over the bare
message_id ("non-expanded"), where LXMF <= 1.3.1 inflated it to 768 KiB
first. Receivers accept either form. stamped_fields already sends
stamped messages through fwdsvc, but fwdsvc asks for no stamp there,
so neither direction's stamp is ever checked. This case checks both.

fwdsvc runs with inbound_stamp_cost = 8 and enforce_inbound_stamps
(lxmf_stamps.harness.json).

Inbound, fwdsvc validating Python's stamps:
  - mallory's /join and a chat message, stamped by LXMF 1.3.2 at the
    cost fwdsvc announces, must be accepted and fanned out.
  - Then mallory sends one message with a 32-byte stamp chosen to fail
    BOTH workblocks (a random one clears cost 8 about 1 time in 128 per
    form; the SPEC §5.7.2 callout asks tests to rule that out), and one
    with no stamp. Neither may reach the watcher.
  The accepted message comes first, from the same sender, over the same
  path, so the refusals can't be a dead path. The one failing stamp
  spends one of mallory's four failed validations (reticulum-go's
  per-sender budget), so the budget can't be what refuses the no-stamp
  message.

Outbound, Python validating fwdsvc's stamps:
  - The watcher announces stamp cost 8 and enforces it, so a fan-out
    from fwdsvc arrives only if fwdsvc's stamp is valid to LXMF 1.3.2.
  - Its stamp must also be in the non-expanded form that SPEC §5.7.2
    says senders emit since LXMF 1.3.2. The expanded form would still
    be accepted, but costs a phone that echoes our messages back far
    more to grind and would mean the library had not moved.
"""

from __future__ import annotations
import os
import sys
import threading
import time

import LXMF
import RNS
from LXMF import LXStamper

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _common  # noqa: E402

# Must match lxmf_stamps.harness.json and the watcher's announced cost.
COST = 8
# A refused message is checked against arrivals for this long after the
# last one is sent. The accepted message before it arrives in a few
# seconds on loopback.
REFUSED_WAIT = 20.0


def ne_valid(stamp: bytes, message_id: bytes, cost: int) -> bool:
    return LXStamper.stamp_valid(stamp, cost, LXStamper.stamp_workblock(message_id, no_expand=True))


def legacy_valid(stamp: bytes, message_id: bytes, cost: int) -> bool:
    wb = LXStamper.stamp_workblock(message_id, expand_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_LEGACY)
    return LXStamper.stamp_valid(stamp, cost, wb)


def failing_stamp(message_id: bytes) -> bytes:
    """32 bytes that fail cost COST under both workblock forms."""
    while True:
        s = os.urandom(LXStamper.STAMP_SIZE)
        if not ne_valid(s, message_id, COST) and not legacy_valid(s, message_id, COST):
            return s


def main() -> int:
    args = _common.parse_args()

    cfg_dir = _common._write_rns_config(args.rnsd)
    RNS.Reticulum(cfg_dir, loglevel=int(os.environ.get("INTEROP_LOGLEVEL", "4")))

    mallory_id = RNS.Identity()
    watcher_id = RNS.Identity()
    storage = os.path.join(cfg_dir, "storage")
    for sub in ("m", "w"):
        os.makedirs(os.path.join(storage, sub), exist_ok=True)
    mallory_router = LXMF.LXMRouter(identity=mallory_id, storagepath=os.path.join(storage, "m"))
    watcher_router = LXMF.LXMRouter(identity=watcher_id, storagepath=os.path.join(storage, "w"))

    inbox: list[LXMF.LXMessage] = []
    mallory_inbox: list[LXMF.LXMessage] = []
    lock = threading.Lock()

    def on_watcher(message: LXMF.LXMessage) -> None:
        with lock:
            inbox.append(message)

    def on_mallory(message: LXMF.LXMessage) -> None:
        with lock:
            mallory_inbox.append(message)

    mallory_dst = mallory_router.register_delivery_identity(mallory_id, display_name="stamp-mallory")
    watcher_dst = watcher_router.register_delivery_identity(
        watcher_id, display_name="stamp-watcher", stamp_cost=COST)
    watcher_router.enforce_stamps()
    watcher_router.register_delivery_callback(on_watcher)
    mallory_router.register_delivery_callback(on_mallory)
    mallory_dst.announce()
    watcher_dst.announce()
    _common.wait_for_own_announces(mallory_dst, watcher_dst)
    print(f"[case] mallory = {mallory_dst.hash.hex()}")
    print(f"[case] watcher = {watcher_dst.hash.hex()} (stamp cost {COST}, enforced)")

    deadline = time.time() + args.timeout
    last_request = 0.0
    while RNS.Identity.recall(args.fwdsvc_hash) is None:
        if time.time() > deadline:
            print("[case] FAIL: fwdsvc never announced", file=sys.stderr)
            return 1
        if time.time() - last_request > 3:
            RNS.Transport.request_path(args.fwdsvc_hash)
            last_request = time.time()
        time.sleep(0.3)
    time.sleep(3.0)  # let both announces reach fwdsvc

    fwdsvc_dst = RNS.Destination(
        RNS.Identity.recall(args.fwdsvc_hash), RNS.Destination.OUT,
        RNS.Destination.SINGLE, "lxmf", "delivery",
    )
    # Mallory's router stamps automatically at fwdsvc's announced cost;
    # check it read the cost we configured, or nothing below is stamped.
    announced = mallory_router.get_outbound_stamp_cost(args.fwdsvc_hash)
    if announced != COST:
        print(f"[case] FAIL: fwdsvc announces stamp cost {announced!r}, want {COST}",
              file=sys.stderr)
        return 1

    def send(router, src, content: str, *, stamp=...) -> LXMF.LXMessage:
        """Send content to fwdsvc. stamp=... lets LXMF stamp it at the
        announced cost; bytes or None force that stamp instead."""
        msg = LXMF.LXMessage(
            destination=fwdsvc_dst, source=src,
            content=content.encode("utf-8"), title=b"",
            desired_method=LXMF.LXMessage.DIRECT,
        )
        msg.try_propagation_on_fail = False
        if stamp is not ...:
            # pack() calls get_stamp() right after it fixes message_id
            # when the stamp is not deferred; answer it ourselves.
            msg.defer_stamp = False
            msg.get_stamp = (lambda timeout=None: failing_stamp(msg.message_id)) \
                if stamp == "failing" else (lambda timeout=None: None)
        router.handle_outbound(msg)
        return msg

    def wait_sent(msg: LXMF.LXMessage, label: str) -> bool:
        """A refusal only means something if the message left us."""
        end = time.time() + args.timeout
        while time.time() < end:
            if msg.state in (LXMF.LXMessage.SENT, LXMF.LXMessage.DELIVERED):
                return True
            if msg.state in (LXMF.LXMessage.FAILED, LXMF.LXMessage.REJECTED,
                             LXMF.LXMessage.CANCELLED):
                break
            time.sleep(0.2)
        print(f"[case] FAIL: {label} never left mallory (state {msg.state:#x})",
              file=sys.stderr)
        return False

    def arrived(tag: str, box=None):
        with lock:
            for m in (inbox if box is None else box):
                if tag in m.content.decode("utf-8", errors="replace"):
                    return m
        return None

    def join(router, src, box, who: str) -> bool:
        """/join and wait for fwdsvc's reply. A fixed sleep is not
        enough: each first DIRECT send opens a link (a stamped LR) and
        grinds a message stamp, and a member whose /join lands after
        the chat message misses the fan-out the case is waiting for."""
        send(router, src, "/join")
        end = time.time() + args.timeout
        while time.time() < end:
            if arrived("Joined.", box) is not None:
                return True
            time.sleep(0.3)
        print(f"[case] FAIL: no /join reply for {who} (its stamped /join was refused, "
              f"or fwdsvc's stamped reply was)", file=sys.stderr)
        return False

    print("[case] both /join (stamped by LXMF at the announced cost)")
    if not join(mallory_router, mallory_dst, mallory_inbox, "mallory"):
        return 1
    # The watcher's reply is the first fwdsvc -> watcher message, so it
    # already has to carry a stamp the watcher accepts.
    if not join(watcher_router, watcher_dst, inbox, "watcher"):
        return 1

    # ---- accepted: LXMF 1.3.2 stamp in, fwdsvc stamp out ------------
    tag = os.urandom(4).hex()
    msg = send(mallory_router, mallory_dst, f"stamped-ok {tag}")
    end = time.time() + args.timeout
    got = None
    while got is None and time.time() < end:
        got = arrived(tag)
        time.sleep(0.3)
    if got is None:
        print(f"[case] FAIL: a correctly stamped message was not fanned out (tag {tag}); "
              f"fwdsvc refused LXMF 1.3.2's stamp, or the watcher refused fwdsvc's",
              file=sys.stderr)
        return 1
    print(f"[case]   OK — fanned out (mallory's stamp: {msg.stamp_value} bits)")
    print(f"{_common.EXPECT_FWDSVC_LOG}inbound stamp: from={mallory_dst.hash[:4].hex()} "
          f"valid=true .*required={COST}")

    if not got.stamp_valid or got.stamp is None:
        print(f"[case] FAIL: watcher took fwdsvc's message without a valid stamp "
              f"(stamp_valid={got.stamp_valid}, stamp={got.stamp!r})", file=sys.stderr)
        return 1
    if not ne_valid(got.stamp, got.message_id, COST):
        form = "expanded (LXMF <= 1.3.1)" if legacy_valid(got.stamp, got.message_id, COST) else "neither"
        print(f"[case] FAIL: fwdsvc's outbound stamp is valid only in the {form} form; "
              f"SPEC §5.7.2 says senders emit the non-expanded one", file=sys.stderr)
        return 1
    print("[case]   OK — fwdsvc's outbound stamp is valid, non-expanded form")

    # ---- refused: failing stamp, then no stamp ----------------------
    refused = {}
    for label, stamp in (("failing-stamp", "failing"), ("no-stamp", None)):
        t = os.urandom(4).hex()
        m = send(mallory_router, mallory_dst, f"{label} {t}", stamp=stamp)
        if not wait_sent(m, label):
            return 1
        sent_stamp = m.payload[4] if len(m.payload) > 4 else None
        if (stamp is None) != (sent_stamp is None):
            print(f"[case] FAIL: {label} went out with stamp {sent_stamp!r}", file=sys.stderr)
            return 1
        print(f"[case] sent {label} (tag {t}, state {m.state:#x})")
        refused[label] = t

    time.sleep(REFUSED_WAIT)
    for label, t in refused.items():
        if arrived(t) is not None:
            print(f"[case] FAIL: fwdsvc forwarded the {label} message (tag {t}) "
                  f"under enforce_inbound_stamps", file=sys.stderr)
            return 1
        print(f"[case]   OK — {label} not forwarded in {REFUSED_WAIT:.0f}s")

    print("[case] PASS")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"[case] FAIL: {e!r}", file=sys.stderr)
        sys.exit(1)
