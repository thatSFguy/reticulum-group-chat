#!/usr/bin/env python3
"""rnsd with RNS 1.6 stamp enforcement switched off, for interop cases
that send deliberately unstamped traffic (see caseSpec.LaxRnsd in
harness_test.go).

Since RNS 1.6.2 a transport node drops an announce without a valid
SPEC §4.7 destination stamp at ingress, before rebroadcasting it. With
the stock rnsd in the middle, a case's unstamped announce never reaches
fwdsvc, so "fwdsvc refuses unstamped peers" could not be told apart
from "rnsd did". This rnsd forwards such traffic so that the refusal,
if any, is fwdsvc's own.

rnsd's config cannot do this: RNS/Reticulum.py applies
[stamps] enforce_stamps only when it is True, and Transport defaults
STAMPS_ENFORCED / LR_STAMPS_ENFORCED to True. Reticulum() resets them
only when constructed with enforce_stamps=True, which rnsd does not, so
clearing the class attributes before rnsd starts holds for its life.

Arguments are rnsd's own (--config DIR -v ...).
"""

import RNS
from RNS.Utilities import rnsd

RNS.Transport.STAMPS_ENFORCED = False
RNS.Transport.LR_STAMPS_ENFORCED = False

if __name__ == "__main__":
    rnsd.main()
