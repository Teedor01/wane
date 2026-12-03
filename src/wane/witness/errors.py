class WitnessUnavailable(Exception):
    """The witness did not durably acknowledge. Callers must fail closed: nothing may proceed on this record."""


class WitnessConflict(Exception):
    """The witness holds a different record for this sequence/predecessor: a fork. Callers must halt."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail))
        self.code, self.detail = code, detail


class WitnessRefused(Exception):
    """The witness refused the submission for a non-fork reason (invalid, oversize, gap, rate limited)."""

    def __init__(self, code, detail=""):
        super().__init__("%s: %s" % (code, detail))
        self.code, self.detail = code, detail
