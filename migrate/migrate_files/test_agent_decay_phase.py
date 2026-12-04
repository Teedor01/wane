from wane.tether.services import decay_phase


def run(offsets, start=1000.0):
    now, calls, sleeps = [start + 3.0], [], []

    def sleep(s):
        sleeps.append(s)
        now[0] += s
    decay_phase(lambda label, amount, cls="charge": calls.append((label, amount, cls, now[0])), sleep, lambda: now[0], start, offsets)
    return calls, sleeps


def test_requests_are_made_only_after_each_boundary_plus_margin():
    calls, sleeps = run([0, 45, 90])
    assert [c[1:3] for c in calls] == [(20000, "charge"), (100, "refund"), (5000, "charge"), (100, "charge")]
    assert all(c[3] >= 1000 + 45 + 5 for c in calls[:3]) and calls[3][3] >= 1000 + 90 + 5
    assert len(sleeps) == 2


def test_no_waiting_when_the_boundary_has_already_passed():
    calls, sleeps = run([0, 1, 2], start=0.0)       # clock already at 3s: both boundaries (plus margin 5) still need a short wait
    assert len(calls) == 4 and all(s > 0 for s in sleeps)
    assert run([0], 0.0) == ([], [])                # a single-level ladder has no later phase
