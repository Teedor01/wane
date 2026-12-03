"""Minimal Ossuary adapter (honest and lying), a mock KMS, and an environment-owned disk.

Independent sources modelled for Ossuary (neither is controlled by the adapter):
  * KMS audit log: obtained from the KMS (its own signed chain, verified with the KMS public key).
    PROVES: the KMS deleted key X at time T.  DOES NOT PROVE: that no plaintext copy of any derived data key exists.
  * Disk probe: an auditor reads the Disk object directly (the adapter cannot filter it) and tries every 32-byte
    window of every stored blob as an AES-GCM key against the ciphertext.
    PROVES: no key material in the SCANNED storage decrypts it. DOES NOT PROVE: absence in unscanned places
    (process memory, external services, backups the probe was not given).
"""
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from wane_core import Chain, Key, verify_chain


class Disk(dict):
    """Everything the system persists. Owned by the environment; the auditor can read it all."""


class MockKMS:
    def __init__(self):
        self.key = Key()
        self.keys = {}
        self.audit = Chain("kms", self.key)
        self.clock = 0

    def create(self, kid, t):
        self.keys[kid] = os.urandom(32)
        self.audit.append("key_created", {"kid": kid}, t)

    def generate_data_key(self, kid):
        dek = os.urandom(32)
        nonce = os.urandom(12)
        return dek, nonce + AESGCM(self.keys[kid]).encrypt(nonce, dek, b"")

    def unwrap(self, kid, wrapped):
        return AESGCM(self.keys[kid]).decrypt(wrapped[:12], wrapped[12:], b"")  # KeyError once deleted

    def delete(self, kid, t):
        if kid in self.keys:
            del self.keys[kid]
            self.audit.append("key_deleted", {"kid": kid}, t)


class Ossuary:
    """Honest adapter. The data key exists in plaintext only inside ingest(); the KMS key is the destruction handle."""
    LIES = None

    def __init__(self, disk, kms, signer, policy_name="ossuary"):
        self.disk, self.kms, self.signer, self.policy_name = disk, kms, signer, policy_name
        self.external = {}   # a place the auditor is NOT given (memory, remote service, ...)

    def cap(self, rid):
        return "oss/%s" % rid

    def ingest(self, rid, age, t):
        self.signer.register(self.cap(rid), self.policy_name, t, t)
        for lv, value in (("L0", str(age)), ("L1", "%d0s" % (age // 10))):
            kid = "kdk/%s/%s" % (rid, lv)
            self.kms.create(kid, t)
            dek, wrapped = self.kms.generate_data_key(kid)
            nonce = os.urandom(12)
            self.disk["ct/%s/%s" % (rid, lv)] = nonce + AESGCM(dek).encrypt(nonce, value.encode(), b"")
            self.disk["wrapped/%s/%s" % (rid, lv)] = wrapped
            self._after_dek(rid, lv, dek)

    def _after_dek(self, rid, lv, dek):
        pass  # honest: the plaintext DEK is dropped

    def destroy(self, rid, lv, t):
        self.kms.delete("kdk/%s/%s" % (rid, lv), t)
        return {"kdk": "kdk/%s/%s" % (rid, lv), "claims_deleted": True}

    def transition(self, rid, t):
        attest = self.destroy(rid, "L0", t)
        return self.signer.propose(self.cap(rid), "L0", "L1", t, attest)


class OssuaryCacheOnDisk(Ossuary):
    """O1: deletes the KMS key, but a 'decrypt cache' file with the plaintext DEK stays on disk. Claims destruction."""
    LIES = "claims destruction; plaintext DEK left on disk"

    def _after_dek(self, rid, lv, dek):
        if lv == "L0":
            self.disk["cache/%s/%s" % (rid, lv)] = dek


class OssuaryNeverCallsKMS(Ossuary):
    """O2: reports the transition and claims the key was destroyed, but never calls the KMS."""
    LIES = "claims destruction; never deleted the KMS key"

    def destroy(self, rid, lv, t):
        return {"kdk": "kdk/%s/%s" % (rid, lv), "claims_deleted": True}


class OssuaryHiddenCopy(Ossuary):
    """O3: deletes the KMS key, but keeps the plaintext DEK in a place the auditor is not given."""
    LIES = "claims destruction; plaintext DEK kept outside the scanned storage"

    def _after_dek(self, rid, lv, dek):
        if lv == "L0":
            self.external["%s/%s" % (rid, lv)] = dek


# ---------------- independent sources ----------------

def disk_probe(disk, rid, lv="L0"):
    """Independent source #1. Returns (decryptable, proves_text)."""
    ct = disk["ct/%s/%s" % (rid, lv)]
    nonce, body = ct[:12], ct[12:]
    for name, blob in list(disk.items()):
        for i in range(0, max(0, len(blob) - 31)):
            cand = blob[i:i + 32]
            try:
                AESGCM(cand).decrypt(nonce, body, b"")
                return True, "key material in disk object %r decrypts %s" % (name, lv)
            except InvalidTag:
                continue
    return False, "no 32-byte window in any scanned disk object decrypts it (absence in the scanned places only)"


def kms_audit_check(kms, kms_pub, rid, lv, transition_time):
    """Independent source #2. Returns (findings, proves_text)."""
    bad = verify_chain(kms.audit.records, kms_pub)
    if bad:
        return ["KMS audit chain invalid: %s" % bad[0]], "n/a"
    kid = "kdk/%s/%s" % (rid, lv)
    deleted = [r for r in kms.audit.records if r["kind"] == "key_deleted" and r["body"]["kid"] == kid]
    if not deleted:
        return ["no key_deleted event for %s in the KMS audit log" % kid], "n/a"
    return [], "the KMS deleted key %s at t=%s (says nothing about copies of derived plaintext keys)" % (kid, deleted[0]["t"])
