from detectors import (
    detect_r1_admin_policy_attach,
    detect_r2_trust_policy_backdoor,
    detect_r3_audit_disabled,
    detect_r4_security_group_exposure,
    detect_r5_s3_public_access_weakening,
    detect_r6_compute_abuse,
)

DETECTORS = [
    detect_r1_admin_policy_attach,
    detect_r2_trust_policy_backdoor,
    detect_r3_audit_disabled,
    detect_r4_security_group_exposure,
    detect_r5_s3_public_access_weakening,
    detect_r6_compute_abuse,
]


def evaluate(normalized_event):
    results = []
    for detector in DETECTORS:
        result = detector(normalized_event)
        if result:
            results.append(result)
    return results