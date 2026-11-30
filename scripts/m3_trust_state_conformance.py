"""Conformance checks for a customer-supplied durable trust-state CAS adapter.

The harness is an importable contract suite. Run it only against a dedicated
customer test namespace, never the production trust generation. Its result can
support independent backend review but is not production verification by itself.
"""

from __future__ import annotations

import datetime as dt
import copy
import hashlib
import re
import secrets
import uuid
from concurrent.futures import ThreadPoolExecutor

try:
    import m3_trust_state as trust_state
except ModuleNotFoundError:
    from scripts import m3_trust_state as trust_state


class ConformanceError(ValueError):
    pass


class _FaultingTransport:
    """Read-only test wrapper used to prove the client fails closed on bad reads."""

    def __init__(self, wrapped, *, fault: str, stale_receipt: dict | None = None):
        self.wrapped = wrapped
        self.fault = fault
        self.stale_receipt = stale_receipt
        self.last_request_id = None

    def identity(self):
        return self.wrapped.identity()

    def read_state(self, customer_id, namespace, transition_id, request_id):
        self.last_request_id = request_id
        if self.fault == "unavailable":
            raise OSError("injected isolated conformance outage")
        if self.fault == "replay":
            return self.stale_receipt
        receipt = self.wrapped.read_state(customer_id, namespace, transition_id, request_id)
        if self.fault == "corrupt":
            damaged = dict(receipt)
            damaged["configurationSha256"] = "f" * 64
            return damaged
        return receipt

    def compare_and_swap(self, request):
        return self.wrapped.compare_and_swap(request)


def run_conformance(*, transport_factory, customer_id: str, backend_identity: str,
                    endpoint_reference: str, attestation_public_key: bytes,
                    attestation_fingerprint: str, evidence_reference: str,
                    conformance_root_public_key: bytes, sign_conformance_configuration,
                    trust_policy_document: dict, trust_policy_signature: bytes,
                    trust_policy_root_public_key: bytes) -> dict:
    """Exercise isolated namespace, atomic CAS, restart, replay and lost-ack behavior.

    ``transport_factory(namespace)`` must return a customer adapter whose
    durable state survives closing that instance and opening a new one. The
    test namespace must be explicitly isolated by the customer backend.
    """
    namespace = f"kordex-conformance-{uuid.uuid4()}"
    if not endpoint_reference.startswith("https://") or not evidence_reference:
        raise ConformanceError("customer HTTPS endpoint and evidence reference are required")
    policy_tests = _verify_trust_policy_cases(trust_policy_document, trust_policy_signature,
                                              trust_policy_root_public_key, customer_id)

    clients_used = []

    def client():
        transport = transport_factory(namespace)
        identity = transport.identity()
        if (not isinstance(identity, dict) or identity.get("protocolVersion") != trust_state.PROTOCOL_VERSION
                or identity.get("customerId") != customer_id
                or identity.get("backendIdentity") != backend_identity
                or identity.get("namespace") != namespace
                or identity.get("endpointReference") != endpoint_reference):
            raise ConformanceError("adapter identity differs from the customer-approved isolated backend")
        current = trust_state.CustomerTrustStateClient(
            transport, customer_id=customer_id, backend_identity=backend_identity,
            namespace=namespace, attestation_public_key=attestation_public_key,
            attestation_fingerprint=attestation_fingerprint)
        clients_used.append(current)
        return current, transport

    def candidate(sequence: int, payload: str) -> dict:
        return {"schemaVersion": 1, "customerId": customer_id, "sequence": sequence,
                "trustState": {"backendIdentity": backend_identity, "namespace": namespace},
                "conformancePayload": payload}

    def advance(current, document):
        raw = trust_state.customer_trust.canonical_json(document)
        signature = sign_conformance_configuration(document)
        if not isinstance(signature, bytes):
            raise ConformanceError("conformance root signer must return detached signature bytes")
        try:
            trust_state.customer_trust.verify_signature(raw, signature, conformance_root_public_key)
        except trust_state.customer_trust.TrustError as error:
            raise ConformanceError("test trust configuration is not signed by the isolated conformance root") from error
        return current._advance_generation(document, hashlib.sha256(raw).hexdigest(),
                                           root_signature=signature,
                                           root_public_key=conformance_root_public_key)

    generation_one = candidate(1, secrets.token_hex(32))
    first_digest = hashlib.sha256(trust_state.canonical_json(generation_one)).hexdigest()
    initial_client, initial_transport = client()
    transition_id = hashlib.sha256(trust_state.canonical_json({
        "protocolVersion": trust_state.PROTOCOL_VERSION, "customerId": customer_id,
        "backendIdentity": backend_identity, "namespace": namespace,
        "targetSequence": 1, "targetDigest": first_digest,
    })).hexdigest()[:32]
    initial_request_id = secrets.token_hex(32)
    initial_receipt = initial_client._verify_receipt(
        initial_transport.read_state(customer_id, namespace, transition_id, initial_request_id),
        action="read-state", transition_id=transition_id, request_id=initial_request_id)
    invalid_root_client, invalid_root_transport = client()
    try:
        invalid_root_client._advance_generation(
            generation_one, first_digest, root_signature=b"\x00" * 64,
            root_public_key=conformance_root_public_key)
    except trust_state.TrustStateError:
        pass
    else:
        raise ConformanceError("unsigned or invalid-root-signed trust update was accepted")
    if invalid_root_client._read(transition_id)["sequence"] != 0:
        raise ConformanceError("invalid root signature changed durable trust state")
    unauthenticated_request = {"schemaVersion": 1, "protocolVersion": trust_state.PROTOCOL_VERSION,
        "action": "compare-and-swap", "customerId": customer_id, "backendIdentity": backend_identity,
        "namespace": namespace, "transitionId": transition_id, "requestId": secrets.token_hex(32),
        "expectedSequence": 0,
        "expectedConfigurationSha256": trust_state.EMPTY_DIGEST, "newSequence": 1,
        "newConfigurationSha256": first_digest, "configuration": generation_one,
        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
        "rootSignatureSha256": hashlib.sha256(b"\x00" * 64).hexdigest(),
        "rootSignature": (b"\x00" * 64).hex()}
    try:
        invalid_root_transport.compare_and_swap(unauthenticated_request)
    except Exception:
        pass
    else:
        raise ConformanceError("backend accepted an unauthenticated trust-state update request")
    if invalid_root_client._read(transition_id)["sequence"] != 0:
        raise ConformanceError("unauthenticated backend update changed durable trust state")
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(lambda _: advance(client()[0], generation_one), range(12)))
    if any(result.get("durable") is not True or result.get("configurationSha256") != first_digest for result in results):
        raise ConformanceError("concurrent identical trust generation did not converge on one durable digest")
    test_client, test_transport = client()
    for fault in ("unavailable", "replay", "corrupt"):
        faulty = _FaultingTransport(test_transport, fault=fault,
                                    stale_receipt=initial_receipt if fault == "replay" else None)
        guarded = trust_state.CustomerTrustStateClient(
            faulty, customer_id=customer_id, backend_identity=backend_identity, namespace=namespace,
            attestation_public_key=attestation_public_key, attestation_fingerprint=attestation_fingerprint)
        try:
            advance(guarded, generation_one)
        except trust_state.TrustStateError:
            pass
        else:
            raise ConformanceError(f"client accepted {fault} trust-state response")
        if fault == "replay" and faulty.last_request_id == initial_receipt["requestId"]:
            raise ConformanceError("replay test reused the original backend request challenge")
    try:
        test_client._advance_generation(generation_one, "0" * 64,
                                        root_signature=b"invalid",
                                        root_public_key=conformance_root_public_key)
    except trust_state.TrustStateError:
        pass
    else:
        raise ConformanceError("trust configuration digest mismatch was accepted")

    # A separate process/adapter instance must observe the committed generation.
    reopened, _ = client()
    if advance(reopened, generation_one).get("sequence") != 1:
        raise ConformanceError("trust generation did not survive adapter restart")

    generation_two = candidate(2, secrets.token_hex(32))
    second_digest = hashlib.sha256(trust_state.canonical_json(generation_two)).hexdigest()
    opened, _ = client()
    advance(opened, generation_two)
    stale, _ = client()
    try:
        advance(stale, generation_one)
    except trust_state.TrustStateError:
        pass
    else:
        raise ConformanceError("older signed trust generation was accepted after restart")
    # Exercise the backend's CAS directly. The public client correctly
    # short-circuits a same-sequence/different-digest candidate before it
    # reaches CAS, so using it here would only test the client. Send a valid,
    # root-signed alternate document for the already committed sequence and
    # require an authenticated conflict with no state change.
    reused, reused_transport = client()
    conflicting_generation_two = candidate(2, secrets.token_hex(32))
    conflicting_raw = trust_state.customer_trust.canonical_json(conflicting_generation_two)
    conflicting_digest = hashlib.sha256(conflicting_raw).hexdigest()
    conflicting_signature = sign_conformance_configuration(conflicting_generation_two)
    if not isinstance(conflicting_signature, bytes):
        raise ConformanceError("conformance root signer must return detached signature bytes")
    try:
        trust_state.customer_trust.verify_signature(
            conflicting_raw, conflicting_signature, conformance_root_public_key)
    except trust_state.customer_trust.TrustError as error:
        raise ConformanceError("same-sequence conflict candidate is not root-authorized") from error
    conflicting_operation_seed = {
        "protocolVersion": trust_state.OPERATION_PROTOCOL_VERSION,
        "backendIdentity": backend_identity,
        "customerId": customer_id,
        "expectedConfigurationSha256": second_digest,
        "expectedSequence": 2,
        "namespace": namespace,
        "newConfigurationSha256": conflicting_digest,
        "newSequence": 2,
        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
        "rootSignatureSha256": hashlib.sha256(conflicting_signature).hexdigest(),
    }
    conflicting_transition = hashlib.sha256(
        trust_state.canonical_json(conflicting_operation_seed)
    ).hexdigest()[:32]
    conflict_request = {
        "schemaVersion": 1, "protocolVersion": trust_state.PROTOCOL_VERSION,
        "action": "compare-and-swap", "customerId": customer_id,
        "backendIdentity": backend_identity, "namespace": namespace,
        "transitionId": conflicting_transition, "requestId": secrets.token_hex(32),
        "expectedSequence": 2,
        "expectedConfigurationSha256": second_digest, "newSequence": 2,
        "newConfigurationSha256": conflicting_digest,
        "configuration": conflicting_generation_two,
        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
        "rootSignatureSha256": hashlib.sha256(conflicting_signature).hexdigest(),
        "rootSignature": conflicting_signature.hex(),
    }
    conflict_receipt = reused_transport.compare_and_swap(conflict_request)
    conflict_body = reused._verify_receipt(
        conflict_receipt, action="compare-and-swap", transition_id=conflicting_transition,
        request_id=conflict_request["requestId"])
    if (conflict_body["status"] != "conflict" or conflict_body["sequence"] != 2
            or conflict_body["configurationSha256"] != second_digest):
        raise ConformanceError("backend accepted same-sequence trust configuration with a different digest")
    unchanged = reused._read(conflicting_transition)
    if unchanged["sequence"] != 2 or unchanged["configurationSha256"] != second_digest:
        raise ConformanceError("same-sequence/different-digest CAS changed durable trust state")

    # Commit operation A but deliberately drop its transport acknowledgement.
    # Advance operation B before resolving A so the suite proves the result is
    # historical and exact, rather than inferred from the current head.
    lost_ack_client, transport = client()
    lose_ack = getattr(transport, "lose_next_ack", None)
    if not callable(lose_ack):
        raise ConformanceError("adapter lacks isolated lost-ack injection required by the contract")
    lose_ack()
    generation_three = candidate(3, secrets.token_hex(32))
    generation_three_raw = trust_state.customer_trust.canonical_json(generation_three)
    generation_three_signature = sign_conformance_configuration(generation_three)
    if not isinstance(generation_three_signature, bytes):
        raise ConformanceError("conformance root signer must return detached signature bytes")
    try:
        trust_state.customer_trust.verify_signature(
            generation_three_raw, generation_three_signature, conformance_root_public_key)
    except trust_state.customer_trust.TrustError as error:
        raise ConformanceError("lost-ack candidate is not signed by the isolated conformance root") from error
    generation_three_digest = hashlib.sha256(generation_three_raw).hexdigest()
    generation_three_signature_sha = hashlib.sha256(generation_three_signature).hexdigest()
    operation_seed = {
        "protocolVersion": trust_state.OPERATION_PROTOCOL_VERSION,
        "backendIdentity": backend_identity,
        "customerId": customer_id,
        "expectedConfigurationSha256": second_digest,
        "expectedSequence": 2,
        "namespace": namespace,
        "newConfigurationSha256": generation_three_digest,
        "newSequence": 3,
        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
        "rootSignatureSha256": generation_three_signature_sha,
    }
    operation_id = hashlib.sha256(trust_state.canonical_json(operation_seed)).hexdigest()[:32]
    operation_payload = {key: value for key, value in operation_seed.items() if key != "protocolVersion"}
    operation_payload["operationId"] = operation_id
    operation_sha256 = hashlib.sha256(trust_state.canonical_json(operation_payload)).hexdigest()
    lost_ack_request_id = secrets.token_hex(32)
    lost_ack_request = {
        "schemaVersion": 1, "protocolVersion": trust_state.PROTOCOL_VERSION,
        "action": "compare-and-swap", "customerId": customer_id,
        "backendIdentity": backend_identity, "namespace": namespace,
        "transitionId": operation_id, "requestId": lost_ack_request_id,
        "expectedSequence": 2, "expectedConfigurationSha256": second_digest,
        "newSequence": 3, "newConfigurationSha256": generation_three_digest,
        "configuration": generation_three,
        "rootFingerprint": operation_seed["rootFingerprint"],
        "rootSignatureSha256": generation_three_signature_sha,
        "rootSignature": generation_three_signature.hex(),
    }
    try:
        transport.compare_and_swap(lost_ack_request)
    except Exception:
        # The adapter's isolated one-shot hook may only raise after the
        # backend durably commits; prove that below through a fresh receipt.
        pass
    else:
        raise ConformanceError("isolated lost-ack hook did not drop operation A's acknowledgement")

    generation_four = candidate(4, secrets.token_hex(32))
    advanced_by_b = advance(client()[0], generation_four)
    if advanced_by_b.get("sequence") != 4:
        raise ConformanceError("operation B did not commit after operation A lost its acknowledgement")
    resolved_a = lost_ack_client._resolve_operation(operation_id, operation_sha256)
    if (resolved_a.get("outcome") != "committed" or resolved_a.get("targetSequence") != 3
            or resolved_a.get("targetConfigurationSha256") != generation_three_digest
            or resolved_a.get("resultSequence") != 3
            or resolved_a.get("resultConfigurationSha256") != generation_three_digest
            or resolved_a.get("originalRequestId") != lost_ack_request_id):
        raise ConformanceError("operation A did not resolve to its exact historical commit after B advanced")

    # An invalid expected version must be an authenticated conflict and must
    # leave the durable generation unchanged.
    before = reopened._read(transition_id)
    rejected_document = generation_two
    rejected_raw = trust_state.customer_trust.canonical_json(rejected_document)
    rejected_signature = sign_conformance_configuration(rejected_document)
    rejected_transition = hashlib.sha256(trust_state.canonical_json({
        "protocolVersion": trust_state.OPERATION_PROTOCOL_VERSION,
        "backendIdentity": backend_identity, "customerId": customer_id,
        "expectedConfigurationSha256": trust_state.EMPTY_DIGEST, "expectedSequence": 0,
        "namespace": namespace, "newConfigurationSha256": second_digest,
        "newSequence": 2,
        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
        "rootSignatureSha256": hashlib.sha256(rejected_signature).hexdigest(),
    })).hexdigest()[:32]
    rejected_request = {"schemaVersion": 1, "protocolVersion": trust_state.PROTOCOL_VERSION,
                        "action": "compare-and-swap", "customerId": customer_id,
                        "backendIdentity": backend_identity, "namespace": namespace,
                        "transitionId": rejected_transition, "requestId": secrets.token_hex(32),
                        "expectedSequence": 0,
                        "expectedConfigurationSha256": trust_state.EMPTY_DIGEST,
                        "newSequence": 2, "newConfigurationSha256": second_digest,
                        "configuration": rejected_document,
                        "rootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
                        "rootSignatureSha256": hashlib.sha256(rejected_signature).hexdigest(),
                        "rootSignature": rejected_signature.hex()}
    conflict = test_transport.compare_and_swap(rejected_request)
    conflict_body = test_client._verify_receipt(conflict, action="compare-and-swap",
                                                transition_id=rejected_transition,
                                                request_id=rejected_request["requestId"])
    if conflict_body["status"] != "conflict" or conflict_body["sequence"] != before["sequence"]:
        raise ConformanceError("unauthorized stale-version update changed the durable trust state")

    test_names = ["initial-empty-generation", "invalid-root-signature-rejected",
                  "backend-unauthorized-trust-update-rejected",
                  "root-authorized-test-generation",
                  "valid-consecutive-generation", "concurrent-identical-cas", "restart-durability",
                  "generation-rollback", "sequence-digest-conflict", "request-challenge-replay-rejected",
                  "configuration-digest-mismatch",
                  "backend-unavailable-fail-closed", "stale-generation-rollback-rejected",
                  "corrupt-receipt-fail-closed",
                  "unauthorized-stale-cas-conflict",
                  "lost-ack-historical-operation-resolution-after-later-generation", "signed-audit-receipts"]
    audit_events = [event for current in clients_used for event in current.audit_events]
    audit_ids = [event["auditId"] for event in audit_events]
    base_audit_fields = {"action", "backendIdentity", "customerId", "namespace", "transitionId", "sequence",
                         "requestId", "configurationSha256", "auditId", "observedAt", "recordedAt",
                         "attestationFingerprint", "rootFingerprint", "rootSignatureSha256"}
    operation_audit_fields = {"operationId", "operationSha256", "outcome"}
    if (not audit_events or len(audit_ids) != len(set(audit_ids))
            or any(set(event) not in (base_audit_fields, base_audit_fields | operation_audit_fields)
                   for event in audit_events)
            or any((event["action"] == "resolve-operation") != ("operationId" in event)
                   for event in audit_events)
            or any(event.get("operationId") != event.get("transitionId")
                   or not re.fullmatch(r"[a-f0-9]{64}", event.get("operationSha256", ""))
                   or event.get("outcome") not in {"committed", "rejected"}
                   for event in audit_events if "operationId" in event)):
        raise ConformanceError("signed trust-state audit events are missing, duplicated, or incomplete")
    if not any(event.get("action") == "resolve-operation" and event.get("outcome") == "committed"
               for event in audit_events):
        raise ConformanceError("lost acknowledgement was not resolved with a signed historical operation receipt")
    result_document = {"passedTests": test_names, "trustPolicyTests": policy_tests,
                       "namespace": namespace,
                       "auditEvents": audit_events,
                       "conformanceRootFingerprint": trust_state.customer_trust.fingerprint(conformance_root_public_key),
                       "attestationFingerprint": attestation_fingerprint}
    result_digest = hashlib.sha256(trust_state.canonical_json(result_document)).hexdigest()
    reviewed = dt.datetime.now(dt.timezone.utc)
    candidate = {"schemaVersion": 2, "protocolVersion": trust_state.CONFORMANCE_PROTOCOL,
                 "customerId": customer_id, "backendIdentity": backend_identity,
                 "endpointReference": endpoint_reference, "conformanceNamespace": namespace,
                 "contractSuiteSha256": hashlib.sha256(trust_state.TRUST_STATE_CONFORMANCE_SUITE.read_bytes()).hexdigest(),
                 "resultsSha256": result_digest, "decision": "pending-independent-review",
                 "reviewerIdentity": "pending", "reviewedAt": reviewed.isoformat().replace("+00:00", "Z"),
                 "expiresAt": (reviewed + dt.timedelta(days=30)).isoformat().replace("+00:00", "Z"),
                 "evidenceReference": evidence_reference}
    return {"protocolVersion": trust_state.PROTOCOL_VERSION, "customerId": customer_id,
            "backendIdentity": backend_identity, "endpointReference": endpoint_reference,
            "namespace": namespace, "tests": test_names, "auditEvents": audit_events,
            "trustPolicyTests": policy_tests,
            "resultsSha256": result_digest,
            "conformanceRootFingerprint": result_document["conformanceRootFingerprint"],
            "conformanceReportCandidate": candidate, "backendContractChecks": "EXECUTED",
            "customerAdapterConformance": "NOT ESTABLISHED",
            "unitOrFixtureExecution": bool(re.match(r"(?i)^(fixture|synthetic|test)[-_:/.]", evidence_reference)),
            "productionTrustAccepted": False, "requiresIndependentReview": True}


def _verify_trust_policy_cases(document: dict, signature: bytes, root_public_key: bytes,
                               customer_id: str) -> list[str]:
    """Check root-signed policy and role rejection paths using owner-supplied material."""
    current = dt.datetime.now(dt.timezone.utc)
    raw = trust_state.customer_trust.canonical_json(document)
    try:
        trust_state.customer_trust.verify_signature(raw, signature, root_public_key)
        trust_state.customer_trust.validate_document(document, now=current)
    except trust_state.customer_trust.TrustError as error:
        raise ConformanceError("supplied trust-policy test input is not a current root-signed configuration") from error
    if document.get("customerId") != customer_id:
        raise ConformanceError("trust-policy test input is bound to another customer")
    tests = ["root-signed-policy-accepted"]
    try:
        trust_state.customer_trust.verify_signature(raw + b" ", signature, root_public_key)
    except trust_state.customer_trust.TrustError:
        tests.append("invalid-root-signature-rejected")
    else:
        raise ConformanceError("modified root-signed trust configuration was accepted")
    invalid_cases = [
        ("expired-trust-configuration-rejected", lambda candidate: candidate.update(
            expiresAt=(current - dt.timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))),
        ("expired-role-rejected", lambda candidate: candidate["keys"][0].update(
            validUntil=(current - dt.timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))),
        ("revoked-role-rejected", lambda candidate: candidate["keys"][0].update(
            revokedAt=(current - dt.timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))),
        ("duplicate-role-identity-rejected", lambda candidate: candidate["keys"].append(
            copy.deepcopy(candidate["keys"][0]))),
        ("signer-verifier-conflict-rejected", lambda candidate: candidate["releaseLockVerification"].update(
            verifierIdentity=candidate["releaseLockSigning"]["signerIdentity"],
            verifierFingerprint=candidate["releaseLockSigning"]["signerFingerprint"])),
        ("reviewer-signer-conflict-rejected", lambda candidate: candidate["trustState"].update(
            conformanceReviewerIdentity=candidate["releaseLockSigning"]["signerIdentity"])),
        ("expired-conformance-review-rejected", lambda candidate: candidate["trustState"].update(
            conformanceExpiresAt=(current - dt.timedelta(seconds=1)).isoformat().replace("+00:00", "Z"))),
        ("missing-trust-state-rejected", lambda candidate: candidate.pop("trustState")),
    ]
    for name, mutate in invalid_cases:
        candidate = copy.deepcopy(document)
        mutate(candidate)
        try:
            if not isinstance(candidate.get("trustState"), dict):
                raise trust_state.customer_trust.TrustError("durable trust state is required")
            trust_state.customer_trust.validate_document(candidate, now=current)
        except trust_state.customer_trust.TrustError:
            tests.append(name)
        else:
            raise ConformanceError(f"trust policy accepted invalid case: {name}")
    return tests
