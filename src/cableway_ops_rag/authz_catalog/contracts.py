"""Contracts for the dialog regulation catalog and overlap authorization adjudication.

This layer sits on top of ``license_acl_pruner`` and answers the product requirement:

* the maintenance dialog returns the *currently queryable* regulation list together with the
  exact certified-role status snapshot used for the decision;
* when a time-boxed temporary elevation overlaps the regular position rules, or a newly
  published edition overlaps the still-binding legacy rules, the system deterministically
  adjudicates per clause which regulation may be released;
* credential expiry / suspension / demotion / endorsement withdrawal moves a monotonic
  authorization generation and blocks or filters previously issued search results;
* edition publication updates position rules and immediately invalidates every cached
  adjudication.

The adjudication doctrine is ``RESTRICTION_UNION_SCOPED_ELEVATION_V1``:

1. credential validity (including the strict half-open certificate window and suspension)
   is a hard gate that no temporary grant can revive;
2. station/subsystem endorsements of the *standing* credential remain hard gates; a temporary
   elevation only raises the effective role rank inside its explicit scope and time box;
3. every restriction source simultaneously in force (clause base role, regular policy
   windows, legacy edition windows/roles inside the transition overlap) is unioned by
   max-role merge -- a new edition never silently drops an old restriction during overlap;
4. every decision records the authority layers that contributed and is cached under a key
   bound to config hash, credential fingerprint and authorization generation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from cableway_ops_rag.license_acl_pruner.contracts import (
    PolicyWindow,
    TechnicianCredential,
    WindowOverlapDiagnostic,
)

ADJUDICATION_POLICY_ID = "RESTRICTION_UNION_SCOPED_ELEVATION_V1"

# ---- credential status codes (reuse the ACL vocabulary where identical) ----
STATUS_CERT_VALID = "CERT_VALID"
STATUS_CERT_EXPIRED = "CERT_EXPIRED"
STATUS_CERT_SUSPENDED = "CERT_SUSPENDED"
STATUS_CERT_NOT_YET_VALID = "CERT_NOT_YET_VALID"
STATUS_UNKNOWN_ROLE = "UNKNOWN_ROLE_LEVEL"
STATUS_INVALID_CERT_WINDOW = "INVALID_CERT_WINDOW"

# ---- adjudication reason codes ----
REASON_ALLOWED_BASE = "ALLOWED_BY_BASE_CREDENTIAL"
REASON_ALLOWED_VIA_GRANT = "ALLOWED_VIA_TEMPORARY_ELEVATION"
REASON_CLAUSE_WINDOW_EXPIRED = "CLAUSE_WINDOW_EXPIRED"
REASON_STATION_DENIED = "STATION_SCOPE_DENIED"
REASON_SUBSYSTEM_MISSING = "SUBSYSTEM_ENDORSEMENT_MISSING"
REASON_ROLE_INSUFFICIENT = "ROLE_LEVEL_INSUFFICIENT"
REASON_LEGACY_OVERLAP = "LEGACY_RULE_OVERLAP_RESTRICTION"
REASON_GRANT_OUT_OF_WINDOW = "TEMP_ELEVATION_WINDOW_EXPIRED"
REASON_GRANT_REVOKED = "TEMP_ELEVATION_REVOKED"

# ---- overlap diagnostic kinds / resolutions ----
OVERLAP_TEMP_VS_REGULAR = "TEMP_ELEVATION_VS_REGULAR_RULE"
OVERLAP_NEW_VS_LEGACY = "NEW_EDITION_VS_LEGACY_RULE"
RESOLUTION_SCOPED_MAX_MERGE = "SCOPED_ROLE_MAX_MERGE"
RESOLUTION_RESTRICTION_UNION = "RESTRICTION_ROLE_MAX_UNION"

# ---- release revalidation codes ----
RELEASE_OK = "RELEASE_REVALIDATED_OK"
RELEASE_FILTERED = "RELEASE_REVALIDATED_FILTERED"
RELEASE_BLOCKED_CREDENTIAL = "OLD_RESULT_BLOCKED_CREDENTIAL_STATE"
RELEASE_INVALIDATED_EDITION = "OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE"
RELEASE_GENERATION_STALE = "AUTHZ_GENERATION_STALE"


@dataclass(frozen=True)
class CredentialStatusSnapshot:
    """Immutable stamp of the certified status actually used for one catalog decision."""

    tech_id: str
    name: str
    cert_no: str
    role_level: str
    role_label: str
    role_rank: int
    endorsed_stations: tuple[str, ...]
    endorsed_subsystems: tuple[str, ...]
    valid_from: str
    valid_until: str
    suspended: bool
    valid: bool
    status_code: str
    query_time_utc: str
    query_epoch: float
    credential_fingerprint: str
    credential_generation: int
    effective_role_level: str
    effective_role_rank: int
    active_grant_ids: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tech_id": self.tech_id,
            "name": self.name,
            "cert_no": self.cert_no,
            "role_level": self.role_level,
            "role_label": self.role_label,
            "role_rank": self.role_rank,
            "endorsed_stations": list(self.endorsed_stations),
            "endorsed_subsystems": list(self.endorsed_subsystems),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "suspended": self.suspended,
            "valid": self.valid,
            "status_code": self.status_code,
            "query_time_utc": self.query_time_utc,
            "query_epoch": self.query_epoch,
            "credential_fingerprint": self.credential_fingerprint,
            "credential_generation": self.credential_generation,
            "effective_role_level": self.effective_role_level,
            "effective_role_rank": self.effective_role_rank,
            "active_grant_ids": list(self.active_grant_ids),
        }


@dataclass(frozen=True)
class TemporaryElevationGrant:
    """Time-boxed emergency temporary role elevation (临时提级).

    The grant raises the technician's effective role rank only while
    ``effective_from <= query_epoch < effective_until`` and only for clauses inside
    ``scope_subsystems`` / ``scope_stations`` / ``clause_ids`` when those scopes are set.
    It never bypasses certificate validity, suspension or standing endorsements.
    """

    grant_id: str
    tech_id: str
    elevated_role: str
    effective_from: str
    effective_until: str
    scope_subsystems: tuple[str, ...] = ()
    scope_stations: tuple[str, ...] = ()
    clause_ids: tuple[str, ...] = ()
    authorized_by: str = ""
    grantor_role: str = "SAFETY_DIRECTOR"
    emergency_repair: bool = True
    reason: str = ""
    status: str = "ACTIVE"

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "TemporaryElevationGrant":
        return cls(
            grant_id=str(raw["grant_id"]),
            tech_id=str(raw["tech_id"]),
            elevated_role=str(raw["elevated_role"]),
            effective_from=str(raw["effective_from"]),
            effective_until=str(raw["effective_until"]),
            scope_subsystems=tuple(str(s) for s in raw.get("scope_subsystems", ())),
            scope_stations=tuple(str(s) for s in raw.get("scope_stations", ())),
            clause_ids=tuple(str(c) for c in raw.get("clause_ids", ())),
            authorized_by=str(raw.get("authorized_by", "")),
            grantor_role=str(raw.get("grantor_role", "SAFETY_DIRECTOR")),
            emergency_repair=bool(raw.get("emergency_repair", True)),
            reason=str(raw.get("reason", "")),
            status=str(raw.get("status", "ACTIVE")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "tech_id": self.tech_id,
            "elevated_role": self.elevated_role,
            "effective_from": self.effective_from,
            "effective_until": self.effective_until,
            "scope_subsystems": list(self.scope_subsystems),
            "scope_stations": list(self.scope_stations),
            "clause_ids": list(self.clause_ids),
            "authorized_by": self.authorized_by,
            "grantor_role": self.grantor_role,
            "emergency_repair": self.emergency_repair,
            "reason": self.reason,
            "status": self.status,
        }


@dataclass(frozen=True)
class LegacyRuleLayer:
    """Binding restrictions inherited from the previous edition during a transition overlap.

    The layer is active at ``query_epoch`` only when the half-open transition window
    ``[overlap_from, overlap_until)`` contains it; its embedded policy windows keep their
    own half-open validity, and ``clause_min_roles`` preserves the old edition's per-clause
    role floor (the case where the new edition relaxed a clause but the old rule still binds).
    """

    layer_id: str
    source_edition_id: str
    overlap_from: str
    overlap_until: str
    policy_windows: tuple[PolicyWindow, ...] = ()
    clause_min_roles: Mapping[str, str] = field(default_factory=dict)
    note: str = ""

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "LegacyRuleLayer":
        windows: list[PolicyWindow] = []
        for item in raw.get("policy_windows", raw.get("legacy_policy_windows", ())):
            if isinstance(item, PolicyWindow):
                windows.append(item)
            else:
                windows.append(
                    PolicyWindow(
                        window_id=str(item["window_id"]),
                        subsystem=str(item["subsystem"]),
                        min_role=str(item["min_role"]),
                        effective_from=str(item["effective_from"]),
                        effective_until=str(item["effective_until"]),
                    )
                )
        overrides = raw.get("clause_min_roles", raw.get("legacy_clause_min_roles", {}))
        return cls(
            layer_id=str(raw.get("layer_id") or raw.get("overlap_id") or f"LEGACY-{raw.get('previous_edition_id', 'ED')}"),
            source_edition_id=str(raw.get("source_edition_id") or raw.get("previous_edition_id", "")),
            overlap_from=str(raw.get("overlap_from", raw.get("effective_from", ""))),
            overlap_until=str(raw.get("overlap_until", raw.get("effective_until", ""))),
            policy_windows=tuple(windows),
            clause_min_roles={str(k): str(v) for k, v in dict(overrides).items()},
            note=str(raw.get("note", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "layer_id": self.layer_id,
            "source_edition_id": self.source_edition_id,
            "overlap_from": self.overlap_from,
            "overlap_until": self.overlap_until,
            "policy_windows": [
                {
                    "window_id": w.window_id,
                    "subsystem": w.subsystem,
                    "min_role": w.min_role,
                    "effective_from": w.effective_from,
                    "effective_until": w.effective_until,
                }
                for w in self.policy_windows
            ],
            "clause_min_roles": dict(self.clause_min_roles),
            "note": self.note,
        }


@dataclass(frozen=True)
class AuthorityOverlapDiagnostic:
    """A detected simultaneous-effect overlap between authority sources and its ruling."""

    overlap_type: str
    party_a: str
    party_b: str
    subsystem: str
    overlap_start_epoch: float
    overlap_end_epoch: float
    resolution: str
    reason_code: str = "AUTHORITY_OVERLAP_ADJUDICATED"

    def to_dict(self) -> dict[str, Any]:
        return {
            "overlap_type": self.overlap_type,
            "party_a": self.party_a,
            "party_b": self.party_b,
            "subsystem": self.subsystem,
            "overlap_start_epoch": self.overlap_start_epoch,
            "overlap_end_epoch": self.overlap_end_epoch,
            "resolution": self.resolution,
            "reason_code": self.reason_code,
        }


@dataclass(frozen=True)
class ClauseAdjudication:
    """System ruling for a single regulation clause during one catalog adjudication."""

    clause_id: str
    allowed: bool
    reason_code: str
    decision: str
    base_required_role: str
    effective_required_role: str
    effective_required_rank: int
    credential_role: str
    credential_role_rank: int
    effective_tech_role: str
    effective_tech_rank: int
    elevation_applied: bool
    applied_layer_ids: tuple[str, ...]
    restriction_layer_ids: tuple[str, ...]
    capability_layer_ids: tuple[str, ...]
    blocking_layer_id: str = ""
    station_matched: bool = False
    subsystem_matched: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "clause_id": self.clause_id,
            "allowed": self.allowed,
            "decision": self.decision,
            "reason_code": self.reason_code,
            "base_required_role": self.base_required_role,
            "effective_required_role": self.effective_required_role,
            "effective_required_rank": self.effective_required_rank,
            "credential_role": self.credential_role,
            "credential_role_rank": self.credential_role_rank,
            "effective_tech_role": self.effective_tech_role,
            "effective_tech_rank": self.effective_tech_rank,
            "elevation_applied": self.elevation_applied,
            "applied_layer_ids": list(self.applied_layer_ids),
            "restriction_layer_ids": list(self.restriction_layer_ids),
            "capability_layer_ids": list(self.capability_layer_ids),
            "blocking_layer_id": self.blocking_layer_id,
            "station_matched": self.station_matched,
            "subsystem_matched": self.subsystem_matched,
        }


@dataclass(frozen=True)
class AdjudicationResult:
    """Deterministic per-clause overlap adjudication for one technician/query instant."""

    adjudication_id: str
    policy_id: str
    edition_id: str
    config_hash: str
    query_time_utc: str
    query_epoch: float
    station_id: str
    credential_status: CredentialStatusSnapshot
    decisions: tuple[ClauseAdjudication, ...]
    eligible_clause_ids: tuple[str, ...]
    overlap_diagnostics: tuple[AuthorityOverlapDiagnostic, ...] = field(default_factory=tuple)
    window_overlaps: tuple[WindowOverlapDiagnostic, ...] = field(default_factory=tuple)
    active_grant_ids: tuple[str, ...] = field(default_factory=tuple)
    active_legacy_layer_ids: tuple[str, ...] = field(default_factory=tuple)
    authz_generation: int = 0
    cache_hit: bool = False

    @property
    def denied_decisions(self) -> tuple[ClauseAdjudication, ...]:
        return tuple(d for d in self.decisions if not d.allowed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "adjudication_id": self.adjudication_id,
            "policy_id": self.policy_id,
            "edition_id": self.edition_id,
            "config_hash": self.config_hash,
            "query_time_utc": self.query_time_utc,
            "query_epoch": self.query_epoch,
            "station_id": self.station_id,
            "credential_status": self.credential_status.to_dict(),
            "eligible_clause_ids": list(self.eligible_clause_ids),
            "decisions": [d.to_dict() for d in self.decisions],
            "denied_decisions": [d.to_dict() for d in self.denied_decisions],
            "overlap_diagnostics": [d.to_dict() for d in self.overlap_diagnostics],
            "window_overlaps": [
                {
                    "subsystem": w.subsystem,
                    "window_a": w.window_a,
                    "window_b": w.window_b,
                    "overlap_start_epoch": w.overlap_start_epoch,
                    "overlap_end_epoch": w.overlap_end_epoch,
                    "reason_code": w.reason_code,
                }
                for w in self.window_overlaps
            ],
            "active_grant_ids": list(self.active_grant_ids),
            "active_legacy_layer_ids": list(self.active_legacy_layer_ids),
            "authz_generation": self.authz_generation,
            "cache_hit": self.cache_hit,
        }


@dataclass(frozen=True)
class CatalogClauseEntry:
    """One row of the dialog-facing currently-queryable regulation list."""

    clause_id: str
    title: str
    subsystem: str
    station_scope: tuple[str, ...]
    base_min_role: str
    status: str
    allowed: bool
    reason_code: str
    decision: str
    effective_required_role: str
    effective_tech_role: str
    elevation_applied: bool
    applied_layer_ids: tuple[str, ...]
    blocking_layer_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "clause_id": self.clause_id,
            "title": self.title,
            "subsystem": self.subsystem,
            "station_scope": list(self.station_scope),
            "base_min_role": self.base_min_role,
            "status": self.status,
            "allowed": self.allowed,
            "reason_code": self.reason_code,
            "decision": self.decision,
            "effective_required_role": self.effective_required_role,
            "effective_tech_role": self.effective_tech_role,
            "elevation_applied": self.elevation_applied,
            "applied_layer_ids": list(self.applied_layer_ids),
            "blocking_layer_id": self.blocking_layer_id,
        }


@dataclass(frozen=True)
class RegulationCatalog:
    """The regulation list returned inside the maintenance dialogue plus the credential stamp."""

    catalog_id: str
    adjudication: AdjudicationResult
    entries: tuple[CatalogClauseEntry, ...]
    allowed_entries: tuple[CatalogClauseEntry, ...]
    temporary_grants: tuple[TemporaryElevationGrant, ...]
    legacy_layers: tuple[LegacyRuleLayer, ...]
    release_receipt: "IssuedRelease | None" = None
    version: int = 0

    @property
    def credential_status(self) -> CredentialStatusSnapshot:
        return self.adjudication.credential_status

    def to_dict(self) -> dict[str, Any]:
        adj = self.adjudication
        return {
            "catalog_id": self.catalog_id,
            "adjudication_id": adj.adjudication_id,
            "adjudication_policy": adj.policy_id,
            "edition_id": adj.edition_id,
            "version": self.version,
            "config_hash": adj.config_hash,
            "query_time_utc": adj.query_time_utc,
            "station_id": adj.station_id,
            "credential_status": adj.credential_status.to_dict(),
            "temporary_grants": [g.to_dict() for g in self.temporary_grants],
            "legacy_overlap_layers": [layer.to_dict() for layer in self.legacy_layers],
            "overlap_diagnostics": [d.to_dict() for d in adj.overlap_diagnostics],
            "window_overlaps": [
                {
                    "subsystem": w.subsystem,
                    "window_a": w.window_a,
                    "window_b": w.window_b,
                    "reason_code": w.reason_code,
                }
                for w in adj.window_overlaps
            ],
            "eligible_clause_ids": list(adj.eligible_clause_ids),
            "catalog": [e.to_dict() for e in self.allowed_entries],
            "all_entries": [e.to_dict() for e in self.entries],
            "decisions": [d.to_dict() for d in adj.decisions],
            "denied_clauses": [
                {"clause_id": d.clause_id, "reason_code": d.reason_code, "blocking_layer_id": d.blocking_layer_id}
                for d in adj.denied_decisions
            ],
            "summary": {
                "total_clauses": len(self.entries),
                "queryable_count": len(self.allowed_entries),
                "denied_count": len(adj.denied_decisions),
                "elevated_clause_count": sum(1 for d in adj.decisions if d.elevation_applied and d.allowed),
                "legacy_restricted_count": sum(
                    1 for d in adj.denied_decisions if d.reason_code == REASON_LEGACY_OVERLAP
                ),
                "credential_valid": adj.credential_status.valid,
                "credential_status_code": adj.credential_status.status_code,
                "cache_hit": adj.cache_hit,
                "authz_generation": adj.authz_generation,
            },
            "release_receipt": self.release_receipt.to_dict() if self.release_receipt else None,
        }


@dataclass(frozen=True)
class CredentialStateEvent:
    """Monotonic audit event for technician credential state mutations."""

    seq: int
    tech_id: str
    mutation: str
    reason: str
    generation: int
    at_utc: str
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "tech_id": self.tech_id,
            "mutation": self.mutation,
            "reason": self.reason,
            "generation": self.generation,
            "at_utc": self.at_utc,
            "detail": dict(self.detail),
        }


@dataclass(frozen=True)
class CredentialStateRecord:
    """Authoritative server-side technician state with monotonic authorization generation."""

    tech_id: str
    credential: TechnicianCredential
    generation: int
    updated_at_utc: str
    fingerprint: str

    def to_dict(self) -> dict[str, Any]:
        cred = self.credential
        return {
            "tech_id": self.tech_id,
            "generation": self.generation,
            "updated_at_utc": self.updated_at_utc,
            "credential_fingerprint": self.fingerprint,
            "credential": {
                "tech_id": cred.tech_id,
                "name": cred.name,
                "cert_no": cred.cert_no,
                "role_level": cred.role_level,
                "endorsed_stations": list(cred.endorsed_stations),
                "endorsed_subsystems": list(cred.endorsed_subsystems),
                "valid_from": cred.valid_from,
                "valid_until": cred.valid_until,
                "suspended": cred.suspended,
            },
        }


@dataclass(frozen=True)
class IssuedRelease:
    """An issued search-result/catalog release envelope bound to one authorization state.

    A dialog may present a previously returned result later; ``AuthzCatalogService
    .revalidate_release`` must re-check this envelope against the current credential state
    and active edition before any clause in it is released again.
    """

    release_id: str
    tech_id: str
    config_hash: str
    edition_id: str
    credential_fingerprint: str
    credential_generation: int
    eligible_clause_ids: tuple[str, ...]
    issued_at_utc: str
    station_id: str = ""
    catalog_digest: str = ""
    adjudication_id: str = ""

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> "IssuedRelease":
        return cls(
            release_id=str(raw["release_id"]),
            tech_id=str(raw["tech_id"]),
            config_hash=str(raw["config_hash"]),
            edition_id=str(raw.get("edition_id", "")),
            credential_fingerprint=str(raw.get("credential_fingerprint", "")),
            credential_generation=int(raw.get("credential_generation", 0)),
            eligible_clause_ids=tuple(str(c) for c in raw.get("eligible_clause_ids", ())),
            issued_at_utc=str(raw.get("issued_at_utc", "")),
            station_id=str(raw.get("station_id", "")),
            catalog_digest=str(raw.get("catalog_digest", "")),
            adjudication_id=str(raw.get("adjudication_id", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_id": self.release_id,
            "tech_id": self.tech_id,
            "config_hash": self.config_hash,
            "edition_id": self.edition_id,
            "credential_fingerprint": self.credential_fingerprint,
            "credential_generation": self.credential_generation,
            "eligible_clause_ids": list(self.eligible_clause_ids),
            "issued_at_utc": self.issued_at_utc,
            "station_id": self.station_id,
            "catalog_digest": self.catalog_digest,
            "adjudication_id": self.adjudication_id,
        }


@dataclass(frozen=True)
class ReleaseRevalidation:
    """Result of re-checking an old search result against current credential/edition state."""

    release_id: str
    releasable: bool
    reason_code: str
    status_code: str
    tech_id: str
    current_generation: int
    generation_changed: bool
    credential_fingerprint_changed: bool
    current_config_hash: str
    config_changed: bool
    authorized_clause_ids: tuple[str, ...]
    blocked_clause_ids: tuple[str, ...]
    clause_decisions: tuple[ClauseAdjudication, ...] = field(default_factory=tuple)
    revalidated_at_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "release_id": self.release_id,
            "releasable": self.releasable,
            "reason_code": self.reason_code,
            "status_code": self.status_code,
            "tech_id": self.tech_id,
            "current_generation": self.current_generation,
            "generation_changed": self.generation_changed,
            "credential_fingerprint_changed": self.credential_fingerprint_changed,
            "current_config_hash": self.current_config_hash,
            "config_changed": self.config_changed,
            "authorized_clause_ids": list(self.authorized_clause_ids),
            "blocked_clause_ids": list(self.blocked_clause_ids),
            "clause_decisions": [d.to_dict() for d in self.clause_decisions],
            "revalidated_at_utc": self.revalidated_at_utc,
        }
