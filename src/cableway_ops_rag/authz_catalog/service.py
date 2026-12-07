"""Deterministic overlap adjudication, credential-state generations and release revalidation.

The service merges four simultaneously-effective authority sources for each clause:

* the standing technician credential (certificate window, suspension, role rank, endorsements);
* time-boxed temporary elevation grants (临时提级), which only raise the role rank inside scope;
* regular position policy windows (常规规则);
* legacy rule layers carried over from the previous edition during the transition overlap
  (新版 / 旧规则重叠期).

Restrictions are unioned by max-role merge; capabilities (grants) are max-merged as well but
can never relax a restriction or bypass the hard credential/endorsement gates.
"""

from __future__ import annotations

import hashlib
import json
import threading
import uuid
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence

from cableway_ops_rag.license_acl_pruner.contracts import (
    ROLE_RANK,
    PolicyWindow,
    TechnicianCredential,
)
from cableway_ops_rag.license_acl_pruner.service import (
    LicenseAclPruner,
    credential_fingerprint,
    is_in_half_open_window,
    parse_utc_timestamp,
)

from .contracts import (
    ADJUDICATION_POLICY_ID,
    OVERLAP_NEW_VS_LEGACY,
    OVERLAP_TEMP_VS_REGULAR,
    REASON_ALLOWED_BASE,
    REASON_ALLOWED_VIA_GRANT,
    REASON_CLAUSE_WINDOW_EXPIRED,
    REASON_LEGACY_OVERLAP,
    REASON_ROLE_INSUFFICIENT,
    REASON_STATION_DENIED,
    REASON_SUBSYSTEM_MISSING,
    RELEASE_BLOCKED_CREDENTIAL,
    RELEASE_FILTERED,
    RELEASE_INVALIDATED_EDITION,
    RELEASE_OK,
    RESOLUTION_RESTRICTION_UNION,
    RESOLUTION_SCOPED_MAX_MERGE,
    AdjudicationResult,
    AuthorityOverlapDiagnostic,
    CatalogClauseEntry,
    ClauseAdjudication,
    CredentialStateEvent,
    CredentialStateRecord,
    CredentialStatusSnapshot,
    IssuedRelease,
    LegacyRuleLayer,
    RegulationCatalog,
    ReleaseRevalidation,
    TemporaryElevationGrant,
)

DEFAULT_ROLE_LABELS: dict[str, str] = {
    "JUNIOR_TECH": "初级",
    "INTERMEDIATE_TECH": "中级",
    "SENIOR_TECH": "高级",
    "SAFETY_DIRECTOR": "安全总监",
}


def now_utc_text() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def coerce_policy_window(item: PolicyWindow | Mapping[str, Any]) -> PolicyWindow:
    if isinstance(item, PolicyWindow):
        return item
    return PolicyWindow(
        window_id=str(item["window_id"]),
        subsystem=str(item["subsystem"]),
        min_role=str(item["min_role"]),
        effective_from=str(item["effective_from"]),
        effective_until=str(item["effective_until"]),
    )


def coerce_grant(item: TemporaryElevationGrant | Mapping[str, Any]) -> TemporaryElevationGrant:
    return item if isinstance(item, TemporaryElevationGrant) else TemporaryElevationGrant.from_mapping(item)


def coerce_legacy_layer(item: LegacyRuleLayer | Mapping[str, Any]) -> LegacyRuleLayer:
    return item if isinstance(item, LegacyRuleLayer) else LegacyRuleLayer.from_mapping(item)


class CredentialStateRegistry:
    """Authoritative in-process technician credential state with monotonic generations.

    Every material mutation (suspension, reinstatement, demotion, endorsement add/remove)
    bumps ``generation`` and appends a tamper-evident-ish ordered event. The HTTP server is
    multi-threaded, so all mutations are serialized by a re-entrant lock.
    """

    def __init__(self, role_hierarchy: Mapping[str, int] | None = None) -> None:
        self.role_hierarchy = dict(role_hierarchy or ROLE_RANK)
        self._lock = threading.RLock()
        self._states: dict[str, CredentialStateRecord] = {}
        self._events: list[CredentialStateEvent] = []
        self._seq = 0

    def _append_event(
        self,
        tech_id: str,
        mutation: str,
        reason: str,
        generation: int,
        detail: Mapping[str, Any],
        at_utc: str | None = None,
    ) -> CredentialStateEvent:
        self._seq += 1
        event = CredentialStateEvent(
            seq=self._seq,
            tech_id=tech_id,
            mutation=mutation,
            reason=reason,
            generation=generation,
            at_utc=at_utc or now_utc_text(),
            detail=dict(detail),
        )
        self._events.append(event)
        return event

    def upsert(
        self,
        credential: TechnicianCredential,
        reason: str = "CREDENTIAL_STATE_REGISTERED",
        at_utc: str | None = None,
    ) -> CredentialStateRecord:
        """Register or replace the authoritative credential for a technician."""
        with self._lock:
            fp = credential_fingerprint(credential)
            ts = at_utc or now_utc_text()
            existing = self._states.get(credential.tech_id)
            if existing is None:
                generation = 1
                record = CredentialStateRecord(credential.tech_id, credential, generation, ts, fp)
                self._states[credential.tech_id] = record
                self._append_event(
                    credential.tech_id, "REGISTER", reason, generation,
                    {"fingerprint": fp, "role_level": credential.role_level}, ts,
                )
                return record
            if fp == existing.fingerprint and credential == existing.credential:
                return existing
            generation = existing.generation + 1
            record = CredentialStateRecord(credential.tech_id, credential, generation, ts, fp)
            self._states[credential.tech_id] = record
            self._append_event(
                credential.tech_id, "UPDATE", reason, generation,
                {"previous_fingerprint": existing.fingerprint, "fingerprint": fp,
                 "role_level": credential.role_level, "suspended": credential.suspended},
                ts,
            )
            return record

    def get(self, tech_id: str) -> CredentialStateRecord | None:
        with self._lock:
            return self._states.get(tech_id)

    def require(self, tech_id: str) -> CredentialStateRecord:
        record = self.get(tech_id)
        if record is None:
            raise KeyError(f"No authoritative credential state registered for technician {tech_id}")
        return record

    def list_records(self) -> tuple[CredentialStateRecord, ...]:
        with self._lock:
            return tuple(self._states[tech_id] for tech_id in sorted(self._states))

    def list_events(self, tech_id: str | None = None) -> tuple[CredentialStateEvent, ...]:
        with self._lock:
            if tech_id is None:
                return tuple(self._events)
            return tuple(e for e in self._events if e.tech_id == tech_id)

    def _mutate(
        self,
        tech_id: str,
        mutation: str,
        reason: str,
        transform: Any,
        detail: Mapping[str, Any] | None = None,
    ) -> CredentialStateRecord:
        with self._lock:
            existing = self.require(tech_id)
            new_cred = transform(existing.credential)
            if new_cred.role_level not in self.role_hierarchy:
                raise ValueError(f"Unknown role_level {new_cred.role_level!r} for technician {tech_id}")
            fp = credential_fingerprint(new_cred)
            generation = existing.generation + 1
            ts = now_utc_text()
            record = CredentialStateRecord(tech_id, new_cred, generation, ts, fp)
            self._states[tech_id] = record
            self._append_event(tech_id, mutation, reason, generation, dict(detail or {}), ts)
            return record

    def suspend(self, tech_id: str, reason: str = "TECHNICIAN_SUSPENDED") -> CredentialStateRecord:
        return self._mutate(
            tech_id, "SUSPEND", reason,
            lambda c: replace(c, suspended=True),
            {"suspended": True},
        )

    def reinstate(self, tech_id: str, reason: str = "TECHNICIAN_REINSTATED") -> CredentialStateRecord:
        return self._mutate(
            tech_id, "REINSTATE", reason,
            lambda c: replace(c, suspended=False),
            {"suspended": False},
        )

    def demote(self, tech_id: str, new_role: str, reason: str = "TECHNICIAN_DEMOTED") -> CredentialStateRecord:
        if new_role not in self.role_hierarchy:
            raise ValueError(f"Unknown role_level {new_role!r}; allowed: {sorted(self.role_hierarchy)}")

        def _demote(c: TechnicianCredential) -> TechnicianCredential:
            if self.role_hierarchy[new_role] > self.role_hierarchy.get(c.role_level, -1):
                raise ValueError(
                    f"demote() requires a lower rank than {c.role_level}; got {new_role}"
                )
            return replace(c, role_level=new_role)

        return self._mutate(tech_id, "DEMOTE", reason, _demote, {"new_role": new_role})

    def revoke_endorsement(
        self,
        tech_id: str,
        kind: str,
        value: str,
        reason: str = "ENDORSEMENT_REVOKED",
    ) -> CredentialStateRecord:
        if kind not in ("subsystem", "station"):
            raise ValueError("kind must be 'subsystem' or 'station'")
        field = "endorsed_subsystems" if kind == "subsystem" else "endorsed_stations"

        def _revoke(c: TechnicianCredential) -> TechnicianCredential:
            current = tuple(getattr(c, field))
            if value not in current:
                raise KeyError(f"Technician {tech_id} has no {kind} endorsement {value!r}")
            return replace(c, **{field: tuple(item for item in current if item != value)})

        return self._mutate(tech_id, f"REVOKE_{kind.upper()}_ENDORSEMENT", reason, _revoke,
                            {"kind": kind, "value": value})

    def add_endorsement(self, tech_id: str, kind: str, value: str, reason: str = "ENDORSEMENT_ADDED") -> CredentialStateRecord:
        if kind not in ("subsystem", "station"):
            raise ValueError("kind must be 'subsystem' or 'station'")
        field = "endorsed_subsystems" if kind == "subsystem" else "endorsed_stations"

        def _add(c: TechnicianCredential) -> TechnicianCredential:
            current = tuple(getattr(c, field))
            if value in current:
                return c
            return replace(c, **{field: current + (value,)})

        return self._mutate(tech_id, f"ADD_{kind.upper()}_ENDORSEMENT", reason, _add,
                            {"kind": kind, "value": value})


class TemporaryGrantRegistry:
    """Store for registered temporary elevation grants (临时提级授权单)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._grants: dict[str, TemporaryElevationGrant] = {}

    def upsert(self, grant: TemporaryElevationGrant | Mapping[str, Any]) -> TemporaryElevationGrant:
        grant = coerce_grant(grant)
        with self._lock:
            self._grants[grant.grant_id] = grant
            return grant

    def revoke(self, grant_id: str, reason: str = "TEMP_ELEVATION_REVOKED") -> TemporaryElevationGrant:
        with self._lock:
            existing = self._grants.get(grant_id)
            if existing is None:
                raise KeyError(f"Unknown temporary elevation grant {grant_id}")
            updated = replace(existing, status="REVOKED", reason=f"{existing.reason}; {reason}")
            self._grants[grant_id] = updated
            return updated

    def get(self, grant_id: str) -> TemporaryElevationGrant | None:
        with self._lock:
            return self._grants.get(grant_id)

    def list_grants(self) -> tuple[TemporaryElevationGrant, ...]:
        with self._lock:
            return tuple(self._grants[gid] for gid in sorted(self._grants))

    def active_for(self, tech_id: str, query_epoch: float) -> tuple[TemporaryElevationGrant, ...]:
        with self._lock:
            out: list[TemporaryElevationGrant] = []
            for grant in self._grants.values():
                if grant.tech_id != tech_id or grant.status != "ACTIVE":
                    continue
                try:
                    start = parse_utc_timestamp(grant.effective_from)
                    end = parse_utc_timestamp(grant.effective_until)
                except ValueError:
                    continue
                if is_in_half_open_window(query_epoch, start, end):
                    out.append(grant)
            return tuple(sorted(out, key=lambda g: (g.effective_from, g.grant_id)))


class OverlapAdjudicator:
    """Deterministic per-clause ruling over overlapping authority sources."""

    POLICY_ID = ADJUDICATION_POLICY_ID

    def __init__(
        self,
        role_hierarchy: Mapping[str, int] | None = None,
        role_labels: Mapping[str, str] | None = None,
        pruner: LicenseAclPruner | None = None,
    ) -> None:
        self.role_hierarchy = dict(role_hierarchy or ROLE_RANK)
        self.role_labels = dict(role_labels or DEFAULT_ROLE_LABELS)
        self.pruner = pruner or LicenseAclPruner(self.role_hierarchy)
        self._cache: dict[str, AdjudicationResult] = {}
        self._cache_meta: dict[str, tuple[str, str]] = {}
        self.invalidation_log: list[dict[str, str]] = []
        self._lock = threading.RLock()

    # ---- cache / invalidation -------------------------------------------------
    def invalidate_edition(self, config_hash: str, edition_id: str = "", reason: str = "") -> int:
        """Drop every cached adjudication bound to the previous edition/config."""
        with self._lock:
            cleared = len(self._cache)
            self._cache.clear()
            self._cache_meta.clear()
            self.invalidation_log.append({
                "config_hash": config_hash,
                "edition_id": edition_id,
                "reason": reason,
                "cleared_entries": str(cleared),
                "component": "overlap_adjudicator",
            })
            return cleared

    def invalidate_technician(self, tech_id: str, reason: str = "CREDENTIAL_STATE_CHANGED") -> int:
        """Drop cached adjudications for one technician after a standing-state mutation."""
        with self._lock:
            keys = [key for key, (tid, _h) in self._cache_meta.items() if tid == tech_id]
            for key in keys:
                self._cache.pop(key, None)
                self._cache_meta.pop(key, None)
            self.invalidation_log.append({
                "config_hash": "",
                "edition_id": "",
                "reason": reason,
                "tech_id": tech_id,
                "cleared_entries": str(len(keys)),
                "component": "overlap_adjudicator",
            })
            return len(keys)

    # ---- status snapshot ------------------------------------------------------
    def build_credential_status(
        self,
        credential: TechnicianCredential,
        query_time_utc: str,
        query_epoch: float,
        fingerprint: str,
        generation: int,
        active_grants: Sequence[TemporaryElevationGrant] = (),
    ) -> CredentialStatusSnapshot:
        valid, status_code = self.pruner.validate_credential(credential, query_epoch)
        base_rank = self.role_hierarchy.get(credential.role_level, -1)
        eff_role = credential.role_level
        eff_rank = base_rank
        for grant in active_grants:
            grant_rank = self.role_hierarchy.get(grant.elevated_role, -1)
            if grant_rank > eff_rank:
                eff_rank = grant_rank
                eff_role = grant.elevated_role
        return CredentialStatusSnapshot(
            tech_id=credential.tech_id,
            name=credential.name,
            cert_no=credential.cert_no,
            role_level=credential.role_level,
            role_label=self.role_labels.get(credential.role_level, credential.role_level),
            role_rank=base_rank,
            endorsed_stations=tuple(credential.endorsed_stations),
            endorsed_subsystems=tuple(credential.endorsed_subsystems),
            valid_from=credential.valid_from,
            valid_until=credential.valid_until,
            suspended=bool(credential.suspended),
            valid=valid,
            status_code=status_code,
            query_time_utc=query_time_utc,
            query_epoch=query_epoch,
            credential_fingerprint=fingerprint,
            credential_generation=int(generation),
            effective_role_level=eff_role,
            effective_role_rank=eff_rank,
            active_grant_ids=tuple(g.grant_id for g in active_grants),
        )

    # ---- overlap diagnostics --------------------------------------------------
    def detect_authority_overlaps(
        self,
        credential: TechnicianCredential,
        query_epoch: float,
        grants: Sequence[TemporaryElevationGrant],
        windows: Sequence[PolicyWindow],
        legacy_layers: Sequence[LegacyRuleLayer],
        current_edition_id: str = "",
    ) -> tuple[AuthorityOverlapDiagnostic, ...]:
        diags: list[AuthorityOverlapDiagnostic] = []

        def _interval_overlap(a_start: float, a_end: float, b_start: float, b_end: float) -> tuple[float, float] | None:
            start = max(a_start, b_start)
            end = min(a_end, b_end)
            return (start, end) if start < end else None

        # 1) Temporary elevation vs every simultaneously active restriction window
        #    (regular policy windows and legacy edition windows alike).
        restriction_windows: list[tuple[str, PolicyWindow]] = [
            (w.window_id, w) for w in windows
        ]
        for layer in legacy_layers:
            if not self._layer_active(layer, query_epoch):
                continue
            for w in layer.policy_windows:
                if is_in_half_open_window(query_epoch, parse_utc_timestamp(w.effective_from),
                                          parse_utc_timestamp(w.effective_until)):
                    restriction_windows.append((f"{layer.layer_id}:{w.window_id}", w))

        for grant in sorted(grants, key=lambda g: g.grant_id):
            if grant.tech_id != credential.tech_id or grant.status != "ACTIVE":
                continue
            try:
                g_start = parse_utc_timestamp(grant.effective_from)
                g_end = parse_utc_timestamp(grant.effective_until)
            except ValueError:
                continue
            covered_subs = set(grant.scope_subsystems) if grant.scope_subsystems else set(credential.endorsed_subsystems)
            for party_b, win in restriction_windows:
                if win.subsystem not in covered_subs:
                    continue
                try:
                    w_start = parse_utc_timestamp(win.effective_from)
                    w_end = parse_utc_timestamp(win.effective_until)
                except ValueError:
                    continue
                overlap = _interval_overlap(g_start, g_end, w_start, w_end)
                if overlap is None:
                    continue
                diags.append(
                    AuthorityOverlapDiagnostic(
                        overlap_type=OVERLAP_TEMP_VS_REGULAR,
                        party_a=grant.grant_id,
                        party_b=party_b,
                        subsystem=win.subsystem,
                        overlap_start_epoch=overlap[0],
                        overlap_end_epoch=overlap[1],
                        resolution=RESOLUTION_SCOPED_MAX_MERGE,
                    )
                )

        # 2) New edition vs legacy rule layer during the transition overlap.
        for layer in sorted(legacy_layers, key=lambda l: l.layer_id):
            if not self._layer_active(layer, query_epoch):
                continue
            try:
                l_start = parse_utc_timestamp(layer.overlap_from) if layer.overlap_from else query_epoch
                l_end = parse_utc_timestamp(layer.overlap_until)
            except ValueError:
                continue
            subsystems = {w.subsystem for w in layer.policy_windows}
            if layer.clause_min_roles:
                subsystems.add("*")
            if not subsystems:
                subsystems.add("*")
            for subsystem in sorted(subsystems):
                diags.append(
                    AuthorityOverlapDiagnostic(
                        overlap_type=OVERLAP_NEW_VS_LEGACY,
                        party_a=current_edition_id or "NEW_EDITION",
                        party_b=layer.layer_id,
                        subsystem=subsystem,
                        overlap_start_epoch=l_start,
                        overlap_end_epoch=l_end,
                        resolution=RESOLUTION_RESTRICTION_UNION,
                    )
                )
        return tuple(diags)

    @staticmethod
    def _layer_active(layer: LegacyRuleLayer, query_epoch: float) -> bool:
        try:
            end = parse_utc_timestamp(layer.overlap_until)
            start = parse_utc_timestamp(layer.overlap_from) if layer.overlap_from else float("-inf")
        except ValueError:
            return False
        if end <= start:
            return False
        return start <= query_epoch < end

    # ---- core adjudication -----------------------------------------------------
    def adjudicate(
        self,
        clauses: Sequence[Mapping[str, Any]],
        credential: TechnicianCredential,
        station_id: str,
        query_time_utc: str,
        edition_id: str,
        config_hash: str,
        policy_windows: Sequence[PolicyWindow | Mapping[str, Any]] = (),
        temporary_grants: Sequence[TemporaryElevationGrant | Mapping[str, Any]] = (),
        legacy_layers: Sequence[LegacyRuleLayer | Mapping[str, Any]] = (),
        credential_generation: int = 0,
        use_cache: bool = True,
    ) -> AdjudicationResult:
        """Rule every clause with the deterministic overlap merge doctrine."""
        q_epoch = parse_utc_timestamp(query_time_utc)
        windows = tuple(coerce_policy_window(w) for w in policy_windows)
        grants_all = tuple(coerce_grant(g) for g in temporary_grants)
        layers = tuple(coerce_legacy_layer(l) for l in legacy_layers)

        active_grants = tuple(
            g for g in grants_all
            if g.tech_id == credential.tech_id and g.status == "ACTIVE"
            and is_in_half_open_window(
                q_epoch, parse_utc_timestamp(g.effective_from), parse_utc_timestamp(g.effective_until)
            )
        )
        active_layers = tuple(layer for layer in layers if self._layer_active(layer, q_epoch))
        fp = credential_fingerprint(credential)

        cache_key = ""
        if use_cache:
            cache_payload = {
                "config_hash": config_hash,
                "edition_id": edition_id,
                "tech_id": credential.tech_id,
                "station_id": station_id,
                "query_epoch": q_epoch,
                "credential_fingerprint": fp,
                "credential_generation": int(credential_generation),
                "windows": [w.__dict__ for w in windows],
                "grants": [g.to_dict() for g in grants_all],
                "legacy_layers": [l.to_dict() for l in layers],
                "clauses": [dict(c) for c in clauses],
                "policy": self.POLICY_ID,
            }
            cache_key = sha256_hex(canonical_json(cache_payload))
            with self._lock:
                cached = self._cache.get(cache_key)
                if cached is not None:
                    return replace(cached, cache_hit=True)

        status = self.build_credential_status(
            credential, query_time_utc, q_epoch, fp, credential_generation, active_grants
        )
        window_overlaps = tuple(self.pruner.detect_window_overlaps(windows))
        authority_overlaps = self.detect_authority_overlaps(
            credential, q_epoch, active_grants, windows, layers, current_edition_id=edition_id
        )

        base_rank = self.role_hierarchy.get(credential.role_level, -1)
        decisions: list[ClauseAdjudication] = []
        eligible: list[str] = []

        for clause in clauses:
            cid = str(clause.get("clause_id", ""))
            subsystem = str(clause.get("subsystem", ""))
            clause_stations = tuple(str(s) for s in clause.get("station_scope", ()))
            base_role = str(clause.get("min_role", "SAFETY_DIRECTOR"))

            # --- restriction union: every active source contributes a role floor ----
            # contributor: (rank, role, layer_id, order, is_legacy)
            contributors: list[tuple[int, str, str, int, bool]] = [
                (self.role_hierarchy.get(base_role, 999), base_role, f"CLAUSE_BASE:{cid}", 0, False)
            ]
            restriction_ids: list[str] = [f"CLAUSE_BASE:{cid}"]
            for win in sorted(windows, key=lambda w: (w.window_id, w.subsystem)):
                if win.subsystem != subsystem:
                    continue
                w_start = parse_utc_timestamp(win.effective_from)
                w_end = parse_utc_timestamp(win.effective_until)
                if is_in_half_open_window(q_epoch, w_start, w_end):
                    restriction_ids.append(win.window_id)
                    contributors.append((
                        self.role_hierarchy.get(win.min_role, 999), win.min_role, win.window_id, 1, False,
                    ))
            for layer in sorted(active_layers, key=lambda l: l.layer_id):
                if cid in layer.clause_min_roles:
                    legacy_role = layer.clause_min_roles[cid]
                    layer_ref = f"{layer.layer_id}:CLAUSE_ROLE:{cid}"
                    restriction_ids.append(layer_ref)
                    contributors.append((
                        self.role_hierarchy.get(legacy_role, 999), legacy_role, layer_ref, 2, True,
                    ))
                for win in sorted(layer.policy_windows, key=lambda w: w.window_id):
                    if win.subsystem != subsystem:
                        continue
                    w_start = parse_utc_timestamp(win.effective_from)
                    w_end = parse_utc_timestamp(win.effective_until)
                    if is_in_half_open_window(q_epoch, w_start, w_end):
                        layer_ref = f"{layer.layer_id}:{win.window_id}"
                        restriction_ids.append(layer_ref)
                        contributors.append((
                            self.role_hierarchy.get(win.min_role, 999), win.min_role, layer_ref, 3, True,
                        ))

            req_rank, req_role, blocking_layer, _order, decisive_legacy = max(
                contributors, key=lambda item: item[0]
            )

            # --- capability merge: scoped temporary elevation raises effective rank --
            tech_rank = base_rank
            tech_role = credential.role_level
            capability_ids: list[str] = []
            elevation_applied = False
            for grant in sorted(active_grants, key=lambda g: g.grant_id):
                if grant.scope_subsystems and subsystem not in grant.scope_subsystems:
                    continue
                if grant.scope_stations and station_id not in grant.scope_stations:
                    continue
                if grant.clause_ids and cid not in grant.clause_ids:
                    continue
                capability_ids.append(grant.grant_id)
                grant_rank = self.role_hierarchy.get(grant.elevated_role, -1)
                elevation_applied = True
                if grant_rank > tech_rank:
                    tech_rank = grant_rank
                    tech_role = grant.elevated_role

            station_matched = (
                not clause_stations
                or (station_id in clause_stations and station_id in credential.endorsed_stations)
            )
            subsystem_matched = subsystem in credential.endorsed_subsystems

            allowed = False
            reason = ""
            decision = "DENIED"
            blocking = ""

            if not status.valid:
                reason = status.status_code
                blocking = "CREDENTIAL_GATE"
            else:
                c_from = clause.get("effective_from")
                c_until = clause.get("effective_until")
                clause_window_ok = True
                if c_from and c_until:
                    clause_window_ok = is_in_half_open_window(
                        q_epoch, parse_utc_timestamp(str(c_from)), parse_utc_timestamp(str(c_until))
                    )
                if not clause_window_ok:
                    reason = REASON_CLAUSE_WINDOW_EXPIRED
                    blocking = f"CLAUSE_WINDOW:{cid}"
                elif not station_matched:
                    reason = REASON_STATION_DENIED
                    blocking = "STATION_ENDORSEMENT"
                elif not subsystem_matched:
                    reason = REASON_SUBSYSTEM_MISSING
                    blocking = "SUBSYSTEM_ENDORSEMENT"
                elif tech_rank < req_rank:
                    blocking = blocking_layer
                    if decisive_legacy:
                        reason = REASON_LEGACY_OVERLAP
                    else:
                        reason = REASON_ROLE_INSUFFICIENT
                else:
                    allowed = True
                    decision = "ALLOWED"
                    reason = REASON_ALLOWED_VIA_GRANT if (
                        elevation_applied and tech_rank > base_rank
                    ) else REASON_ALLOWED_BASE

            if allowed:
                eligible.append(cid)

            decisions.append(
                ClauseAdjudication(
                    clause_id=cid,
                    allowed=allowed,
                    reason_code=reason,
                    decision=decision,
                    base_required_role=base_role,
                    effective_required_role=req_role,
                    effective_required_rank=req_rank,
                    credential_role=credential.role_level,
                    credential_role_rank=base_rank,
                    effective_tech_role=tech_role,
                    effective_tech_rank=tech_rank,
                    elevation_applied=elevation_applied,
                    applied_layer_ids=tuple(dict.fromkeys(restriction_ids + capability_ids)),
                    restriction_layer_ids=tuple(dict.fromkeys(restriction_ids)),
                    capability_layer_ids=tuple(capability_ids),
                    blocking_layer_id=blocking,
                    station_matched=station_matched,
                    subsystem_matched=subsystem_matched,
                )
            )

        result = AdjudicationResult(
            adjudication_id=f"ADJ-{uuid.uuid4().hex[:16].upper()}",
            policy_id=self.POLICY_ID,
            edition_id=edition_id,
            config_hash=config_hash,
            query_time_utc=query_time_utc,
            query_epoch=q_epoch,
            station_id=station_id,
            credential_status=status,
            decisions=tuple(decisions),
            eligible_clause_ids=tuple(eligible),
            overlap_diagnostics=authority_overlaps,
            window_overlaps=window_overlaps,
            active_grant_ids=status.active_grant_ids,
            active_legacy_layer_ids=tuple(l.layer_id for l in active_layers),
            authz_generation=int(credential_generation),
            cache_hit=False,
        )
        if use_cache and cache_key:
            with self._lock:
                self._cache[cache_key] = result
                self._cache_meta[cache_key] = (credential.tech_id, config_hash)
        return result

    def build_catalog(
        self,
        clauses: Sequence[Mapping[str, Any]],
        credential: TechnicianCredential,
        station_id: str,
        query_time_utc: str,
        edition_id: str,
        config_hash: str,
        version: int = 0,
        policy_windows: Sequence[PolicyWindow | Mapping[str, Any]] = (),
        temporary_grants: Sequence[TemporaryElevationGrant | Mapping[str, Any]] = (),
        legacy_layers: Sequence[LegacyRuleLayer | Mapping[str, Any]] = (),
        credential_generation: int = 0,
        issue_release: bool = True,
    ) -> RegulationCatalog:
        """Adjudicate and project the dialog-facing regulation catalog with a release receipt."""
        adjudication = self.adjudicate(
            clauses=clauses,
            credential=credential,
            station_id=station_id,
            query_time_utc=query_time_utc,
            edition_id=edition_id,
            config_hash=config_hash,
            policy_windows=policy_windows,
            temporary_grants=temporary_grants,
            legacy_layers=legacy_layers,
            credential_generation=credential_generation,
        )
        clause_map = {str(c.get("clause_id", "")): c for c in clauses}
        entries: list[CatalogClauseEntry] = []
        for decision in adjudication.decisions:
            clause = clause_map.get(decision.clause_id, {})
            entries.append(
                CatalogClauseEntry(
                    clause_id=decision.clause_id,
                    title=str(clause.get("title", "")),
                    subsystem=str(clause.get("subsystem", "")),
                    station_scope=tuple(str(s) for s in clause.get("station_scope", ())),
                    base_min_role=str(clause.get("min_role", "")),
                    status=str(clause.get("status", "ACTIVE")),
                    allowed=decision.allowed,
                    reason_code=decision.reason_code,
                    decision=decision.decision,
                    effective_required_role=decision.effective_required_role,
                    effective_tech_role=decision.effective_tech_role,
                    elevation_applied=decision.elevation_applied,
                    applied_layer_ids=decision.applied_layer_ids,
                    blocking_layer_id=decision.blocking_layer_id,
                )
            )
        grants = tuple(coerce_grant(g) for g in temporary_grants)
        layers = tuple(coerce_legacy_layer(l) for l in legacy_layers)
        release: IssuedRelease | None = None
        if issue_release:
            digest_payload = canonical_json({
                "config_hash": config_hash,
                "credential_fingerprint": adjudication.credential_status.credential_fingerprint,
                "generation": adjudication.authz_generation,
                "eligible": list(adjudication.eligible_clause_ids),
            })
            release = IssuedRelease(
                release_id=f"REL-{uuid.uuid4().hex[:16].upper()}",
                tech_id=credential.tech_id,
                config_hash=config_hash,
                edition_id=edition_id,
                credential_fingerprint=adjudication.credential_status.credential_fingerprint,
                credential_generation=int(credential_generation),
                eligible_clause_ids=adjudication.eligible_clause_ids,
                issued_at_utc=now_utc_text(),
                station_id=station_id,
                catalog_digest=sha256_hex(digest_payload)[:24],
                adjudication_id=adjudication.adjudication_id,
            )
        return RegulationCatalog(
            catalog_id=f"CAT-{uuid.uuid4().hex[:16].upper()}",
            adjudication=adjudication,
            entries=tuple(entries),
            allowed_entries=tuple(e for e in entries if e.allowed),
            temporary_grants=grants,
            legacy_layers=layers,
            release_receipt=release,
            version=int(version),
        )


class AuthzCatalogService:
    """Facade combining the state registry, grant registry, adjudicator and release gate."""

    def __init__(
        self,
        role_hierarchy: Mapping[str, int] | None = None,
        role_labels: Mapping[str, str] | None = None,
        pruner: LicenseAclPruner | None = None,
        credential_registry: CredentialStateRegistry | None = None,
        grant_registry: TemporaryGrantRegistry | None = None,
    ) -> None:
        self.role_hierarchy = dict(role_hierarchy or ROLE_RANK)
        self.role_labels = dict(role_labels or DEFAULT_ROLE_LABELS)
        self.credential_registry = credential_registry or CredentialStateRegistry(self.role_hierarchy)
        self.grant_registry = grant_registry or TemporaryGrantRegistry()
        self.adjudicator = OverlapAdjudicator(
            role_hierarchy=self.role_hierarchy,
            role_labels=self.role_labels,
            pruner=pruner,
        )

    # ---- vault broadcast target protocol --------------------------------------
    def invalidate_edition(self, config_hash: str, edition_id: str = "", reason: str = "") -> int:
        return self.adjudicator.invalidate_edition(config_hash, edition_id=edition_id, reason=reason)

    def invalidate_technician(self, tech_id: str, reason: str = "CREDENTIAL_STATE_CHANGED") -> int:
        return self.adjudicator.invalidate_technician(tech_id, reason=reason)

    def resolve_credential(
        self, credential: TechnicianCredential
    ) -> tuple[TechnicianCredential, int, str]:
        """Prefer the authoritative registered state; fall back to the request credential."""
        record = self.credential_registry.get(credential.tech_id)
        if record is not None:
            return record.credential, record.generation, record.fingerprint
        return credential, 0, credential_fingerprint(credential)

    def build_catalog(
        self,
        clauses: Sequence[Mapping[str, Any]],
        credential: TechnicianCredential,
        station_id: str,
        query_time_utc: str,
        edition_id: str,
        config_hash: str,
        version: int = 0,
        policy_windows: Sequence[PolicyWindow | Mapping[str, Any]] = (),
        temporary_grants: Sequence[TemporaryElevationGrant | Mapping[str, Any]] = (),
        legacy_layers: Sequence[LegacyRuleLayer | Mapping[str, Any]] = (),
        credential_generation: int | None = None,
        merge_registered_grants: bool = True,
        issue_release: bool = True,
    ) -> RegulationCatalog:
        cred, registry_generation, _fp = self.resolve_credential(credential)
        generation = registry_generation if credential_generation is None else int(credential_generation)
        q_epoch = parse_utc_timestamp(query_time_utc)

        grants: list[TemporaryElevationGrant] = [coerce_grant(g) for g in temporary_grants]
        if merge_registered_grants:
            known = {g.grant_id for g in grants}
            for registered in self.grant_registry.active_for(cred.tech_id, q_epoch):
                if registered.grant_id not in known:
                    grants.append(registered)

        return self.adjudicator.build_catalog(
            clauses=clauses,
            credential=cred,
            station_id=station_id,
            query_time_utc=query_time_utc,
            edition_id=edition_id,
            config_hash=config_hash,
            version=version,
            policy_windows=policy_windows,
            temporary_grants=grants,
            legacy_layers=legacy_layers,
            credential_generation=generation,
            issue_release=issue_release,
        )

    def revalidate_release(
        self,
        release: IssuedRelease | Mapping[str, Any],
        clauses: Sequence[Mapping[str, Any]] = (),
        credential: TechnicianCredential | None = None,
        query_time_utc: str | None = None,
        current_config_hash: str = "",
        policy_windows: Sequence[PolicyWindow | Mapping[str, Any]] = (),
        temporary_grants: Sequence[TemporaryElevationGrant | Mapping[str, Any]] = (),
        legacy_layers: Sequence[LegacyRuleLayer | Mapping[str, Any]] = (),
    ) -> ReleaseRevalidation:
        """Re-check a previously issued search result against live authorization state."""
        rel = release if isinstance(release, IssuedRelease) else IssuedRelease.from_mapping(release)
        at_text = query_time_utc or now_utc_text()
        at_epoch = parse_utc_timestamp(at_text)

        if credential is None:
            record = self.credential_registry.get(rel.tech_id)
            if record is None:
                raise ValueError(
                    f"No current credential registered for {rel.tech_id}; "
                    "pass credential or register authoritative state first"
                )
            current_cred = record.credential
            current_generation = record.generation
        else:
            current_cred = credential
            record = self.credential_registry.get(credential.tech_id)
            current_generation = record.generation if record is not None else 0

        status_valid, status_code = self.adjudicator.pruner.validate_credential(current_cred, at_epoch)
        current_fp = credential_fingerprint(current_cred)
        fp_changed = current_fp != rel.credential_fingerprint
        gen_changed = current_generation != int(rel.credential_generation)
        config_changed = bool(current_config_hash) and current_config_hash != rel.config_hash

        base = dict(
            release_id=rel.release_id,
            tech_id=rel.tech_id,
            current_generation=current_generation,
            generation_changed=gen_changed,
            credential_fingerprint_changed=fp_changed,
            current_config_hash=current_config_hash,
            config_changed=config_changed,
            revalidated_at_utc=now_utc_text(),
            status_code=status_code,
        )

        # Hard gate 1: certificate expired / technician suspended / invalid window.
        if not status_valid:
            return ReleaseRevalidation(
                **base,
                releasable=False,
                reason_code=RELEASE_BLOCKED_CREDENTIAL,
                authorized_clause_ids=(),
                blocked_clause_ids=tuple(rel.eligible_clause_ids),
                clause_decisions=(),
            )

        # Hard gate 2: edition/policy release changed the position rules -> old rulings void.
        if config_changed:
            return ReleaseRevalidation(
                **base,
                releasable=False,
                reason_code=RELEASE_INVALIDATED_EDITION,
                authorized_clause_ids=(),
                blocked_clause_ids=tuple(rel.eligible_clause_ids),
                clause_decisions=(),
            )

        release_id_set = set(rel.eligible_clause_ids)
        scoped_clauses = [c for c in clauses if str(c.get("clause_id", "")) in release_id_set]

        # Without clause content we can only compare the credential fingerprint; a changed
        # credential must not be assumed safe for the old candidate list.
        if not scoped_clauses:
            if fp_changed or gen_changed:
                return ReleaseRevalidation(
                    **base,
                    releasable=False,
                    reason_code=RELEASE_GENERATION_STALE,
                    authorized_clause_ids=(),
                    blocked_clause_ids=tuple(rel.eligible_clause_ids),
                    clause_decisions=(),
                )
            return ReleaseRevalidation(
                **base,
                releasable=True,
                reason_code=RELEASE_OK,
                authorized_clause_ids=rel.eligible_clause_ids,
                blocked_clause_ids=(),
                clause_decisions=(),
            )

        catalog = self.build_catalog(
            clauses=scoped_clauses,
            credential=current_cred,
            station_id=rel.station_id or "",
            query_time_utc=at_text,
            edition_id=rel.edition_id,
            config_hash=rel.config_hash,
            policy_windows=policy_windows,
            temporary_grants=temporary_grants,
            legacy_layers=legacy_layers,
            credential_generation=current_generation,
            merge_registered_grants=True,
            issue_release=False,
        )
        decision_map = {d.clause_id: d for d in catalog.adjudication.decisions}
        authorized: list[str] = []
        blocked: list[str] = []
        decisions: list[ClauseAdjudication] = []
        for cid in rel.eligible_clause_ids:
            decision = decision_map.get(cid)
            if decision is None:
                blocked.append(cid)
                continue
            decisions.append(decision)
            if decision.allowed:
                authorized.append(cid)
            else:
                blocked.append(cid)

        # Hard gates passed: the envelope may be served, but only for the clauses that still
        # pass adjudication under the current credential/state. A changed generation with no
        # newly blocked clause is still a successful revalidation (state was re-checked).
        reason = RELEASE_FILTERED if blocked else RELEASE_OK
        return ReleaseRevalidation(
            **base,
            releasable=True,
            reason_code=reason,
            authorized_clause_ids=tuple(authorized),
            blocked_clause_ids=tuple(blocked),
            clause_decisions=tuple(decisions),
        )
