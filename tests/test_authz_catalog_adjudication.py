"""Tests for the dialog regulation catalog, overlap adjudication and authorization invalidation.

Covers every guarantee in the task statement:
* catalog returned to the technician with the exact credential status stamp;
* temporary elevation vs regular rules adjudicated by the system (not naive strictness);
* new edition vs still-binding legacy rules unioned during the transition overlap;
* certificate expiry / suspension block previously issued results on revalidation;
* demotion / endorsement removal remove over-privilege clauses from candidates and old results;
* edition publication immediately invalidates cached adjudications and old release receipts.
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from cableway_ops_rag.authz_catalog import (
    AuthzCatalogService,
    CredentialStateRegistry,
    OverlapAdjudicator,
    TemporaryElevationGrant,
    TemporaryGrantRegistry,
)
from cableway_ops_rag.cli import run_catalog_scenario
from cableway_ops_rag.http_server import create_http_server
from cableway_ops_rag.license_acl_pruner.contracts import PolicyWindow, TechnicianCredential
from cableway_ops_rag.rag_service import CablewayOpsRagEngine

ANCHOR = "2026-06-15T08:00:00Z"
CLAMP = "2026-06-15T13:00:00Z"
EXPIRY = "2026-06-15T17:00:00Z"
OVERLAP_END = "2026-07-01T00:00:00Z"

BRAKE_CLAUSE = {
    "clause_id": "CW-BRAKE-301",
    "title": "驱动站高速制动器与液压站安全回路标定",
    "subsystem": "HYDRAULIC_BRAKE",
    "station_scope": ["SUMMIT_ST", "BASE_ST"],
    "min_role": "SENIOR_TECH",
    "status": "ACTIVE",
    "effective_from": "2026-01-01T00:00:00Z",
    "effective_until": "2027-01-01T00:00:00Z",
    "body": "液压站蓄能器氮气预充压力维持在9.5MPa至10.5MPa，高速制动器闸瓦与制动盘单侧间隙控制在0.8mm。",
}
GRIP_CLAUSE = {
    "clause_id": "CW-GRIP-102",
    "title": "抱索器钳口防滑块间隙与滚轮轴承低温润滑",
    "subsystem": "DETACHABLE_GRIP",
    "station_scope": ["SUMMIT_ST", "MID_ST", "BASE_ST"],
    "min_role": "JUNIOR_TECH",
    "status": "ACTIVE",
    "effective_from": "2026-01-01T00:00:00Z",
    "effective_until": "2027-12-31T00:00:00Z",
    "body": "塞尺测量抱索器活动钳口与防滑块配合间隙标准0.6mm至1.2mm，导向滚轮加注-40℃低温锂基脂。",
}
BRAKE_WINDOW = PolicyWindow(
    "WIN-BRAKE", "HYDRAULIC_BRAKE", "SENIOR_TECH",
    "2026-01-01T00:00:00+08:00", "2027-01-01T00:00:00+08:00",
)


def junior_brake_cred() -> TechnicianCredential:
    return TechnicianCredential(
        tech_id="T-JR-EMG", name="陈抢险", cert_no="CERT-JR-1",
        role_level="JUNIOR_TECH",
        endorsed_stations=("SUMMIT_ST", "MID_ST", "BASE_ST"),
        endorsed_subsystems=("DETACHABLE_GRIP", "HYDRAULIC_BRAKE", "TOWER_SHEAVE"),
        valid_from="2025-01-01T00:00:00Z",
        valid_until="2026-06-15T16:00:00Z",
    )


def senior_cred() -> TechnicianCredential:
    return TechnicianCredential(
        tech_id="T-SR", name="王裁决", cert_no="CERT-SR-1",
        role_level="SENIOR_TECH",
        endorsed_stations=("SUMMIT_ST", "MID_ST", "BASE_ST"),
        endorsed_subsystems=("DETACHABLE_GRIP", "WIRE_ROPE", "HYDRAULIC_BRAKE", "TOWER_SHEAVE", "RESCUE_EVAC"),
        valid_from="2025-01-01T00:00:00Z",
        valid_until="2028-01-01T00:00:00Z",
    )


def emergency_grant(**overrides: object) -> TemporaryElevationGrant:
    base = dict(
        grant_id="GRANT-EMG-1", tech_id="T-JR-EMG", elevated_role="SENIOR_TECH",
        effective_from="2026-06-15T07:00:00Z", effective_until="2026-06-15T12:00:00Z",
        scope_subsystems=("HYDRAULIC_BRAKE",), scope_stations=("SUMMIT_ST", "MID_ST", "BASE_ST"),
        authorized_by="T-DIR", reason="液压制动抢修临时提级",
    )
    base.update(overrides)
    return TemporaryElevationGrant(**base)


class TestOverlapAdjudicator(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = AuthzCatalogService()
        self.adjudicator = self.svc.adjudicator

    def test_catalog_stamps_exact_credential_status_used(self) -> None:
        catalog = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE, GRIP_CLAUSE],
            credential=senior_cred(), station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-1",
            policy_windows=[BRAKE_WINDOW],
        )
        status = catalog.credential_status.to_dict()
        self.assertEqual(status["tech_id"], "T-SR")
        self.assertEqual(status["role_level"], "SENIOR_TECH")
        self.assertEqual(status["role_label"], "高级")
        self.assertTrue(status["valid"])
        self.assertEqual(status["status_code"], "CERT_VALID")
        self.assertEqual(status["query_time_utc"], ANCHOR)
        self.assertEqual(status["credential_generation"], 0)
        self.assertEqual(len(status["credential_fingerprint"]), 64)
        # Dialog list contains only queryable clauses with titles and rulings.
        ids = [e.clause_id for e in catalog.allowed_entries]
        self.assertEqual(set(ids), {"CW-BRAKE-301", "CW-GRIP-102"})
        row = next(e for e in catalog.to_dict()["catalog"] if e["clause_id"] == "CW-BRAKE-301")
        self.assertEqual(row["reason_code"], "ALLOWED_BY_BASE_CREDENTIAL")
        self.assertIsNotNone(catalog.release_receipt)
        self.assertEqual(catalog.release_receipt.station_id, "SUMMIT_ST")

    def test_without_layers_adjudication_matches_acl_pruner(self) -> None:
        """The new adjudicator must preserve the established pruner decisions when no overlap exists."""
        cred = junior_brake_cred()
        pruner = self.adjudicator.pruner
        prune = pruner.prune_clauses(
            clauses=[BRAKE_CLAUSE, GRIP_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-EQ",
            policy_windows=[BRAKE_WINDOW],
        )
        catalog = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE, GRIP_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-EQ",
            policy_windows=[BRAKE_WINDOW], issue_release=False,
        )
        self.assertEqual(set(catalog.adjudication.eligible_clause_ids), set(prune.eligible_clause_ids))
        prune_codes = {d.clause_id: d.reason_code for d in prune.denied_decisions}
        adj_codes = {d.clause_id: d.reason_code for d in catalog.adjudication.decisions if not d.allowed}
        self.assertEqual(prune_codes, adj_codes)

    def test_temporary_elevation_adjudicates_emergency_release(self) -> None:
        catalog = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE, GRIP_CLAUSE],
            credential=junior_brake_cred(), station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-GRANT",
            policy_windows=[BRAKE_WINDOW], temporary_grants=[emergency_grant()],
            issue_release=False,
        )
        decision = next(d for d in catalog.adjudication.decisions if d.clause_id == "CW-BRAKE-301")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.reason_code, "ALLOWED_VIA_TEMPORARY_ELEVATION")
        self.assertTrue(decision.elevation_applied)
        self.assertEqual(decision.effective_tech_role, "SENIOR_TECH")
        self.assertIn("GRANT-EMG-1", decision.capability_layer_ids)
        overlap = next(o for o in catalog.adjudication.overlap_diagnostics
                       if o.overlap_type == "TEMP_ELEVATION_VS_REGULAR_RULE")
        self.assertEqual(overlap.resolution, "SCOPED_ROLE_MAX_MERGE")
        self.assertEqual(overlap.party_a, "GRANT-EMG-1")
        self.assertIn("WIN-BRAKE", overlap.party_b)
        self.assertIn("CW-BRAKE-301", catalog.adjudication.eligible_clause_ids)
        # The unscoped grip clause is unaffected by the brake-scoped grant but passes on its own level.
        grip = next(d for d in catalog.adjudication.decisions if d.clause_id == "CW-GRIP-102")
        self.assertTrue(grip.allowed)
        self.assertFalse(grip.elevation_applied)

    def test_grant_outside_window_scope_or_revoked_does_not_elevate(self) -> None:
        cred = junior_brake_cred()
        # After the grant's half-open end.
        late = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=CLAMP, edition_id="ED-1", config_hash="H-G2",
            policy_windows=[BRAKE_WINDOW], temporary_grants=[emergency_grant()], issue_release=False,
        )
        d = late.adjudication.decisions[0]
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "ROLE_LEVEL_INSUFFICIENT")
        self.assertNotIn("GRANT-EMG-1", d.capability_layer_ids)

        # Wrong subsystem scope.
        wrong_scope = emergency_grant(scope_subsystems=("WIRE_ROPE",))
        scoped = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-G3",
            policy_windows=[BRAKE_WINDOW], temporary_grants=[wrong_scope], issue_release=False,
        )
        self.assertEqual(scoped.adjudication.decisions[0].reason_code, "ROLE_LEVEL_INSUFFICIENT")

        # Revoked grant.
        revoked = emergency_grant(status="REVOKED")
        rev = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-G4",
            policy_windows=[BRAKE_WINDOW], temporary_grants=[revoked], issue_release=False,
        )
        self.assertEqual(rev.adjudication.decisions[0].reason_code, "ROLE_LEVEL_INSUFFICIENT")

        # Grant cannot rescue an expired certificate.
        expired_cred = junior_brake_cred()
        expired_cred = TechnicianCredential(
            **{**expired_cred.__dict__, "valid_until": "2026-06-15T08:00:00Z"}
        )
        expired = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE], credential=expired_cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-G5",
            policy_windows=[BRAKE_WINDOW], temporary_grants=[emergency_grant()], issue_release=False,
        )
        self.assertFalse(expired.adjudication.credential_status.valid)
        self.assertEqual(expired.adjudication.credential_status.status_code, "CERT_EXPIRED")
        self.assertEqual(expired.adjudication.eligible_clause_ids, ())

    def test_grant_never_bypasses_standing_endorsement(self) -> None:
        # Junior has NO HYDRAULIC_BRAKE endorsement; a role-only elevation must not grant scope.
        cred = TechnicianCredential(
            tech_id="T-NOEND", name="无签注", cert_no="C2", role_level="JUNIOR_TECH",
            endorsed_stations=("SUMMIT_ST",), endorsed_subsystems=("DETACHABLE_GRIP",),
            valid_from="2025-01-01T00:00:00Z", valid_until="2028-01-01T00:00:00Z",
        )
        catalog = self.svc.build_catalog(
            clauses=[BRAKE_CLAUSE], credential=cred, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-1", config_hash="H-G6",
            policy_windows=[BRAKE_WINDOW],
            temporary_grants=[emergency_grant(tech_id="T-NOEND")], issue_release=False,
        )
        d = catalog.adjudication.decisions[0]
        self.assertEqual(d.reason_code, "SUBSYSTEM_ENDORSEMENT_MISSING")
        self.assertFalse(d.allowed)

    def test_legacy_overlap_union_keeps_relaxed_new_clause_restricted(self) -> None:
        mid = TechnicianCredential(
            tech_id="T-MID", name="周明", cert_no="C3", role_level="INTERMEDIATE_TECH",
            endorsed_stations=("SUMMIT_ST",), endorsed_subsystems=("HYDRAULIC_BRAKE",),
            valid_from="2025-01-01T00:00:00Z", valid_until="2028-01-01T00:00:00Z",
        )
        new_clause = dict(BRAKE_CLAUSE, min_role="INTERMEDIATE_TECH")
        new_window = PolicyWindow(
            "WIN-BRAKE-R3", "HYDRAULIC_BRAKE", "INTERMEDIATE_TECH",
            "2026-06-15T00:00:00Z", "2027-01-01T00:00:00Z",
        )
        legacy = {
            "layer_id": "OVL-1", "source_edition_id": "ED-OLD",
            "overlap_from": "2026-06-15T00:00:00Z", "overlap_until": OVERLAP_END,
            "policy_windows": [{
                "window_id": BRAKE_WINDOW.window_id, "subsystem": BRAKE_WINDOW.subsystem,
                "min_role": BRAKE_WINDOW.min_role, "effective_from": BRAKE_WINDOW.effective_from,
                "effective_until": BRAKE_WINDOW.effective_until,
            }],
            "clause_min_roles": {"CW-BRAKE-301": "SENIOR_TECH"},
        }
        inside = self.svc.build_catalog(
            clauses=[new_clause], credential=mid, station_id="SUMMIT_ST",
            query_time_utc=ANCHOR, edition_id="ED-NEW", config_hash="H-NEW",
            policy_windows=[new_window], legacy_layers=[legacy], issue_release=False,
        )
        d = inside.adjudication.decisions[0]
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, "LEGACY_RULE_OVERLAP_RESTRICTION")
        self.assertTrue(d.blocking_layer_id.startswith("OVL-1"))
        self.assertTrue(any(
            o.overlap_type == "NEW_EDITION_VS_LEGACY_RULE" for o in inside.adjudication.overlap_diagnostics
        ))

        # Half-open overlap boundary: at overlap_until the legacy layer ceases to bind.
        at_boundary = self.svc.build_catalog(
            clauses=[new_clause], credential=mid, station_id="SUMMIT_ST",
            query_time_utc=OVERLAP_END, edition_id="ED-NEW", config_hash="H-NEW",
            policy_windows=[new_window], legacy_layers=[legacy], issue_release=False,
        )
        self.assertIn("CW-BRAKE-301", at_boundary.adjudication.eligible_clause_ids)
        self.assertEqual(at_boundary.adjudication.decisions[0].reason_code, "ALLOWED_BY_BASE_CREDENTIAL")

    def test_adjudication_cache_key_binds_credential_fingerprint_and_invalidates(self) -> None:
        cred = senior_cred()
        first = self.adjudicator.adjudicate(
            [BRAKE_CLAUSE], cred, "SUMMIT_ST", ANCHOR, "ED-1", "H-C",
            policy_windows=[BRAKE_WINDOW],
        )
        second = self.adjudicator.adjudicate(
            [BRAKE_CLAUSE], cred, "SUMMIT_ST", ANCHOR, "ED-1", "H-C",
            policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(first.cache_hit)
        self.assertTrue(second.cache_hit)
        cleared = self.adjudicator.invalidate_edition("H-C2", edition_id="ED-2", reason="EDITION_PUBLISHED")
        self.assertEqual(cleared, 1)
        third = self.adjudicator.adjudicate(
            [BRAKE_CLAUSE], cred, "SUMMIT_ST", ANCHOR, "ED-2", "H-C2",
            policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(third.cache_hit)

        # Same tech_id but a demoted credential must not reuse the senior decision cache.
        demoted = TechnicianCredential(
            tech_id=cred.tech_id, name=cred.name, cert_no=cred.cert_no,
            role_level="INTERMEDIATE_TECH", endorsed_stations=cred.endorsed_stations,
            endorsed_subsystems=cred.endorsed_subsystems,
            valid_from=cred.valid_from, valid_until=cred.valid_until,
        )
        demoted_res = self.adjudicator.adjudicate(
            [BRAKE_CLAUSE], demoted, "SUMMIT_ST", ANCHOR, "ED-2", "H-C2",
            policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(demoted_res.cache_hit)
        self.assertEqual(demoted_res.decisions[0].reason_code, "ROLE_LEVEL_INSUFFICIENT")


class TestCredentialStateRegistry(unittest.TestCase):
    def test_generation_monotonic_and_events_recorded(self) -> None:
        reg = CredentialStateRegistry()
        rec1 = reg.upsert(senior_cred())
        self.assertEqual(rec1.generation, 1)
        self.assertEqual(len(reg.list_events()), 1)

        suspended = reg.suspend("T-SR", reason="违章停权")
        self.assertEqual(suspended.generation, 2)
        self.assertTrue(suspended.credential.suspended)
        self.assertEqual(reg.list_events("T-SR")[-1].mutation, "SUSPEND")

        reinstated = reg.reinstate("T-SR")
        self.assertEqual(reinstated.generation, 3)
        self.assertFalse(reinstated.credential.suspended)

        demoted = reg.demote("T-SR", "INTERMEDIATE_TECH")
        self.assertEqual(demoted.generation, 4)
        self.assertEqual(demoted.credential.role_level, "INTERMEDIATE_TECH")

        with self.assertRaises(ValueError):
            reg.demote("T-SR", "SAFETY_DIRECTOR")  # promotion is not a demotion
        with self.assertRaises(ValueError):
            reg.demote("T-SR", "UNKNOWN_ROLE")
        with self.assertRaises(KeyError):
            reg.revoke_endorsement("T-SR", "subsystem", "NOT_HELD")

        revoked = reg.revoke_endorsement("T-SR", "subsystem", "HYDRAULIC_BRAKE")
        self.assertEqual(revoked.generation, 5)
        self.assertNotIn("HYDRAULIC_BRAKE", revoked.credential.endorsed_subsystems)
        self.assertIn("REVOKE_SUBSYSTEM_ENDORSEMENT", [e.mutation for e in reg.list_events("T-SR")])

        added = reg.add_endorsement("T-SR", "station", "BASE_ST")
        self.assertEqual(added.generation, 6)

    def test_grant_registry_half_open_active_filter(self) -> None:
        grants = TemporaryGrantRegistry()
        grants.upsert(emergency_grant())
        self.assertEqual(len(grants.active_for("T-JR-EMG", self._ep("2026-06-15T08:00:00Z"))), 1)
        # Start instant inclusive.
        self.assertEqual(len(grants.active_for("T-JR-EMG", self._ep("2026-06-15T07:00:00Z"))), 1)
        # End instant exclusive.
        self.assertEqual(len(grants.active_for("T-JR-EMG", self._ep("2026-06-15T12:00:00Z"))), 0)
        grants.revoke("GRANT-EMG-1")
        self.assertEqual(len(grants.active_for("T-JR-EMG", self._ep(ANCHOR))), 0)

    @staticmethod
    def _ep(text: str) -> float:
        from cableway_ops_rag.license_acl_pruner.service import parse_utc_timestamp
        return parse_utc_timestamp(text)


class TestReleaseRevalidation(unittest.TestCase):
    def setUp(self) -> None:
        self.svc = AuthzCatalogService()
        self.clauses = [BRAKE_CLAUSE, GRIP_CLAUSE]

    def _issue(self, cred: TechnicianCredential, at: str = ANCHOR, config_hash: str = "H-1",
               grants: list | None = None) -> dict:
        catalog = self.svc.build_catalog(
            clauses=self.clauses, credential=cred, station_id="SUMMIT_ST",
            query_time_utc=at, edition_id="ED-1", config_hash=config_hash,
            policy_windows=[BRAKE_WINDOW], temporary_grants=grants or [],
        )
        return catalog.release_receipt.to_dict()

    def test_expired_and_suspended_old_results_are_blocked(self) -> None:
        expiring = TechnicianCredential(
            tech_id="T-EXP", name="到期", cert_no="C4", role_level="SENIOR_TECH",
            endorsed_stations=("SUMMIT_ST",), endorsed_subsystems=("HYDRAULIC_BRAKE",),
            valid_from="2025-01-01T00:00:00Z", valid_until="2026-06-15T16:00:00Z",
        )
        release_exp = self._issue(expiring, at=ANCHOR)
        result = self.svc.revalidate_release(
            release_exp, clauses=self.clauses, credential=expiring,
            query_time_utc=EXPIRY, current_config_hash="H-1", policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(result.releasable)
        self.assertEqual(result.reason_code, "OLD_RESULT_BLOCKED_CREDENTIAL_STATE")
        self.assertEqual(result.status_code, "CERT_EXPIRED")
        self.assertEqual(result.blocked_clause_ids, tuple(release_exp["eligible_clause_ids"]))

        suspended = TechnicianCredential(
            tech_id="T-SUS", name="停权", cert_no="C5", role_level="SAFETY_DIRECTOR",
            endorsed_stations=("SUMMIT_ST",), endorsed_subsystems=("HYDRAULIC_BRAKE",),
            valid_from="2025-01-01T00:00:00Z", valid_until="2028-01-01T00:00:00Z", suspended=True,
        )
        release_sus = self._issue(suspended)  # catalog itself issues empty release
        self.assertEqual(release_sus["eligible_clause_ids"], [])
        result_sus = self.svc.revalidate_release(
            release_sus, clauses=self.clauses, credential=suspended,
            query_time_utc=ANCHOR, current_config_hash="H-1", policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(result_sus.releasable)
        self.assertEqual(result_sus.status_code, "CERT_SUSPENDED")

    def test_publish_config_change_invalidates_old_release(self) -> None:
        release = self._issue(senior_cred(), config_hash="H-OLD")
        result = self.svc.revalidate_release(
            release, clauses=self.clauses, credential=senior_cred(),
            query_time_utc=ANCHOR, current_config_hash="H-NEW", policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(result.releasable)
        self.assertEqual(result.reason_code, "OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE")
        self.assertTrue(result.config_changed)

    def test_demotion_and_endorsement_removal_filter_stale_candidates(self) -> None:
        cred = senior_cred()
        release = self._issue(cred)
        # Demote the live credential copy (same fingerprint slot via explicit credential).
        demoted = TechnicianCredential(
            tech_id=cred.tech_id, name=cred.name, cert_no=cred.cert_no,
            role_level="INTERMEDIATE_TECH", endorsed_stations=cred.endorsed_stations,
            endorsed_subsystems=cred.endorsed_subsystems,
            valid_from=cred.valid_from, valid_until=cred.valid_until,
        )
        result = self.svc.revalidate_release(
            release, clauses=self.clauses, credential=demoted,
            query_time_utc=ANCHOR, current_config_hash="H-1", policy_windows=[BRAKE_WINDOW],
        )
        self.assertTrue(result.releasable)
        self.assertEqual(result.reason_code, "RELEASE_REVALIDATED_FILTERED")
        self.assertIn("CW-BRAKE-301", result.blocked_clause_ids)
        self.assertNotIn("CW-BRAKE-301", result.authorized_clause_ids)
        self.assertIn("CW-GRIP-102", result.authorized_clause_ids)
        brake_decision = next(d for d in result.clause_decisions if d.clause_id == "CW-BRAKE-301")
        self.assertEqual(brake_decision.reason_code, "ROLE_LEVEL_INSUFFICIENT")

        # Endorsement withdrawal on a still-senior credential.
        no_endorsement = TechnicianCredential(
            tech_id=cred.tech_id, name=cred.name, cert_no=cred.cert_no,
            role_level="SENIOR_TECH", endorsed_stations=cred.endorsed_stations,
            endorsed_subsystems=("DETACHABLE_GRIP", "WIRE_ROPE", "TOWER_SHEAVE", "RESCUE_EVAC"),
            valid_from=cred.valid_from, valid_until=cred.valid_until,
        )
        result2 = self.svc.revalidate_release(
            release, clauses=self.clauses, credential=no_endorsement,
            query_time_utc=ANCHOR, current_config_hash="H-1", policy_windows=[BRAKE_WINDOW],
        )
        self.assertIn("CW-BRAKE-301", result2.blocked_clause_ids)
        decision = next(d for d in result2.clause_decisions if d.clause_id == "CW-BRAKE-301")
        self.assertEqual(decision.reason_code, "SUBSYSTEM_ENDORSEMENT_MISSING")

    def test_registry_state_is_used_for_revalidation_without_credential_arg(self) -> None:
        reg = self.svc.credential_registry
        reg.upsert(senior_cred())
        release = self._issue(senior_cred())
        reg.suspend("T-SR")
        result = self.svc.revalidate_release(
            release, clauses=self.clauses, query_time_utc=ANCHOR,
            current_config_hash="H-1", policy_windows=[BRAKE_WINDOW],
        )
        self.assertFalse(result.releasable)
        self.assertEqual(result.status_code, "CERT_SUSPENDED")
        self.assertEqual(result.current_generation, 2)
        self.assertTrue(result.generation_changed)


class TestEngineCatalogAndDialogIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.engine = CablewayOpsRagEngine(
            db_path=Path(self.tmpdir.name) / "authz.sqlite3",
            ledger_export_path=Path(self.tmpdir.name) / "ledger.json",
        )

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_ask_response_carries_catalog_with_credential_stamp(self) -> None:
        res = self.engine.ask(
            query="T826抱索器碟形弹簧预紧扭矩怎么复检？",
            credential=senior_cred(), station_id="SUMMIT_ST", query_time_utc=ANCHOR,
        )
        catalog = res["regulation_catalog"]
        self.assertIn("catalog", catalog)
        self.assertEqual(catalog["credential_status"]["status_code"], "CERT_VALID")
        self.assertEqual(catalog["credential_status"]["role_level"], "SENIOR_TECH")
        self.assertIn("CW-GRIP-101", catalog["eligible_clause_ids"])
        # The catalog release receipt is present for later revalidation.
        self.assertTrue(catalog["release_receipt"]["release_id"].startswith("REL-"))

    def test_registered_demotion_flows_into_ask_candidate_pool(self) -> None:
        senior = senior_cred()
        self.engine.register_credential_state(senior)
        before = self.engine.build_regulation_catalog(senior, "SUMMIT_ST", ANCHOR)
        self.assertIn("CW-BRAKE-301", before["eligible_clause_ids"])
        self.engine.mutate_credential_state("T-SR", "demote", value="INTERMEDIATE_TECH")

        # Even though the request carries the old senior object, the registry state wins.
        after = self.engine.ask(
            query="液压站蓄能器氮气预充压力与高速制动器闸瓦制动盘标定",
            credential=senior, station_id="SUMMIT_ST", query_time_utc=ANCHOR,
            record_ledger=False,
        )
        catalog = after["regulation_catalog"]
        self.assertEqual(catalog["credential_status"]["role_level"], "INTERMEDIATE_TECH")
        self.assertNotIn("CW-BRAKE-301", catalog["eligible_clause_ids"])
        brake_decision = next(d for d in catalog["decisions"] if d["clause_id"] == "CW-BRAKE-301")
        self.assertEqual(brake_decision["reason_code"], "ROLE_LEVEL_INSUFFICIENT")
        # The over-privilege clause can never enter retrieval candidates or citations.
        retrieved_ids = [c["clause_id"] for c in after["retrieved_clauses"]]
        self.assertNotIn("CW-BRAKE-301", retrieved_ids)
        self.assertNotIn("CW-BRAKE-301", after["cited_clauses"])
        # Everything the dialog cited must be inside the adjudicated eligible pool.
        self.assertTrue(set(after["cited_clauses"]).issubset(set(catalog["eligible_clause_ids"])))

    def test_publish_fans_out_invalidation_to_adjudicator_and_voids_release(self) -> None:
        cred = senior_cred()
        catalog = self.engine.build_regulation_catalog(cred, "SUMMIT_ST", ANCHOR)
        release = catalog["release_receipt"]
        old_hash = catalog["config_hash"]
        # Populate the adjudicator cache.
        self.engine.build_regulation_catalog(cred, "SUMMIT_ST", ANCHOR)
        before_log = len(self.engine.authz_catalog.adjudicator.invalidation_log)

        receipt = self.engine.vault.publish_edition(
            edition_id="SOP-AUTHZ-TEST-R3", expected_version=1,
            clauses=self.engine.seed_sops["clauses"], policy=self.engine.policy_data,
            issued_by="safety_director", note="岗位规则更新",
        )
        self.assertNotEqual(receipt.config_hash, old_hash)
        latest = self.engine.authz_catalog.adjudicator.invalidation_log[-1]
        self.assertEqual(latest["reason"], "EDITION_PUBLISHED")
        self.assertGreaterEqual(int(latest["cleared_entries"]), 1)
        self.assertGreater(len(self.engine.authz_catalog.adjudicator.invalidation_log), before_log)

        reval = self.engine.revalidate_stored_release(
            release, credential=cred, query_time_utc=ANCHOR
        )
        self.assertFalse(reval["releasable"])
        self.assertEqual(reval["reason_code"], "OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE")

        # A fresh catalog after publish is computed under the new hash and cache-misses.
        fresh = self.engine.build_regulation_catalog(cred, "SUMMIT_ST", ANCHOR)
        self.assertEqual(fresh["config_hash"], receipt.config_hash)
        self.assertFalse(fresh["summary"]["cache_hit"])

    def test_cli_catalog_scenario_all_checks_pass(self) -> None:
        out = run_catalog_scenario()
        self.assertTrue(out["all_checks_passed"], msg=json.dumps(out["checks"], ensure_ascii=False, indent=2))
        self.assertGreaterEqual(len(out["checks"]), 14)


class TestAuthzCatalogHttpApi(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.engine = CablewayOpsRagEngine(
            db_path=Path(self.tmpdir.name) / "http_authz.sqlite3",
        )
        self.server = create_http_server(host="127.0.0.1", port=0, engine=self.engine)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _post(self, path: str, payload: dict, expect_status: int = 200):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:  # pragma: no cover - exercised via asserts below
            body = json.loads(err.read().decode("utf-8"))
            self.assertEqual(err.code, expect_status)
            return err.code, body

    def test_catalog_state_grant_revalidate_routes(self) -> None:
        cred = {
            "tech_id": "T-HTTP-JR", "name": "陈抢险", "cert_no": "C-HTTP-1",
            "role_level": "JUNIOR_TECH",
            "endorsed_stations": ["SUMMIT_ST"],
            "endorsed_subsystems": ["HYDRAULIC_BRAKE", "DETACHABLE_GRIP"],
            "valid_from": "2025-01-01T00:00:00Z",
            "valid_until": "2026-06-15T16:00:00Z",
        }
        grant = {
            "grant_id": "G-HTTP-1", "tech_id": "T-HTTP-JR", "elevated_role": "SENIOR_TECH",
            "effective_from": "2026-06-15T07:00:00Z", "effective_until": "2026-06-15T12:00:00Z",
            "scope_subsystems": ["HYDRAULIC_BRAKE"], "scope_stations": ["SUMMIT_ST"],
            "authorized_by": "D-1",
        }
        status, cat = self._post("/api/acl/catalog", {
            "credential": cred, "station_id": "SUMMIT_ST",
            "query_time_utc": ANCHOR, "temporary_grants": [grant],
        })
        self.assertEqual(status, 200)
        self.assertIn("CW-BRAKE-301", cat["eligible_clause_ids"])
        brake = next(d for d in cat["decisions"] if d["clause_id"] == "CW-BRAKE-301")
        self.assertEqual(brake["reason_code"], "ALLOWED_VIA_TEMPORARY_ELEVATION")
        release = cat["release_receipt"]

        # Register authoritative state, then suspend it; revalidate the old release -> 403.
        status, state_resp = self._post("/api/acl/credential-state", {"credential": cred})
        self.assertEqual(status, 200)
        self.assertEqual(state_resp["state"]["generation"], 1)
        status, _ = self._post("/api/acl/credential-state", {
            "tech_id": "T-HTTP-JR", "action": "suspend", "reason": "HTTP停权测试",
        })
        self.assertEqual(status, 200)
        status, reval = self._post("/api/acl/release/revalidate", {
            "release": release, "query_time_utc": ANCHOR,
        }, expect_status=403)
        self.assertEqual(status, 403)
        self.assertFalse(reval["releasable"])
        self.assertEqual(reval["status_code"], "CERT_SUSPENDED")

        # Grant registration + revoke endpoints.
        status, gresp = self._post("/api/acl/grants", {"grant": grant})
        self.assertEqual(status, 200)
        self.assertEqual(gresp["grant"]["grant_id"], "G-HTTP-1")
        status, grev = self._post("/api/acl/grants/revoke", {"grant_id": "G-HTTP-1"})
        self.assertEqual(status, 200)
        self.assertEqual(grev["grant"]["status"], "REVOKED")

        # Route catalog advertises the new endpoints.
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/routes", timeout=5) as resp:
            routes = json.loads(resp.read().decode("utf-8"))["routes"]
        paths = {r["path"] for r in routes}
        for expected in ("/api/acl/catalog", "/api/acl/credential-state", "/api/acl/grants",
                         "/api/acl/release/revalidate"):
            self.assertIn(expected, paths)


if __name__ == "__main__":
    unittest.main()
