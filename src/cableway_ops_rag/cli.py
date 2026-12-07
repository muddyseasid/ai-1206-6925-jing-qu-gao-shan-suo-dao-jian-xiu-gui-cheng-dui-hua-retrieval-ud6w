"""Command-line entrypoint for alpine cableway SOP conversational RAG service."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Sequence

from cableway_ops_rag.http_server import create_http_server
from cableway_ops_rag.license_acl_pruner.contracts import TechnicianCredential
from cableway_ops_rag.rag_service import CablewayOpsRagEngine
from cableway_ops_rag.ropeway_edition_vault.contracts import StaleRevisionError


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _load_technicians(sample_dir: Path) -> dict[str, TechnicianCredential]:
    acl_doc = json.loads((sample_dir / "technician_acl_dirty.json").read_text(encoding="utf-8"))
    techs: dict[str, TechnicianCredential] = {}
    for row in acl_doc["technicians"]:
        techs[str(row["tech_id"])] = TechnicianCredential(
            tech_id=str(row["tech_id"]),
            name=str(row["name"]),
            cert_no=str(row["cert_no"]),
            role_level=str(row["role_level"]),
            endorsed_stations=tuple(str(s) for s in row["endorsed_stations"]),
            endorsed_subsystems=tuple(str(s) for s in row["endorsed_subsystems"]),
            valid_from=str(row["valid_from"]),
            valid_until=str(row["valid_until"]),
            suspended=bool(row.get("suspended", False)),
        )
    return techs


def run_demo(db_path: str | None = None) -> dict[str, Any]:
    """Run clean multi-turn technician query, ledger verification, and atomic snapshot export."""
    root = _project_root()
    sample_dir = root / "sample_data"
    with tempfile.TemporaryDirectory(prefix="cw_demo_") as tmpdir:
        resolved_db = db_path or str(Path(tmpdir) / "demo.sqlite3")
        export_path = str(Path(tmpdir) / "ledger_snapshot.json")
        engine = CablewayOpsRagEngine(db_path=resolved_db, ledger_export_path=export_path)
        techs = _load_technicians(sample_dir)
        dialogs = json.loads((sample_dir / "dirty_dialog_queries.json").read_text(encoding="utf-8"))

        senior = techs["TECH-SR-03"]
        first_case = dialogs[0]
        result = engine.ask(
            query=first_case["query"],
            credential=senior,
            station_id="SUMMIT_ST",
            query_time_utc="2026-06-15T08:00:00Z",
            turns=first_case["turns"],
            condition=first_case["condition"],
        )
        export_receipt = engine.ledger.export_snapshot(export_path)
        chain_status = engine.ledger.verify_chain()
        return {
            "mode": "demo",
            "decision_status": result["decision_status"],
            "reason_code": result["reason_code"],
            "cited_clauses": result["cited_clauses"],
            "checklist": result["checklist"],
            "stripped_zero_width": result["lexed_query"]["stripped_zero_width_count"],
            "ledger_chain_valid": chain_status.valid,
            "snapshot_bytes": export_receipt.bytes_written,
        }


def run_degraded(db_path: str | None = None) -> dict[str, Any]:
    """Exercise dirty inputs, expired certs, revision cycles, OOD queries, and stale edition locks."""
    root = _project_root()
    sample_dir = root / "sample_data"
    with tempfile.TemporaryDirectory(prefix="cw_degraded_") as tmpdir:
        resolved_db = db_path or str(Path(tmpdir) / "degraded.sqlite3")
        engine = CablewayOpsRagEngine(db_path=resolved_db)
        techs = _load_technicians(sample_dir)
        acl_doc = json.loads((sample_dir / "technician_acl_dirty.json").read_text(encoding="utf-8"))
        dialogs = json.loads((sample_dir / "dirty_dialog_queries.json").read_text(encoding="utf-8"))
        rev_eval = json.loads((sample_dir / "revision_cycles_and_eval.json").read_text(encoding="utf-8"))

        # 1. Expired technician at exact half-open boundary [start, end)
        expired_tech = techs["TECH-EXP-02"]
        expired_res = engine.ask(
            query=dialogs[0]["query"],
            credential=expired_tech,
            station_id="SUMMIT_ST",
            query_time_utc=acl_doc["query_time_utc"],
            turns=dialogs[0]["turns"],
        )

        # 2. Overlapping ACL policy windows detection
        overlaps = engine.acl_pruner.detect_window_overlaps(acl_doc["overlapping_policy_windows"])

        # 3. OOD tourist query rejection
        ood_res = engine.ask(
            query=dialogs[2]["query"],
            credential=techs["TECH-SR-03"],
            station_id="SUMMIT_ST",
            query_time_utc=acl_doc["query_time_utc"],
        )

        # 4. Cyclic revision graph Tarjan SCC resolution
        cyclic_res = engine.rev_resolver.resolve_revisions(
            clauses=rev_eval["cyclic_clauses"],
            edition_id="SOP-CYCLIC-TEST",
            config_hash="cyclic-test-hash",
            strict_cycles=False,
        )

        # 5. Stale optimistic lock rejection + live invalidation broadcast
        stale_rejected = False
        try:
            engine.vault.publish_edition(
                edition_id="SOP-STALE-99",
                expected_version=0,
                clauses=engine.seed_sops["clauses"],
                policy=engine.policy_data,
                issued_by="stale_operator",
            )
        except StaleRevisionError:
            stale_rejected = True

        # 6. Offline eval with empty-relevant and OOD cases
        eval_report = engine.evaluate_cases(
            cases=rev_eval["eval_cases"],
            technicians_by_id=techs,
            station_id="SUMMIT_ST",
            query_time_utc=acl_doc["query_time_utc"],
        )

        return {
            "mode": "degraded",
            "expired_cert_status": expired_res["decision_status"],
            "expired_cert_reason": expired_res["reason_code"],
            "detected_policy_overlaps": len(overlaps),
            "ood_decision": ood_res["decision_status"],
            "ood_reason": ood_res["reason_code"],
            "cycle_count_broken": len(cyclic_res.cycle_diagnostics),
            "stale_optimistic_lock_rejected": stale_rejected,
            "eval_zero_leakage_rate": eval_report.zero_leakage_rate,
            "eval_empty_relevant_cases": eval_report.empty_relevant_cases,
        }


def _load_technicians(sample_dir: Path) -> dict[str, TechnicianCredential]:
    acl_doc = json.loads((sample_dir / "technician_acl_dirty.json").read_text(encoding="utf-8"))
    techs: dict[str, TechnicianCredential] = {}
    for row in acl_doc["technicians"]:
        techs[str(row["tech_id"])] = TechnicianCredential(
            tech_id=str(row["tech_id"]),
            name=str(row["name"]),
            cert_no=str(row["cert_no"]),
            role_level=str(row["role_level"]),
            endorsed_stations=tuple(str(s) for s in row["endorsed_stations"]),
            endorsed_subsystems=tuple(str(s) for s in row["endorsed_subsystems"]),
            valid_from=str(row["valid_from"]),
            valid_until=str(row["valid_until"]),
            suspended=bool(row.get("suspended", False)),
        )
    return techs


def _credential_from_scenario_row(row: dict[str, Any]) -> TechnicianCredential:
    return TechnicianCredential(
        tech_id=str(row["tech_id"]),
        name=str(row["name"]),
        cert_no=str(row["cert_no"]),
        role_level=str(row["role_level"]),
        endorsed_stations=tuple(str(s) for s in row["endorsed_stations"]),
        endorsed_subsystems=tuple(str(s) for s in row["endorsed_subsystems"]),
        valid_from=str(row["valid_from"]),
        valid_until=str(row["valid_until"]),
        suspended=bool(row.get("suspended", False)),
    )


def run_catalog_scenario(db_path: str | None = None) -> dict[str, Any]:
    """Script the full catalog/overlap/authorization-invalidation story from sample data."""
    root = _project_root()
    sample_dir = root / "sample_data"
    scenario = json.loads((sample_dir / "authz_overlap_scenarios.json").read_text(encoding="utf-8"))
    techs = {
        str(row["tech_id"]): _credential_from_scenario_row(row)
        for row in scenario["technicians"]
    }
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: Any) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    with tempfile.TemporaryDirectory(prefix="cw_catalog_") as tmpdir:
        engine = CablewayOpsRagEngine(db_path=db_path or str(Path(tmpdir) / "catalog.sqlite3"))
        anchor = str(scenario["anchor_query_time_utc"])
        jr = techs["TECH-JR-EMG-11"]
        mid = techs["TECH-MID-BRAKE-10"]
        sr = techs["TECH-SR-AUTHZ-12"]
        grant = scenario["temporary_grants"][0]

        engine.register_credential_state(jr, reason="scenario bootstrap state")
        engine.register_credential_state(mid, reason="scenario bootstrap state")
        engine.register_credential_state(sr, reason="scenario bootstrap state")
        engine.register_temporary_grant(grant)

        # 1. Temporary elevation overlaps regular SENIOR brake rule -> system releases the clause.
        cat_elev = engine.build_regulation_catalog(jr, "SUMMIT_ST", anchor)
        elev_dec = {d["clause_id"]: d for d in cat_elev["decisions"]}
        brake_decision = elev_dec.get("CW-BRAKE-301", {})
        check(
            "temporary_elevation_releases_emergency_brake_clause",
            "CW-BRAKE-301" in cat_elev["eligible_clause_ids"]
            and brake_decision.get("reason_code") == "ALLOWED_VIA_TEMPORARY_ELEVATION",
            {
                "eligible": cat_elev["eligible_clause_ids"],
                "brake_reason": brake_decision.get("reason_code"),
                "credential_status": cat_elev["credential_status"]["status_code"],
                "effective_role": cat_elev["credential_status"]["effective_role_level"],
            },
        )
        check(
            "elevation_regular_overlap_diagnostic_emitted",
            any(o["overlap_type"] == "TEMP_ELEVATION_VS_REGULAR_RULE" for o in cat_elev["overlap_diagnostics"]),
            [o["overlap_type"] + ":" + o["party_a"] + "/" + o["party_b"] for o in cat_elev["overlap_diagnostics"]],
        )
        release_elev = cat_elev["release_receipt"]

        # 1b. After the grant half-open window closes, the elevation no longer applies.
        cat_grant_end = engine.build_regulation_catalog(jr, "SUMMIT_ST", str(scenario["grant_expired_time_utc"]))
        end_dec = {d["clause_id"]: d for d in cat_grant_end["decisions"]}.get("CW-BRAKE-301", {})
        check(
            "expired_temporary_grant_denies_clause",
            "CW-BRAKE-301" not in cat_grant_end["eligible_clause_ids"]
            and end_dec.get("reason_code") == "ROLE_LEVEL_INSUFFICIENT",
            {"brake_reason": end_dec.get("reason_code"), "eligible": cat_grant_end["eligible_clause_ids"]},
        )

        # 1c. The dialogue itself returns the grounded brake checklist under the adjudicated pool.
        dialog = engine.ask(
            query=str(scenario["dialog_query"]),
            credential=jr,
            station_id="SUMMIT_ST",
            query_time_utc=anchor,
            top_k=5,
        )
        check(
            "dialog_issues_grounded_brake_checklist_under_elevation",
            dialog["decision_status"] == "ISSUED" and "CW-BRAKE-301" in dialog["cited_clauses"],
            {"decision": dialog["decision_status"], "reason": dialog["reason_code"],
             "cited": dialog["cited_clauses"],
             "elevated_count": dialog["regulation_catalog"]["summary"]["elevated_clause_count"]},
        )

        # 2a. Certificate expiry after the issued result -> old release must not be released.
        rev_expired = engine.revalidate_stored_release(
            release_elev, credential=jr, query_time_utc=str(scenario["expired_time_utc"])
        )
        check(
            "certificate_expiry_blocks_old_search_result",
            rev_expired["releasable"] is False
            and rev_expired["reason_code"] == "OLD_RESULT_BLOCKED_CREDENTIAL_STATE"
            and rev_expired["status_code"] == "CERT_EXPIRED",
            {"reason": rev_expired["reason_code"], "status": rev_expired["status_code"]},
        )

        # 2b. Technician suspension via authoritative state -> old release blocked even at anchor.
        engine.mutate_credential_state(jr.tech_id, "suspend", reason="检修违章停权")
        rev_suspended = engine.revalidate_stored_release(release_elev, query_time_utc=anchor)
        check(
            "suspension_blocks_old_search_result",
            rev_suspended["releasable"] is False and rev_suspended["status_code"] == "CERT_SUSPENDED",
            {"reason": rev_suspended["reason_code"], "status": rev_suspended["status_code"]},
        )
        engine.mutate_credential_state(jr.tech_id, "reinstate", reason="停权解除")

        # 3a. Senior catalog/release, then demotion -> over-priv clause leaves candidates and
        #     the old release is filtered (not whole-envelope trust).
        cat_sr = engine.build_regulation_catalog(sr, "SUMMIT_ST", anchor)
        release_sr = cat_sr["release_receipt"]
        sr_before = "CW-BRAKE-301" in cat_sr["eligible_clause_ids"]
        engine.mutate_credential_state(sr.tech_id, "demote", value="INTERMEDIATE_TECH", reason="岗位降级")
        cat_demoted = engine.build_regulation_catalog(sr, "SUMMIT_ST", anchor)
        dem_dec = {d["clause_id"]: d for d in cat_demoted["decisions"]}.get("CW-BRAKE-301", {})
        check(
            "demotion_keeps_overpriv_clause_out_of_candidates",
            sr_before and "CW-BRAKE-301" not in cat_demoted["eligible_clause_ids"]
            and dem_dec.get("reason_code") == "ROLE_LEVEL_INSUFFICIENT",
            {"before_allowed": sr_before, "after_reason": dem_dec.get("reason_code"),
             "generation": cat_demoted["credential_status"]["credential_generation"]},
        )
        rev_demoted = engine.revalidate_stored_release(release_sr, query_time_utc=anchor)
        check(
            "demotion_filters_overpriv_clause_from_old_result",
            rev_demoted["releasable"] is True
            and "CW-BRAKE-301" in rev_demoted["blocked_clause_ids"]
            and "CW-BRAKE-301" not in rev_demoted["authorized_clause_ids"],
            {"authorized": rev_demoted["authorized_clause_ids"], "blocked": rev_demoted["blocked_clause_ids"],
             "reason": rev_demoted["reason_code"]},
        )

        # 3b. Restore senior state, issue a fresh release, then revoke the brake endorsement.
        engine.register_credential_state(sr, reason="降级复核恢复高级资质")
        cat_sr_restored = engine.build_regulation_catalog(sr, "SUMMIT_ST", anchor)
        release_sr2 = cat_sr_restored["release_receipt"]
        engine.mutate_credential_state(
            sr.tech_id, "revoke_endorsement", value="HYDRAULIC_BRAKE",
            kind="subsystem", reason="撤销液压制动子系统签注",
        )
        cat_endorsement = engine.build_regulation_catalog(sr, "SUMMIT_ST", anchor)
        end_dec2 = {d["clause_id"]: d for d in cat_endorsement["decisions"]}.get("CW-BRAKE-301", {})
        check(
            "endorsement_revocation_removes_clause_from_catalog",
            "CW-BRAKE-301" not in cat_endorsement["eligible_clause_ids"]
            and end_dec2.get("reason_code") == "SUBSYSTEM_ENDORSEMENT_MISSING",
            {"reason": end_dec2.get("reason_code"), "endorsements": cat_endorsement["credential_status"]["endorsed_subsystems"]},
        )
        rev_endorsement = engine.revalidate_stored_release(release_sr2, query_time_utc=anchor)
        check(
            "endorsement_revocation_filters_old_result",
            "CW-BRAKE-301" in rev_endorsement["blocked_clause_ids"],
            {"authorized": rev_endorsement["authorized_clause_ids"], "blocked": rev_endorsement["blocked_clause_ids"]},
        )

        # 4. Edition transition: new relaxed rules vs legacy SENIOR overlap layer, then publish
        #    invalidates every old adjudication/release.
        cat_mid_r2 = engine.build_regulation_catalog(mid, "SUMMIT_ST", anchor)
        release_mid_r2 = cat_mid_r2["release_receipt"]
        r2_hash = cat_mid_r2["config_hash"]
        mid_r2_denied = "CW-BRAKE-301" not in cat_mid_r2["eligible_clause_ids"]

        transition = scenario["edition_transition"]
        new_clauses = [dict(c) for c in engine.seed_sops["clauses"]]
        for clause in new_clauses:
            cid = str(clause.get("clause_id"))
            if cid in transition.get("relaxed_clause_min_roles", {}):
                clause["min_role"] = transition["relaxed_clause_min_roles"][cid]
        receipt = engine.vault.publish_edition(
            edition_id=str(transition["edition_id"]),
            expected_version=1,
            clauses=new_clauses,
            policy=transition["policy"],
            issued_by="safety_director",
            note=str(transition.get("note", "authz overlap transition")),
        )
        adj_log = engine.authz_catalog.adjudicator.invalidation_log[-1]
        check(
            "publish_broadcast_immediately_invalidates_adjudications",
            receipt.version == 2 and receipt.config_hash != r2_hash
            and adj_log.get("reason") == "EDITION_PUBLISHED"
            and int(adj_log.get("cleared_entries", "0")) >= 1,
            {"version": receipt.version, "adj_log": adj_log,
             "acl_cleared": receipt.broadcast.targets_cleared.get("license_acl_pruner")},
        )

        cat_overlap = engine.build_regulation_catalog(mid, "SUMMIT_ST", anchor)
        ov_dec = {d["clause_id"]: d for d in cat_overlap["decisions"]}.get("CW-BRAKE-301", {})
        check(
            "overlap_period_legacy_rules_keep_newly_relaxed_clause_restricted",
            mid_r2_denied and "CW-BRAKE-301" not in cat_overlap["eligible_clause_ids"]
            and ov_dec.get("reason_code") == "LEGACY_RULE_OVERLAP_RESTRICTION",
            {"reason": ov_dec.get("reason_code"), "blocking": ov_dec.get("blocking_layer_id"),
             "active_legacy": cat_overlap["legacy_overlap_layers"] and [l["layer_id"] for l in cat_overlap["legacy_overlap_layers"]]},
        )
        check(
            "new_vs_legacy_overlap_diagnostic_emitted",
            any(o["overlap_type"] == "NEW_EDITION_VS_LEGACY_RULE" for o in cat_overlap["overlap_diagnostics"]),
            [o["overlap_type"] + ":" + o["party_a"] + "/" + o["party_b"] for o in cat_overlap["overlap_diagnostics"]],
        )

        cat_after_overlap = engine.build_regulation_catalog(mid, "SUMMIT_ST", str(scenario["overlap_after_time_utc"]))
        after_dec = {d["clause_id"]: d for d in cat_after_overlap["decisions"]}.get("CW-BRAKE-301", {})
        check(
            "after_overlap_boundary_new_rule_releases_clause",
            "CW-BRAKE-301" in cat_after_overlap["eligible_clause_ids"]
            and after_dec.get("reason_code") == "ALLOWED_BY_BASE_CREDENTIAL",
            {"reason": after_dec.get("reason_code"), "required": after_dec.get("effective_required_role")},
        )

        rev_publish = engine.revalidate_stored_release(release_mid_r2, query_time_utc=anchor)
        check(
            "publish_invalidates_old_permission_release",
            rev_publish["releasable"] is False
            and rev_publish["reason_code"] == "OLD_AUTHZ_DECISION_INVALIDATED_BY_RELEASE"
            and rev_publish["config_changed"] is True,
            {"reason": rev_publish["reason_code"], "config_changed": rev_publish["config_changed"]},
        )

    return {
        "mode": "catalog",
        "scenario_id": scenario["scenario_id"],
        "all_checks_passed": all(item["ok"] for item in checks),
        "checks": checks,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cableway-ops-rag")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="Start standard-library HTTP API server")
    serve_p.add_argument("--host", default=os.environ.get("CABLEWAY_RAG_HOST", "0.0.0.0"))
    serve_p.add_argument("--port", type=int, default=int(os.environ.get("CABLEWAY_RAG_PORT", "8000")))
    serve_p.add_argument("--db-path", default=None)

    demo_p = sub.add_parser("demo", help="Run clean alpine cableway maintenance demo")
    demo_p.add_argument("--db-path", default=None)

    deg_p = sub.add_parser("degraded", help="Run dirty-data and failure-guard verification")
    deg_p.add_argument("--db-path", default=None)

    cat_p = sub.add_parser("catalog", help="Run regulation catalog, overlap adjudication and authorization invalidation scenario")
    cat_p.add_argument("--db-path", default=None)

    ask_p = sub.add_parser("ask", help="Run single technician maintenance query")
    ask_p.add_argument("--tech-id", required=True)
    ask_p.add_argument("--station-id", default="SUMMIT_ST")
    ask_p.add_argument("--query", required=True)
    ask_p.add_argument("--query-time", default="2026-06-15T08:00:00Z")
    ask_p.add_argument("--db-path", default=None)

    eval_p = sub.add_parser("eval", help="Run offline benchmark evaluation")
    eval_p.add_argument("--db-path", default=None)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        engine = CablewayOpsRagEngine(db_path=args.db_path)
        server = create_http_server(host=args.host, port=args.port, engine=engine)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    if args.command == "demo":
        print(json.dumps(run_demo(db_path=args.db_path), ensure_ascii=False, indent=2))
        return 0

    if args.command == "degraded":
        print(json.dumps(run_degraded(db_path=args.db_path), ensure_ascii=False, indent=2))
        return 0

    if args.command == "catalog":
        catalog_out = run_catalog_scenario(db_path=args.db_path)
        print(json.dumps(catalog_out, ensure_ascii=False, indent=2))
        return 0 if catalog_out["all_checks_passed"] else 1

    if args.command == "ask":
        sample_dir = _project_root() / "sample_data"
        techs = _load_technicians(sample_dir)
        if args.tech_id not in techs:
            raise SystemExit(f"Unknown technician id: {args.tech_id}")
        with tempfile.TemporaryDirectory(prefix="cw_ask_") as tmpdir:
            engine = CablewayOpsRagEngine(db_path=args.db_path or str(Path(tmpdir) / "ask.sqlite3"))
            res = engine.ask(
                query=args.query,
                credential=techs[args.tech_id],
                station_id=args.station_id,
                query_time_utc=args.query_time,
            )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.command == "eval":
        sample_dir = _project_root() / "sample_data"
        techs = _load_technicians(sample_dir)
        rev_eval = json.loads((sample_dir / "revision_cycles_and_eval.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="cw_eval_") as tmpdir:
            engine = CablewayOpsRagEngine(db_path=args.db_path or str(Path(tmpdir) / "eval.sqlite3"))
            report = engine.evaluate_cases(cases=rev_eval["eval_cases"], technicians_by_id=techs)
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
