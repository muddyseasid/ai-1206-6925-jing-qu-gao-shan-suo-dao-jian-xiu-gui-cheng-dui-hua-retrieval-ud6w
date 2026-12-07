"""End-to-end orchestrator wiring the 8 cableway maintenance RAG subsystems."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from cableway_ops_rag.authz_catalog import (
    AuthzCatalogService,
    CredentialStateRegistry,
    TemporaryGrantRegistry,
    TemporaryElevationGrant,
    IssuedRelease,
)
from cableway_ops_rag.cable_cite_ledger.service import CableCiteLedger
from cableway_ops_rag.cable_clause_fuser.contracts import ConditionProfile
from cableway_ops_rag.cable_clause_fuser.service import CableClauseFuser
from cableway_ops_rag.grip_dialog_lexer.contracts import DialogTurn
from cableway_ops_rag.grip_dialog_lexer.service import GripDialogLexer
from cableway_ops_rag.license_acl_pruner.contracts import TechnicianCredential
from cableway_ops_rag.license_acl_pruner.service import LicenseAclPruner
from cableway_ops_rag.lift_ground_check.service import LiftGroundChecker
from cableway_ops_rag.lift_rag_eval.contracts import EvalCase, EvalPrediction, EvalReport
from cableway_ops_rag.lift_rag_eval.service import LiftRagEvaluator
from cableway_ops_rag.ropeway_edition_vault.service import RopewayEditionVault
from cableway_ops_rag.ropeway_rev_resolver.service import RopewayRevResolver
from cableway_ops_rag.wal_storage import WalDatabase


def _default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


class CablewayOpsRagEngine:
    """Coordinates query lexing, pre-retrieval ACL pruning, DAG resolution, RRF fusion, grounding, and ledger."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        policy_path: str | Path | None = None,
        sops_path: str | Path | None = None,
        ledger_export_path: str | Path | None = None,
    ) -> None:
        root = _default_project_root()
        resolved_db = Path(
            db_path or os.environ.get("CABLEWAY_RAG_DB_PATH", "/tmp/cableway_ops_rag.sqlite3")
        )
        self.policy_path = Path(
            policy_path or os.environ.get("CABLEWAY_RAG_POLICY_PATH", str(root / "configs/ropeway_rag_policy.json"))
        )
        self.sops_path = Path(
            sops_path or os.environ.get("CABLEWAY_RAG_SOPS_PATH", str(root / "configs/cableway_sops_seed.json"))
        )
        self.ledger_export_path = Path(
            ledger_export_path
            or os.environ.get("CABLEWAY_RAG_LEDGER_EXPORT", "/tmp/cableway_cite_ledger.json")
        )

        self.policy_data = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.seed_sops = json.loads(self.sops_path.read_text(encoding="utf-8"))

        self.db = WalDatabase(resolved_db)
        self.lexer = GripDialogLexer()
        self.acl_pruner = LicenseAclPruner(role_hierarchy=self.policy_data.get("role_hierarchy"))
        self.rev_resolver = RopewayRevResolver()

        # Dialog regulation catalog + overlap adjudication (temporary elevation / edition overlap)
        # with monotonic technician credential-state generations and old-result revalidation.
        self.credential_registry = CredentialStateRegistry(
            role_hierarchy=self.policy_data.get("role_hierarchy")
        )
        self.grant_registry = TemporaryGrantRegistry()
        self.authz_catalog = AuthzCatalogService(
            role_hierarchy=self.policy_data.get("role_hierarchy"),
            role_labels=self.policy_data.get("role_labels", {}),
            pruner=self.acl_pruner,
            credential_registry=self.credential_registry,
            grant_registry=self.grant_registry,
        )
        # Edition broadcasts invalidate the ACL pruner; fan the same event into the
        # adjudication cache so old permission rulings die immediately on position-rule release.
        self.acl_pruner.add_invalidation_listener(self.authz_catalog.adjudicator)

        ret_cfg = self.policy_data.get("retrieval", {})
        self.fuser = CableClauseFuser(
            bm25_k1=float(ret_cfg.get("bm25_k1", 1.5)),
            bm25_b=float(ret_cfg.get("bm25_b", 0.75)),
            rrf_k=int(ret_cfg.get("rrf_k", 60)),
            bm25_weight=float(ret_cfg.get("bm25_weight", 1.0)),
            condition_weight=float(ret_cfg.get("condition_vec_weight", 1.0)),
            ips_gamma=float(ret_cfg.get("ips_gamma", 0.35)),
        )

        ood_cfg = self.policy_data.get("grounding_and_ood", {})
        self.ground_checker = LiftGroundChecker(
            temperature=float(ood_cfg.get("temperature", 1.25)),
            ood_free_energy_threshold=float(ood_cfg.get("ood_free_energy_threshold", -1.45)),
            min_domain_token_hits=int(ood_cfg.get("min_domain_token_hits", 1)),
            min_sentence_overlap=float(ood_cfg.get("min_sentence_overlap", 0.15)),
        )
        self.ledger = CableCiteLedger(self.db)
        self.vault = RopewayEditionVault(
            self.db,
            acl_pruner=self.acl_pruner,
            rev_resolver=self.rev_resolver,
            cite_ledger=self.ledger,
        )
        self.evaluator = LiftRagEvaluator(k=int(ret_cfg.get("top_k", 5)))

        self.vault.bootstrap_seed(
            edition_id=str(self.seed_sops.get("edition_id", "SOP-CW-2026-R2")),
            clauses=self.seed_sops.get("clauses", []),
            policy=self.policy_data,
            issued_by="seed_loader",
            note="Initial alpine cableway maintenance SOP seed",
        )

    def health_summary(self) -> dict[str, Any]:
        """Return active SOP edition metadata and ledger chain integrity."""
        active = self.vault.get_active_edition()
        chain = self.ledger.verify_chain()
        return {
            "status": "ok",
            "service": "cableway_ops_rag",
            "active_edition_id": active.edition_id,
            "active_version": active.version,
            "config_hash": active.config_hash,
            "clause_count": len(active.clauses),
            "ledger_entries": chain.checked_count,
            "ledger_chain_valid": chain.valid,
            "credential_states": len(self.credential_registry.list_records()),
            "temporary_grants": len(self.grant_registry.list_grants()),
            "adjudication_cache_entries": len(self.authz_catalog.adjudicator._cache),
        }

    # ------------------------------------------------------------------
    # Dialog regulation catalog + overlap adjudication + authorization state
    # ------------------------------------------------------------------
    def _active_revision_clean_clauses(self, active: Any) -> list[dict[str, Any]]:
        """Return active-edition clauses after revision DAG resolution and blocked-clause removal."""
        rev_res = self.rev_resolver.resolve_revisions(
            clauses=active.clauses,
            edition_id=active.edition_id,
            config_hash=active.config_hash,
            strict_cycles=False,
        )
        active_ids = set(rev_res.active_clause_ids)
        return [c for c in active.clauses if str(c.get("clause_id")) in active_ids]

    @staticmethod
    def _policy_windows(active: Any) -> list[dict[str, Any]]:
        return list(active.policy.get("acl_policy_windows", []))

    @staticmethod
    def _legacy_overlap_layers(active: Any, override: Sequence[Mapping[str, Any]] | None = None) -> list[dict[str, Any]]:
        """Resolve legacy rule layers: explicit request override wins, else policy edition overlap."""
        if override is not None:
            return [dict(item) for item in override]
        overlap = active.policy.get("edition_overlap") or active.policy.get("authz_overlap")
        if not overlap:
            return []
        if isinstance(overlap, list):
            return [dict(item) for item in overlap]
        return [dict(overlap)]

    def build_regulation_catalog(
        self,
        credential: TechnicianCredential,
        station_id: str,
        query_time_utc: str | None = None,
        temporary_grants: Sequence[Mapping[str, Any] | TemporaryElevationGrant] = (),
        temporary_elevations: Sequence[Mapping[str, Any] | TemporaryElevationGrant] = (),
        legacy_layers: Sequence[Mapping[str, Any]] | None = None,
        edition_overlap: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        policy_windows: Sequence[Mapping[str, Any]] | None = None,
        issue_release: bool = True,
        record_ledger: bool = False,
    ) -> dict[str, Any]:
        """Return the currently queryable regulation list with the stamped credential status.

        Runs revision blocking first, then the overlap adjudication doctrine, and returns the
        full catalog dictionary (allowed entries, per-clause rulings, overlap diagnostics and
        a release receipt that later calls :meth:`revalidate_stored_release` can check).
        """
        q_time = query_time_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        active = self.vault.get_active_edition()
        active_clauses = self._active_revision_clean_clauses(active)
        windows = self._policy_windows(active) if policy_windows is None else list(policy_windows)
        if legacy_layers is None and edition_overlap is not None:
            legacy_layers = (
                [dict(edition_overlap)] if isinstance(edition_overlap, Mapping)
                else [dict(item) for item in edition_overlap]
            )
        layers = self._legacy_overlap_layers(active, legacy_layers)
        grants: list[Any] = list(temporary_grants) + list(temporary_elevations)
        catalog = self.authz_catalog.build_catalog(
            clauses=active_clauses,
            credential=credential,
            station_id=station_id,
            query_time_utc=q_time,
            edition_id=active.edition_id,
            config_hash=active.config_hash,
            version=active.version,
            policy_windows=windows,
            temporary_grants=grants,
            legacy_layers=layers,
            issue_release=issue_release,
        )
        payload = catalog.to_dict()
        payload["service_time_utc"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if record_ledger:
            self.ledger.append_receipt(
                entry_id=f"CHK-{uuid.uuid4().hex[:12].upper()}",
                edition_id=active.edition_id,
                config_hash=active.config_hash,
                tech_id=credential.tech_id,
                role_level=catalog.credential_status.role_level,
                station_id=station_id,
                query_text=f"CATALOG:{credential.tech_id}:{q_time}",
                decision_status="CATALOG_ISSUED" if catalog.credential_status.valid else "ACL_DENIED",
                reason_code=catalog.credential_status.status_code,
                cited_clauses=catalog.adjudication.eligible_clause_ids,
                checklist_lines=tuple(e.title for e in catalog.allowed_entries),
                recorded_at_utc=q_time,
            )
        return payload

    def revalidate_stored_release(
        self,
        release: Mapping[str, Any] | IssuedRelease,
        credential: TechnicianCredential | None = None,
        query_time_utc: str | None = None,
        temporary_grants: Sequence[Mapping[str, Any] | TemporaryElevationGrant] = (),
        legacy_layers: Sequence[Mapping[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Re-check an old catalog/search-result release against current state and edition."""
        active = self.vault.get_active_edition()
        active_clauses = self._active_revision_clean_clauses(active)
        windows = self._policy_windows(active)
        layers = self._legacy_overlap_layers(active, legacy_layers)
        result = self.authz_catalog.revalidate_release(
            release=release,
            clauses=active_clauses,
            credential=credential,
            query_time_utc=query_time_utc,
            current_config_hash=active.config_hash,
            policy_windows=windows,
            temporary_grants=temporary_grants,
            legacy_layers=layers,
        )
        return result.to_dict()

    def register_credential_state(
        self, credential: TechnicianCredential, reason: str = "CREDENTIAL_STATE_REGISTERED"
    ) -> dict[str, Any]:
        """Upsert the authoritative technician credential and bump its authorization generation."""
        record = self.credential_registry.upsert(credential, reason=reason)
        # Credential state change invalidates any adjudication cached for this technician.
        self.authz_catalog.invalidate_technician(credential.tech_id, reason=reason)
        return record.to_dict()

    def mutate_credential_state(
        self,
        tech_id: str,
        action: str,
        value: str | None = None,
        kind: str = "subsystem",
        reason: str | None = None,
    ) -> dict[str, Any]:
        """Apply suspend/reinstate/demote/revoke-endorsement/add-endorsement and invalidate rulings."""
        action = action.lower()
        if action == "suspend":
            record = self.credential_registry.suspend(tech_id, reason=reason or "TECHNICIAN_SUSPENDED")
        elif action == "reinstate":
            record = self.credential_registry.reinstate(tech_id, reason=reason or "TECHNICIAN_REINSTATED")
        elif action == "demote":
            if not value:
                raise ValueError("demote requires the target role_level in 'value'")
            record = self.credential_registry.demote(tech_id, value, reason=reason or "TECHNICIAN_DEMOTED")
        elif action in ("revoke_endorsement", "revoke-endorsement", "revoke"):
            if not value:
                raise ValueError("revoke_endorsement requires the endorsement value in 'value'")
            record = self.credential_registry.revoke_endorsement(
                tech_id, kind, value, reason=reason or "ENDORSEMENT_REVOKED"
            )
        elif action in ("add_endorsement", "add-endorsement", "add"):
            if not value:
                raise ValueError("add_endorsement requires the endorsement value in 'value'")
            record = self.credential_registry.add_endorsement(
                tech_id, kind, value, reason=reason or "ENDORSEMENT_ADDED"
            )
        else:
            raise ValueError(
                f"Unknown credential state action {action!r}; supported: "
                "suspend, reinstate, demote, revoke_endorsement, add_endorsement"
            )
        self.authz_catalog.invalidate_technician(tech_id, reason=f"STATE_{action.upper()}")
        return record.to_dict()

    def register_temporary_grant(
        self, grant: Mapping[str, Any] | TemporaryElevationGrant
    ) -> dict[str, Any]:
        """Register a time-boxed temporary elevation grant (临时提级授权)."""
        stored = self.grant_registry.upsert(grant)
        # New grant does not change standing credential generations but must not reuse old rulings
        # computed without the grant; adjudication cache keys already include grants, so only the
        # technician-scoped entries are proactively cleared.
        self.authz_catalog.invalidate_technician(stored.tech_id, reason="TEMP_ELEVATION_REGISTERED")
        return stored.to_dict()

    def revoke_temporary_grant(self, grant_id: str, reason: str = "TEMP_ELEVATION_REVOKED") -> dict[str, Any]:
        stored = self.grant_registry.revoke(grant_id, reason=reason)
        self.authz_catalog.invalidate_technician(stored.tech_id, reason="TEMP_ELEVATION_REVOKED")
        return stored.to_dict()

    def list_credential_states(self) -> list[dict[str, Any]]:
        return [record.to_dict() for record in self.credential_registry.list_records()]

    def list_temporary_grants(self) -> list[dict[str, Any]]:
        return [grant.to_dict() for grant in self.grant_registry.list_grants()]

    # ---- descriptive aliases for the dialog catalog / invalidation surface ----
    def list_queryable_regulations(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Alias for :meth:`build_regulation_catalog` (the dialog regulation list)."""
        return self.build_regulation_catalog(*args, **kwargs)

    def adjudicate_overlap(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Alias for :meth:`build_regulation_catalog` emphasizing overlap adjudication."""
        return self.build_regulation_catalog(*args, **kwargs)

    def revalidate_search_result(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Alias for :meth:`revalidate_stored_release` for previously returned search results."""
        return self.revalidate_stored_release(*args, **kwargs)

    def upsert_technician_credential(self, credential: TechnicianCredential, reason: str = "") -> dict[str, Any]:
        """Alias for :meth:`register_credential_state`."""
        return self.register_credential_state(credential, reason=reason or "CREDENTIAL_STATE_REGISTERED")

    def apply_credential_state_action(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Alias for :meth:`mutate_credential_state`."""
        return self.mutate_credential_state(*args, **kwargs)

    def ask(
        self,
        query: str,
        credential: TechnicianCredential,
        station_id: str,
        query_time_utc: str | None = None,
        turns: Sequence[DialogTurn | Mapping[str, str]] = (),
        condition: ConditionProfile | Mapping[str, Any] | None = None,
        top_k: int = 5,
        record_ledger: bool = True,
        temporary_grants: Sequence[Mapping[str, Any] | TemporaryElevationGrant] = (),
        temporary_elevations: Sequence[Mapping[str, Any] | TemporaryElevationGrant] = (),
        legacy_layers: Sequence[Mapping[str, Any]] | None = None,
        edition_overlap: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
        include_catalog: bool = True,
    ) -> dict[str, Any]:
        """Run full ACL-pruned, revision-resolved, citation-grounded maintenance query pipeline."""
        q_time = query_time_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        active = self.vault.get_active_edition()

        # The authoritative registered state (post demotion/endorsement removal/suspension)
        # wins over a request-supplied credential; without a registry entry they are identical.
        active_cred, authz_generation, _cred_fp = self.authz_catalog.resolve_credential(credential)

        # 1. Lexer cleaning & offset preservation
        lexed = self.lexer.lex_query(query, turns=turns)

        # 2. Revision graph DAG resolution & revoked/superseded blocking
        rev_res = self.rev_resolver.resolve_revisions(
            clauses=active.clauses,
            edition_id=active.edition_id,
            config_hash=active.config_hash,
            strict_cycles=False,
        )
        active_clause_ids = set(rev_res.active_clause_ids)
        active_clauses = [c for c in active.clauses if str(c.get("clause_id")) in active_clause_ids]

        # 3. Pre-retrieval certified-role ACL pruning on active clauses only
        policy_windows = active.policy.get("acl_policy_windows", [])
        acl_res = self.acl_pruner.prune_clauses(
            clauses=active_clauses,
            credential=active_cred,
            station_id=station_id,
            query_time_utc=q_time,
            edition_id=active.edition_id,
            config_hash=active.config_hash,
            policy_windows=policy_windows,
        )

        # 3b. System overlap adjudication: temporary elevation vs regular rules and
        #     new edition vs legacy restriction layers. Its ruling is the authoritative
        #     candidate pool for this dialog turn and is returned as the queryable catalog.
        overlap_layers = self._legacy_overlap_layers(active, legacy_layers)
        if overlap_layers == [] and edition_overlap is not None:
            overlap_layers = (
                [dict(edition_overlap)] if isinstance(edition_overlap, Mapping)
                else [dict(item) for item in edition_overlap]
            )
        ask_grants: list[Any] = list(temporary_grants) + list(temporary_elevations)
        catalog = self.authz_catalog.build_catalog(
            clauses=active_clauses,
            credential=active_cred,
            station_id=station_id,
            query_time_utc=q_time,
            edition_id=active.edition_id,
            config_hash=active.config_hash,
            version=active.version,
            policy_windows=policy_windows,
            temporary_grants=ask_grants,
            legacy_layers=overlap_layers,
            credential_generation=authz_generation,
            issue_release=True,
        )
        catalog_payload = catalog.to_dict() if include_catalog else None
        eligible_set = set(catalog.adjudication.eligible_clause_ids)
        eligible_clauses = [c for c in active_clauses if str(c.get("clause_id")) in eligible_set]
        eligible_map = {str(c["clause_id"]): c for c in eligible_clauses}

        # 4. Hybrid BM25 + operating condition RRF retrieval strictly inside eligible pool
        fusion = self.fuser.fuse(
            eligible_clauses=eligible_clauses,
            query_text=lexed.resolved_query,
            query_domain_terms=lexed.domain_terms,
            query_part_codes=lexed.part_codes,
            query_condition=condition,
            top_k=top_k,
        )
        max_bm25 = max((c.bm25_raw for c in fusion.candidates), default=0.0)

        # 5. Helmholtz free-energy OOD check & sentence-level grounding
        ood = self.ground_checker.assess_ood(
            resolved_query=lexed.resolved_query,
            domain_terms=lexed.domain_terms,
            part_codes=lexed.part_codes,
            max_bm25=max_bm25,
        )
        if not acl_res.credential_valid:
            # Credential invalid takes explicit precedence
            checklist_sentences: list[str] = []
            grounding = self.ground_checker.verify_checklist_grounding(
                sentences=checklist_sentences,
                authorized_active_clauses=eligible_map,
                edition_id=active.edition_id,
                ood_assessment=ood,
            )
            decision_status = "ACL_DENIED"
            reason_code = acl_res.credential_status_code
        elif ood.is_ood:
            checklist_sentences = []
            grounding = self.ground_checker.verify_checklist_grounding(
                sentences=checklist_sentences,
                authorized_active_clauses=eligible_map,
                edition_id=active.edition_id,
                ood_assessment=ood,
            )
            decision_status = grounding.decision_status
            reason_code = grounding.reason_code
        elif not eligible_clauses or fusion.status_code == "ZERO_LEXICAL_MATCH":
            checklist_sentences = []
            grounding = self.ground_checker.verify_checklist_grounding(
                sentences=checklist_sentences,
                authorized_active_clauses=eligible_map,
                edition_id=active.edition_id,
                ood_assessment=ood,
            )
            decision_status = "NO_AUTHORIZED_MATCH"
            reason_code = (
                "ACL_PRUNED_ALL_CANDIDATES" if not eligible_clauses else "ZERO_LEXICAL_MATCH_IN_ELIGIBLE_POOL"
            )
        else:
            positive_hits = [
                eligible_map[cand.clause_id]
                for cand in fusion.candidates
                if cand.bm25_raw > 0.0 and cand.clause_id in eligible_map
            ]
            checklist_sentences = self.ground_checker.synthesize_checklist_sentences(
                top_clauses=positive_hits,
                edition_id=active.edition_id,
                max_steps=3,
            )
            grounding = self.ground_checker.verify_checklist_grounding(
                sentences=checklist_sentences,
                authorized_active_clauses=eligible_map,
                edition_id=active.edition_id,
                ood_assessment=ood,
            )
            decision_status = grounding.decision_status
            reason_code = grounding.reason_code

        cited_ids = tuple(
            dict.fromkeys(item.cited_clause_id for item in grounding.items if item.verified and item.cited_clause_id)
        )
        checklist_lines = tuple(item.statement for item in grounding.items if item.verified)

        ledger_entry = None
        if record_ledger:
            entry_id = f"CHK-{uuid.uuid4().hex[:12].upper()}"
            ledger_entry = self.ledger.append_receipt(
                entry_id=entry_id,
                edition_id=active.edition_id,
                config_hash=active.config_hash,
                tech_id=active_cred.tech_id,
                role_level=active_cred.role_level,
                station_id=station_id,
                query_text=lexed.resolved_query,
                decision_status=decision_status,
                reason_code=reason_code,
                cited_clauses=cited_ids,
                checklist_lines=checklist_lines,
                recorded_at_utc=q_time,
            )

        return {
            "edition_id": active.edition_id,
            "version": active.version,
            "config_hash": active.config_hash,
            "decision_status": decision_status,
            "reason_code": reason_code,
            "regulation_catalog": catalog_payload,
            "lexed_query": {
                "raw_query": lexed.raw_query,
                "normalized_query": lexed.normalized_query,
                "resolved_query": lexed.resolved_query,
                "stripped_zero_width_count": lexed.stripped_zero_width_count,
                "domain_terms": list(lexed.domain_terms),
                "part_codes": list(lexed.part_codes),
                "token_count": len(lexed.tokens),
            },
            "acl_summary": {
                "credential_valid": acl_res.credential_valid,
                "credential_status_code": acl_res.credential_status_code,
                "eligible_clause_ids": list(acl_res.eligible_clause_ids),
                "denied_count": len(acl_res.denied_decisions),
                "denied_clauses": [
                    {"clause_id": d.clause_id, "reason_code": d.reason_code}
                    for d in acl_res.denied_decisions
                ],
            },
            "revision_summary": {
                "is_dag_clean": rev_res.is_dag_clean,
                "active_clause_ids": list(rev_res.active_clause_ids),
                "blocked_clauses": [
                    {"clause_id": b.clause_id, "status": b.status, "reason_code": b.reason_code}
                    for b in rev_res.blocked_clauses
                ],
            },
            "retrieved_clauses": [
                {
                    "clause_id": c.clause_id,
                    "title": c.title,
                    "bm25_raw": round(c.bm25_raw, 4),
                    "condition_cosine": round(c.condition_cosine, 4),
                    "rrf_score": round(c.rrf_score, 6),
                    "final_rank": c.final_rank,
                }
                for c in fusion.candidates
                if c.bm25_raw > 0.0
            ],
            "ood_assessment": {
                "is_ood": ood.is_ood,
                "reason_code": ood.reason_code,
                "free_energy": ood.free_energy,
                "threshold": ood.free_energy_threshold,
                "predicted_intent": ood.predicted_intent,
                "max_calibrated_prob": ood.max_calibrated_prob,
            },
            "checklist": list(checklist_lines),
            "cited_clauses": list(cited_ids),
            "grounding_ratio": grounding.grounding_ratio,
            "ledger_entry_hash": ledger_entry.entry_hash if ledger_entry else None,
        }

    def evaluate_cases(
        self,
        cases: Sequence[Mapping[str, Any]],
        technicians_by_id: Mapping[str, TechnicianCredential],
        station_id: str = "SUMMIT_ST",
        query_time_utc: str = "2026-06-15T08:00:00Z",
    ) -> EvalReport:
        """Run offline RAG evaluation across benchmark cases using live engine predictions."""

        def _predict(case: EvalCase) -> EvalPrediction:
            cred = technicians_by_id[case.tech_id]
            res = self.ask(
                query=case.query,
                credential=cred,
                station_id=station_id,
                query_time_utc=query_time_utc,
                record_ledger=False,
            )
            retrieved = tuple(item["clause_id"] for item in res["retrieved_clauses"])
            cited = tuple(res["cited_clauses"])
            total_sent = len(res["checklist"])
            verified_sent = total_sent if res["decision_status"] == "ISSUED" else 0
            return EvalPrediction(
                case_id=case.case_id,
                retrieved_clauses=retrieved,
                cited_clauses=cited,
                total_sentences=total_sent,
                verified_sentences=verified_sent,
                predicted_ood=bool(res["ood_assessment"]["is_ood"]),
                decision_status=str(res["decision_status"]),
            )

        return self.evaluator.run_benchmark(cases, _predict)
