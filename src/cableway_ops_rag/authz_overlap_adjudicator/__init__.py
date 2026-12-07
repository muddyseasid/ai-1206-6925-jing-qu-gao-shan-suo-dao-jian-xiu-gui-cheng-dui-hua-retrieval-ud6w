"""Compatibility alias for :mod:`cableway_ops_rag.authz_catalog` (authz overlap adjudicator)."""

from __future__ import annotations

import sys

from cableway_ops_rag.authz_catalog import contracts as _contracts
from cableway_ops_rag.authz_catalog import service as _service

sys.modules[f"{__name__}.contracts"] = _contracts
sys.modules[f"{__name__}.service"] = _service

from cableway_ops_rag.authz_catalog import (  # noqa: E402
    ADJUDICATION_POLICY_ID,
    AuthzCatalogService,
    AuthorityOverlapDiagnostic,
    CatalogClauseEntry,
    ClauseAdjudication,
    CredentialStateEvent,
    CredentialStateRecord,
    CredentialStateRegistry,
    CredentialStatusSnapshot,
    IssuedRelease,
    LegacyRuleLayer,
    OverlapAdjudicator,
    RegulationCatalog,
    ReleaseRevalidation,
    TemporaryElevationGrant,
    TemporaryGrantRegistry,
    coerce_grant,
    coerce_legacy_layer,
    coerce_policy_window,
)

__all__ = [
    "ADJUDICATION_POLICY_ID",
    "AuthzCatalogService",
    "AuthorityOverlapDiagnostic",
    "CatalogClauseEntry",
    "ClauseAdjudication",
    "CredentialStateEvent",
    "CredentialStateRecord",
    "CredentialStateRegistry",
    "CredentialStatusSnapshot",
    "IssuedRelease",
    "LegacyRuleLayer",
    "OverlapAdjudicator",
    "RegulationCatalog",
    "ReleaseRevalidation",
    "TemporaryElevationGrant",
    "TemporaryGrantRegistry",
    "coerce_grant",
    "coerce_legacy_layer",
    "coerce_policy_window",
]
