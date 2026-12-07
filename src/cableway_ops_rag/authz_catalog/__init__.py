"""Dialog regulation catalog with certified-status stamping and overlap adjudication.

Public entry points:

* :class:`AuthzCatalogService` -- builds the queryable regulation catalog for a technician
  and revalidates previously issued search-result releases;
* :class:`OverlapAdjudicator` -- deterministic per-clause ruling over temporary elevation,
  regular policy windows and legacy edition rule layers;
* :class:`CredentialStateRegistry` / :class:`TemporaryGrantRegistry` -- monotonic technician
  state generations and time-boxed emergency elevations.
"""

from .contracts import (
    ADJUDICATION_POLICY_ID,
    REASON_ALLOWED_BASE,
    REASON_ALLOWED_VIA_GRANT,
    REASON_LEGACY_OVERLAP,
    RELEASE_BLOCKED_CREDENTIAL,
    RELEASE_FILTERED,
    RELEASE_INVALIDATED_EDITION,
    RELEASE_OK,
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
from .service import (
    AuthzCatalogService,
    CredentialStateRegistry,
    OverlapAdjudicator,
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
    "REASON_ALLOWED_BASE",
    "REASON_ALLOWED_VIA_GRANT",
    "REASON_LEGACY_OVERLAP",
    "RELEASE_BLOCKED_CREDENTIAL",
    "RELEASE_FILTERED",
    "RELEASE_INVALIDATED_EDITION",
    "RELEASE_OK",
    "coerce_grant",
    "coerce_legacy_layer",
    "coerce_policy_window",
]
