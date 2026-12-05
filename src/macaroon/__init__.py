"""Public interface for the sec12-macaroons exercise."""

from .chain import (
    MAX_CAVEATS,
    STAGES,
    attenuate,
    authorize,
    caveat_predicate,
    compute_signature,
    discharge,
    parse_macaroon,
    satisfy_context,
    verify_root,
)

__all__ = [
    "MAX_CAVEATS",
    "STAGES",
    "attenuate",
    "authorize",
    "caveat_predicate",
    "compute_signature",
    "discharge",
    "parse_macaroon",
    "satisfy_context",
    "verify_root",
]