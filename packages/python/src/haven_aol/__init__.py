"""Haven-AOL — upload-side encryption library for conditional token-gated access on ICP.

Public surface:

* **v1** (token-gated, per-CID derivation) — exported from ``haven_aol.core``.
  Names are importable without the native extension; the ext-dependent
  functions require ``haven_aol_vetkeys`` at call time.
* **v3** (corpus-scoped, epoch-bound derivation) — exported from
  ``haven_aol.v3``. Pure Python, no native extension required.

v1 and v3 coexist forever; uploaders pick per-file via ``metadata.version``.
"""

# v1 surface. ``haven_aol.core`` imports without the native extension,
# so consumers who only need v3/v4 (pure Python — no native crypto
# extension) can load this package without ``haven_aol_vetkeys``
# installed, and the v1 names are always importable. The ext-dependent
# v1 functions (``derive_verification_key``, ``ibe_encrypt_aes_key``)
# raise ``ImportError`` at call time when the extension is absent;
# ``_V1_AVAILABLE`` indicates native-ext presence (mirroring
# ``haven_aol.core._VETKEYS_AVAILABLE``), never core-import success.
# Production consumers (haven-cli, haven-dapp's Python integration)
# MUST install the extension for VetKD derivation/IBE encryption.
#
# Cross-stack note: this lazy-import pattern is the same one used by
# ``cryptography``'s native binding fallback path. It is intentional
# and documented in ``tasking/sprint-3-shared-sdks/01-python-sdk-v3.md``
# (the SDK is "pure code + tests"; haven_aol_vetkeys is the consumer's
# responsibility).
from haven_aol.core import (
    _VETKEYS_AVAILABLE,
    compute_derivation_input,
    encrypt_file,
    derive_verification_key,
    ibe_encrypt_aes_key,
    build_gate_metadata,
    serialize_gate_metadata,
)

_V1_AVAILABLE = _VETKEYS_AVAILABLE

# v3 surface — always available (pure Python).
from haven_aol.v3 import (
    EPOCH_LENGTH_SECONDS,
    GATE_METADATA_VERSION_V3,
    EIP712_GATE_REQUEST_V3_TYPE_STRING,
    EIP712_GATE_REQUEST_V3_TYPEHASH,
    current_epoch,
    compute_derivation_input_v3,
    build_gate_metadata_v3,
    gate_metadata_v3_to_json,
    parse_gate_metadata_v3,
    parse_gate_metadata,
    build_eip712_gate_request_v3_typed_data,
)

# v4 surface — always available (pure Python).
from haven_aol.v4 import (
    GATE_METADATA_VERSION_V4,
    EIP712_GATE_REQUEST_V4_TYPE_STRING,
    EIP712_GATE_REQUEST_V4_TYPEHASH,
    MARKET_CAP_CACHE_TTL_SECONDS,
    BOND_ADDRESSES,
    is_bond_address,
    compute_derivation_input_v4,
    build_gate_metadata_v4,
    gate_metadata_v4_to_json,
    parse_gate_metadata_v4,
    build_eip712_gate_request_v4_typed_data,
)

#: v1 metadata version constant (re-exported for symmetry with v3).
GATE_METADATA_VERSION: int = 1

__all__ = [
    # v1 surface (always importable; ext-dependent functions raise
    # ImportError at call time when haven_aol_vetkeys is absent)
    "compute_derivation_input",
    "encrypt_file",
    "derive_verification_key",
    "ibe_encrypt_aes_key",
    "build_gate_metadata",
    "serialize_gate_metadata",
    "GATE_METADATA_VERSION",
    # v3 surface (always available)
    "EPOCH_LENGTH_SECONDS",
    "GATE_METADATA_VERSION_V3",
    "EIP712_GATE_REQUEST_V3_TYPE_STRING",
    "EIP712_GATE_REQUEST_V3_TYPEHASH",
    "current_epoch",
    "compute_derivation_input_v3",
    "build_gate_metadata_v3",
    "gate_metadata_v3_to_json",
    "parse_gate_metadata_v3",
    "parse_gate_metadata",
    "build_eip712_gate_request_v3_typed_data",
    # v4 surface (always available)
    "GATE_METADATA_VERSION_V4",
    "EIP712_GATE_REQUEST_V4_TYPE_STRING",
    "EIP712_GATE_REQUEST_V4_TYPEHASH",
    "MARKET_CAP_CACHE_TTL_SECONDS",
    "BOND_ADDRESSES",
    "is_bond_address",
    "compute_derivation_input_v4",
    "build_gate_metadata_v4",
    "gate_metadata_v4_to_json",
    "parse_gate_metadata_v4",
    "build_eip712_gate_request_v4_typed_data",
]
