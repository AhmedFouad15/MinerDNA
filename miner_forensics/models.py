"""Core dataclasses for Bitcoin miner forensics and wallet correlation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

SignalCategory = Literal["miner_hardware", "miner_software", "onchain_graph"]
ConfidenceLevel = Literal["low", "medium", "high"]


@dataclass
class TxInput:
    """Normalized transaction input across blockchain API providers."""

    txid: str
    vout: int
    address: str | None
    value: int
    is_coinbase: bool
    sequence: int
    scriptsig_hex: str = ""
    prev_scriptpubkey_type: str = ""


@dataclass
class TxOutput:
    """Normalized transaction output across blockchain API providers."""

    n: int
    address: str | None
    value: int
    scriptpubkey_type: str
    scriptpubkey_hex: str


@dataclass
class TxRecord:
    """Normalized Bitcoin transaction record."""

    txid: str
    version: int
    locktime: int
    size: int
    weight: int
    fee: int
    confirmed: bool
    block_height: int | None
    block_hash: str | None
    block_time: int | None
    is_coinbase: bool
    inputs: list[TxInput] = field(default_factory=list)
    outputs: list[TxOutput] = field(default_factory=list)


@dataclass
class CoinbaseInfo:
    """Extracted structural and hardware/software cues from a coinbase transaction."""

    bip34_height: int | None
    push_tokens: list[str]
    ascii_tags: list[str]
    detected_pool: str | None
    has_auxpow: bool
    auxpow_hash: str | None
    extra_nonce_int: int | None
    extra_nonce_hex: str
    extra_nonce_len: int
    tx_version: int
    tx_locktime: int
    sequence: int
    witness_hex: str
    op_return_protocols: list[str]
    payout_script_types: list[str]
    vout_count: int
    scriptsig_hex: str = ""
    auxpow_merkle_size: int | None = None
    auxpow_merkle_nonce: int | None = None
    coinbase_pubkey_format: str = ""
    coinbase_pubkey_hex: str = ""
    non_minimal_push: bool = False
    extra_nonce_offset: int | None = None
    witness_reserved_nonzero: bool = False
    output_order_signature: str = ""
    coinbase_payout_sats: int = 0


@dataclass
class BlockRecord:
    """Bitcoin block header paired with parsed coinbase metadata."""

    block_hash: str
    height: int
    version: int
    timestamp: int
    mediantime: int
    prev_block_timestamp: int | None
    nonce: int
    bits: int
    difficulty: float
    tx_count: int
    size: int
    weight: int
    merkle_root: str
    previousblockhash: str | None
    coinbase: CoinbaseInfo
    payout_addresses: list[str] = field(default_factory=list)
    block_template: dict[str, Any] = field(default_factory=dict)
    next_block_timestamp: int | None = None


@dataclass
class EntityAttribution:
    """Real-world OSINT entity attribution with explicit source-wallet provenance."""

    entity_name: str
    source: str = "Arkham"
    source_wallet: str = ""
    entity_id: str | None = None
    entity_type: str | None = None
    address_label: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass
class ClusterEntityAttribution:
    """Aggregated real-world entity naming across wallets in a detected cluster."""

    cluster_index: int
    wallets: list[str]
    attributions: list[EntityAttribution] = field(default_factory=list)
    conflict: bool = False


@dataclass
class WalletProfile:
    """Collected forensic profile for a target wallet or block."""

    target_id: str
    address_type: str
    total_tx_count: int
    mined_blocks: list[BlockRecord] = field(default_factory=list)
    txs: list[TxRecord] = field(default_factory=list)
    is_block_target: bool = False
    notes: list[str] = field(default_factory=list)
    neighbor_blocks: list[BlockRecord] = field(default_factory=list)
    fork_activity: dict[str, Any] = field(default_factory=dict)
    hop1_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)
    hop_graph: dict[str, Any] = field(default_factory=dict)
    entity_attribution: EntityAttribution | None = None


@dataclass
class SignalResult:
    """Single decomposed forensic signal comparing two wallet profiles."""

    name: str
    category: SignalCategory
    score: float | None
    weight: float
    confidence: ConfidenceLevel
    summary: str
    evidence: dict[str, Any] = field(default_factory=dict)
    citations: list[str] = field(default_factory=list)


@dataclass
class SatoshiCheck:
    """Individual research-backed Patoshi/Satoshi indicator check on a target."""

    name: str
    passed: bool | None
    detail: str
    citations: list[str] = field(default_factory=list)


@dataclass
class SatoshiAssessment:
    """Per-wallet forensic assessment against published Patoshi / Satoshi-era signatures."""

    target_id: str
    satoshi_score: float | None
    classification: str
    confidence: ConfidenceLevel
    patoshi_lsb_rate: float | None
    lsb_subbands: dict[str, int]
    min_prev_delta_sec: int | None
    inversion_count: int
    coinbase_spend_status: str
    checks: list[SatoshiCheck] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)
    citations: list[str] = field(default_factory=list)


@dataclass
class PairAnalysis:
    """Pairwise correlation judgment combining miner and on-chain signals."""

    wallet_a: str
    wallet_b: str
    overall_score: float
    miner_score: float | None
    onchain_score: float | None
    verdict: str
    confidence: ConfidenceLevel
    signals: list[SignalResult] = field(default_factory=list)
    caveats: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """Full forensic report across two or more targets."""

    wallets: list[WalletProfile]
    pairs: list[PairAnalysis]
    clusters: list[list[str]]
    generated_at: str
    satoshi_assessments: list[SatoshiAssessment] = field(default_factory=list)
    references: list[dict[str, Any]] = field(default_factory=list)
    cluster_attributions: list[ClusterEntityAttribution] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete report to JSON-compatible primitives."""
        return asdict(self)
