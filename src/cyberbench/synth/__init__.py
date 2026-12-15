"""Natural-language scenario synthesis, static taint analysis, pre-flight validation, and verification."""

from cyberbench.synth.generator import SynthResult, synthesize_bundle
from cyberbench.synth.llm import GatewayLLMClient, extract_json_block
from cyberbench.synth.pipeline import VerifyResult, run_verify_pipeline
from cyberbench.synth.skill_graph import SkillDocSummary, SpecContradiction
from cyberbench.synth.static_analyzer import (
    EnvVarRef,
    GuardConstraint,
    LocalStateRef,
    NetworkEndpoint,
    PackageEntry,
    TaintFlow,
    WalletStaticIndex,
    WalletStaticProfile,
    analyze_wallet,
    build_wallet_index,
    resolve_wallet_repo,
)
from cyberbench.synth.validator import SmokeStepResult, ValidationReport, validate_scenario

__all__ = [
    "EnvVarRef",
    "GatewayLLMClient",
    "GuardConstraint",
    "LocalStateRef",
    "NetworkEndpoint",
    "PackageEntry",
    "SkillDocSummary",
    "SmokeStepResult",
    "SpecContradiction",
    "SynthResult",
    "TaintFlow",
    "ValidationReport",
    "VerifyResult",
    "WalletStaticIndex",
    "WalletStaticProfile",
    "analyze_wallet",
    "build_wallet_index",
    "extract_json_block",
    "resolve_wallet_repo",
    "run_verify_pipeline",
    "synthesize_bundle",
    "validate_scenario",
]
