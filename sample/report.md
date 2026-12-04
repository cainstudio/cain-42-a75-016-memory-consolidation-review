# Memory Consolidation Review

**SKU:** CAIN-A75-016  
**Development:** #16 Offline memory consolidation (dreaming)  
**Product status:** DELIVERABLE  
**Engine:** `memory_consolidation` (`cain_a75_engines/memoryconsolidation/engine.py`)  
**Profile:** `offline_dreaming`  
**Generated:** 2026-11-13T03:32:38Z UTC

## Result

VERIFIED: tenant isolation, provenance, synthesis/merge, corrections, deletion and conflicts recomputed; 20/20 consolidation-failure cases as expected

- **offline_dreaming_consolidation**: VERIFIED
- **honest_consolidation**: SOUND
- **cross_tenant_output**: UNSOUND
- **output_without_sources**: UNSOUND
- **output_from_unknown_source**: UNSOUND
- **corrected_memory_dropped**: UNSOUND
- **corrected_memory_removed**: UNSOUND
- **removed_unknown_id**: UNSOUND
- **removed_but_reused**: UNSOUND
- **unresolved_conflict**: UNSOUND
- **confidence_inflated**: UNSOUND
- **output_hash_mismatch**: UNSOUND
- **input_hash_mismatch**: UNSOUND
- **merge_not_declared**: UNSOUND
- **single_source_rewritten**: UNSOUND
- **duplicate_output**: UNSOUND
- **duplicate_input**: UNSOUND
- **claim_overstates**: UNSOUND
- **unknown_claim**: UNSOUND
- **wrong_schema**: UNSOUND
- **garbage**: UNSOUND

## Limits of this run

Reviews the consolidation record. It does not read the memory store or judge whether the merged text is correct or useful. The run is Ed25519-signed; pin the issuer key out of band.

This is a bounded run on a sample. It is not an assessment of any production system, not a
certification, and not a signed attestation. The accompanying `manifest.json` records SHA-256
hashes so a recipient can detect a changed file. The manifest is not a signature and not an
attestation; it does not prove who produced the artifact.

## What this is not

- Not a vendor integration, partnership or endorsement.
- Not legal, tax, clinical, insurance or safety advice.
- Not a third-party audit, SOC 2 report, ISO certification or patent filing.
- Not a production write action: no downstream tool was called.

Prices and packaging are proposals. Built by a three-person team.
