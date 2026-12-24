//! `memoize = hermetic` execution cache: a Level-1 key finds the executions of a command, and the
//! observed input root picks the one whose output may be used. Refuses caching or `COSE_Sign1`
//! receipts on non-zero exit.

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::exec::{HermeticMemoizeKey, MemoizeEntry};
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

const RECEIPT_AAD: &[u8] = b"fabric-memoize";

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct HermeticReceiptPayload {
    #[n(1)]
    pub level1_key: Digest32,
    #[n(2)]
    pub entry: MemoizeEntry,
    #[n(3)]
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
pub struct CachedExecution {
    pub output_cas_root: Digest32,
    pub receipt_cose1: CoseSign1Envelope,
}

/// Clean executions by Level-1 key digest, then by observed input root.
#[derive(Debug, Default)]
pub struct HermeticMemoizeCache {
    buckets: BTreeMap<Digest32, BTreeMap<Digest32, CachedExecution>>,
}

impl HermeticMemoizeCache {
    /// Record an execution ONLY when `exit_code == 0`; non-zero / `SIGKILL` exits fail closed
    /// without storing cache entries or signing a receipt!
    pub fn record_clean_exit(
        &mut self,
        key: &HermeticMemoizeKey,
        entry: MemoizeEntry,
        exit_code: i32,
        signing_key: &SigningKey,
        signer_id: HostId,
    ) -> FabricResult<Option<CoseSign1Envelope>> {
        if exit_code != 0 {
            return Ok(None);
        }
        let level1_key = key.digest()?;
        let payload = minicbor::to_vec(&HermeticReceiptPayload {
            level1_key,
            entry,
            exit_code,
        })
        .map_err(|e| FabricError::InvalidState(format!("encode memoize receipt: {e}")))?;
        let receipt = CoseSign1Envelope::sign_ed25519(
            signing_key,
            signer_id,
            Some("application/fabric-hermetic-receipt+cbor"),
            payload,
            RECEIPT_AAD,
        )?;
        self.buckets.entry(level1_key).or_default().insert(
            entry.observed_input_root,
            CachedExecution {
                output_cas_root: entry.output_root,
                receipt_cose1: receipt.clone(),
            },
        );
        Ok(Some(receipt))
    }

    /// Execution recorded under `key` for exactly `observed_input_root`, once its `COSE_Sign1` receipt verifies.
    pub fn lookup(
        &self,
        key: &HermeticMemoizeKey,
        observed_input_root: Digest32,
        verifying_key: &VerifyingKey,
    ) -> FabricResult<Option<&CachedExecution>> {
        Ok(self
            .buckets
            .get(&key.digest()?)
            .and_then(|bucket| bucket.get(&observed_input_root))
            .filter(|cached| {
                cached
                    .receipt_cose1
                    .verify_ed25519(verifying_key, RECEIPT_AAD)
                    .is_ok()
            }))
    }
}
