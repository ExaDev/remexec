//! 2-level `memoize = hermetic` execution cache indexed strictly by `(arch, cpu_isa_profile)`
//! and domain-separated input digest, refusing caching or `COSE_Sign1` receipts on non-zero exit.

use std::collections::BTreeMap;

use ed25519_dalek::{SigningKey, VerifyingKey};
use fabric_schema::cose::CoseSign1Envelope;
use fabric_schema::identity::HostId;
use fabric_schema::lease::Digest32;
use fabric_traits::{FabricError, FabricResult};
use minicbor::{Decode, Encode};

#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
#[cbor(map)]
pub struct HermeticReceiptPayload {
    #[n(1)]
    pub arch: String,
    #[n(2)]
    pub cpu_isa_profile: String,
    #[n(3)]
    pub input_digest: Digest32,
    #[n(4)]
    pub output_cas_root: Digest32,
    #[n(5)]
    pub exit_code: i32,
}

#[derive(Debug, Clone)]
pub struct CachedExecution {
    pub output_cas_root: Digest32,
    pub receipt_cose1: CoseSign1Envelope,
}

/// 2-level ISA-partitioned cache (`(arch, cpu_isa_profile) -> input_digest -> CachedExecution`).
#[derive(Debug, Default)]
pub struct HermeticMemoizeCache {
    buckets: BTreeMap<(String, String), BTreeMap<Digest32, CachedExecution>>,
}

impl HermeticMemoizeCache {
    /// Compute canonical deterministic input key for a hermetic command invocation.
    pub fn compute_input_digest(
        binary_digest: Digest32,
        argv: &[String],
        env: &[(String, String)],
        input_tree_root: Digest32,
    ) -> Digest32 {
        let mut h = blake3::Hasher::new();
        h.update(b"fabric/hermetic_memoize/v1");
        h.update(&binary_digest.0);
        h.update(&input_tree_root.0);
        h.update(&(argv.len() as u64).to_le_bytes());
        for a in argv {
            h.update(&(a.len() as u32).to_le_bytes());
            h.update(a.as_bytes());
        }
        let mut sorted_env = env.to_vec();
        sorted_env.sort();
        h.update(&(sorted_env.len() as u64).to_le_bytes());
        for (k, v) in sorted_env {
            h.update(&(k.len() as u32).to_le_bytes());
            h.update(k.as_bytes());
            h.update(&(v.len() as u32).to_le_bytes());
            h.update(v.as_bytes());
        }
        Digest32(*h.finalize().as_bytes())
    }

    /// Record execution output ONLY when `exit_code == 0`; non-zero / `SIGKILL` exits fail closed
    /// without storing cache entries or signing a receipt!
    #[allow(clippy::too_many_arguments)]
    pub fn record_clean_exit(
        &mut self,
        arch: &str,
        cpu_isa_profile: &str,
        input_digest: Digest32,
        output_cas_root: Digest32,
        exit_code: i32,
        signing_key: &SigningKey,
        signer_id: HostId,
    ) -> FabricResult<Option<CoseSign1Envelope>> {
        if exit_code != 0 {
            return Ok(None);
        }
        let payload = minicbor::to_vec(&HermeticReceiptPayload {
            arch: arch.to_string(),
            cpu_isa_profile: cpu_isa_profile.to_string(),
            input_digest,
            output_cas_root,
            exit_code,
        })
        .map_err(|e| FabricError::InvalidState(format!("encode memoize receipt: {e}")))?;
        let env = CoseSign1Envelope::sign_ed25519(
            signing_key,
            signer_id,
            Some("application/fabric-hermetic-receipt+cbor"),
            payload,
            b"fabric-memoize",
        )?;
        self.buckets
            .entry((arch.to_string(), cpu_isa_profile.to_string()))
            .or_default()
            .insert(
                input_digest,
                CachedExecution {
                    output_cas_root,
                    receipt_cose1: env.clone(),
                },
            );
        Ok(Some(env))
    }

    /// Lookup by `(arch, cpu_isa_profile)` & `input_digest`, verifying the stored `COSE_Sign1` receipt.
    pub fn lookup(
        &self,
        arch: &str,
        cpu_isa_profile: &str,
        input_digest: Digest32,
        verifying_key: &VerifyingKey,
    ) -> Option<&CachedExecution> {
        let bucket = self
            .buckets
            .get(&(arch.to_string(), cpu_isa_profile.to_string()))?;
        let entry = bucket.get(&input_digest)?;
        entry
            .receipt_cose1
            .verify_ed25519(verifying_key, b"fabric-memoize")
            .ok()?;
        Some(entry)
    }
}
