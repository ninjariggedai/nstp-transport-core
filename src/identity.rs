//! Bounded certificate-fingerprint to application-principal mapping.
//!
//! The embedding application remains responsible for persisting and loading
//! this registry from a trusted store. This in-memory type provides deterministic
//! lookup, certificate rotation (multiple fingerprints per principal), and
//! immediate revocation without treating certificate subject strings as identity.

use std::collections::HashMap;
use sha2::{Digest, Sha256};

use crate::ParticipantId;

/// Maximum active plus revoked certificate fingerprints tracked by one registry.
pub const MAX_CERTIFICATE_IDENTITIES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CertificateFingerprint([u8; 32]);

impl CertificateFingerprint {
    /// Calculate the SHA-256 fingerprint of the complete DER certificate.
    pub fn from_der(certificate_der: &[u8]) -> Option<Self> {
        if certificate_der.is_empty() {
            return None;
        }
        let digest = Sha256::digest(certificate_der);
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&digest);
        Some(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase, colon-separated hexadecimal representation for configuration.
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl std::fmt::Debug for CertificateFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CertificateFingerprint({})", self.to_hex())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateIdentityError {
    EmptyCertificate,
    CapacityReached,
    FingerprintAlreadyBound,
    UnknownFingerprint,
    AlreadyRevoked,
}

#[derive(Clone, Copy)]
struct Binding {
    participant: ParticipantId,
    revoked: bool,
}

/// A bounded mapping from certificate SHA-256 fingerprints to stable principals.
///
/// Multiple certificates may map to the same participant during rotation.
/// Revoked fingerprints remain tombstoned and cannot be registered again in
/// this registry instance. Persist both active bindings and tombstones in the
/// embedding application's trusted identity store.
pub struct CertificateIdentityRegistry {
    bindings: HashMap<CertificateFingerprint, Binding>,
    capacity: usize,
}

impl Default for CertificateIdentityRegistry {
    fn default() -> Self {
        Self::new(MAX_CERTIFICATE_IDENTITIES)
    }
}

impl CertificateIdentityRegistry {
    pub fn new(capacity: usize) -> Self {
        Self {
            bindings: HashMap::new(),
            capacity: capacity.clamp(1, MAX_CERTIFICATE_IDENTITIES),
        }
    }

    pub fn register_der(
        &mut self,
        certificate_der: &[u8],
        participant: ParticipantId,
    ) -> Result<CertificateFingerprint, CertificateIdentityError> {
        let fingerprint = CertificateFingerprint::from_der(certificate_der)
            .ok_or(CertificateIdentityError::EmptyCertificate)?;
        self.register_fingerprint(fingerprint, participant)?;
        Ok(fingerprint)
    }

    pub fn register_fingerprint(
        &mut self,
        fingerprint: CertificateFingerprint,
        participant: ParticipantId,
    ) -> Result<(), CertificateIdentityError> {
        if let Some(existing) = self.bindings.get(&fingerprint) {
            return if existing.participant == participant && !existing.revoked {
                Ok(())
            } else {
                Err(CertificateIdentityError::FingerprintAlreadyBound)
            };
        }
        if self.bindings.len() >= self.capacity {
            return Err(CertificateIdentityError::CapacityReached);
        }
        self.bindings.insert(fingerprint, Binding { participant, revoked: false });
        Ok(())
    }

    /// Resolve a TLS-verified leaf certificate DER to its application principal.
    pub fn resolve_der(&self, certificate_der: &[u8]) -> Option<ParticipantId> {
        let fingerprint = CertificateFingerprint::from_der(certificate_der)?;
        self.resolve_fingerprint(fingerprint)
    }

    pub fn resolve_fingerprint(&self, fingerprint: CertificateFingerprint) -> Option<ParticipantId> {
        self.bindings.get(&fingerprint)
            .filter(|binding| !binding.revoked)
            .map(|binding| binding.participant)
    }

    /// Revoke one fingerprint immediately. Other rotated certificates for the
    /// same participant remain valid until individually revoked.
    pub fn revoke(
        &mut self,
        fingerprint: CertificateFingerprint,
    ) -> Result<(), CertificateIdentityError> {
        let binding = self.bindings.get_mut(&fingerprint)
            .ok_or(CertificateIdentityError::UnknownFingerprint)?;
        if binding.revoked {
            return Err(CertificateIdentityError::AlreadyRevoked);
        }
        binding.revoked = true;
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }

    pub fn active_len(&self) -> usize {
        self.bindings.values().filter(|binding| !binding.revoked).count()
    }
}

#[cfg(test)]
mod tests {
    use super::{CertificateIdentityError, CertificateIdentityRegistry};
    use crate::ParticipantId;

    #[test]
    fn certificate_rotation_maps_multiple_fingerprints_to_one_principal() {
        let mut identities = CertificateIdentityRegistry::new(4);
        let old = identities.register_der(b"old test certificate", ParticipantId(42)).unwrap();
        let new = identities.register_der(b"new test certificate", ParticipantId(42)).unwrap();
        assert_eq!(identities.resolve_der(b"old test certificate"), Some(ParticipantId(42)));
        assert_eq!(identities.resolve_der(b"new test certificate"), Some(ParticipantId(42)));
        identities.revoke(old).unwrap();
        assert_eq!(identities.resolve_der(b"old test certificate"), None);
        assert_eq!(identities.resolve_der(b"new test certificate"), Some(ParticipantId(42)));
        assert_eq!(identities.active_len(), 1);
        assert_eq!(identities.register_fingerprint(old, ParticipantId(42)), Err(CertificateIdentityError::FingerprintAlreadyBound));
        assert_ne!(old, new);
    }

    #[test]
    fn rejects_empty_unknown_conflicting_and_over_capacity_entries() {
        let mut identities = CertificateIdentityRegistry::new(1);
        assert_eq!(identities.register_der(b"", ParticipantId(1)), Err(CertificateIdentityError::EmptyCertificate));
        let first = identities.register_der(b"cert one", ParticipantId(1)).unwrap();
        assert_eq!(identities.register_der(b"cert two", ParticipantId(2)), Err(CertificateIdentityError::CapacityReached));
        assert_eq!(identities.register_fingerprint(first, ParticipantId(2)), Err(CertificateIdentityError::FingerprintAlreadyBound));
        let unknown = super::CertificateFingerprint::from_der(b"unknown").unwrap();
        assert_eq!(identities.revoke(unknown), Err(CertificateIdentityError::UnknownFingerprint));
        identities.revoke(first).unwrap();
        assert_eq!(identities.revoke(first), Err(CertificateIdentityError::AlreadyRevoked));
    }
}
