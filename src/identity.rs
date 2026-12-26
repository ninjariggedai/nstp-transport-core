//! Bounded certificate-fingerprint to application-principal mapping.
//!
//! The embedding application remains responsible for persisting and loading
//! this registry from a trusted store. This in-memory type provides deterministic
//! lookup, certificate rotation (multiple fingerprints per principal), and
//! immediate revocation without treating certificate subject strings as identity.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

use crate::session::MAX_CERTIFICATE_PARTICIPANT_ID;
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

    /// Lowercase hexadecimal representation for configuration.
    pub fn to_hex(&self) -> String {
        use std::fmt::Write as _;

        let mut encoded = String::with_capacity(self.0.len() * 2);
        for byte in self.0 {
            write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
        }
        encoded
    }

    /// Parse exactly 64 hexadecimal characters (uppercase or lowercase).
    pub fn from_hex(value: &str) -> Result<Self, CertificateIdentityError> {
        if value.len() != 64 || !value.is_ascii() {
            return Err(CertificateIdentityError::InvalidFingerprint);
        }
        let mut bytes = [0u8; 32];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let offset = index * 2;
            *byte = u8::from_str_radix(&value[offset..offset + 2], 16)
                .map_err(|_| CertificateIdentityError::InvalidFingerprint)?;
        }
        Ok(Self(bytes))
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
    InvalidSnapshot,
    SnapshotChecksumMismatch,
    InvalidFingerprint,
    ReservedParticipantId,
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
        if participant.0 > MAX_CERTIFICATE_PARTICIPANT_ID {
            return Err(CertificateIdentityError::ReservedParticipantId);
        }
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
        self.bindings.insert(
            fingerprint,
            Binding {
                participant,
                revoked: false,
            },
        );
        Ok(())
    }

    /// Resolve a TLS-verified leaf certificate DER to its application principal.
    pub fn resolve_der(&self, certificate_der: &[u8]) -> Option<ParticipantId> {
        let fingerprint = CertificateFingerprint::from_der(certificate_der)?;
        self.resolve_fingerprint(fingerprint)
    }

    pub fn resolve_fingerprint(
        &self,
        fingerprint: CertificateFingerprint,
    ) -> Option<ParticipantId> {
        self.bindings
            .get(&fingerprint)
            .filter(|binding| !binding.revoked)
            .map(|binding| binding.participant)
    }

    /// Revoke one fingerprint immediately. Other rotated certificates for the
    /// same participant remain valid until individually revoked.
    pub fn revoke(
        &mut self,
        fingerprint: CertificateFingerprint,
    ) -> Result<(), CertificateIdentityError> {
        let binding = self
            .bindings
            .get_mut(&fingerprint)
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
        self.bindings
            .values()
            .filter(|binding| !binding.revoked)
            .count()
    }

    /// Encode a deterministic, versioned snapshot suitable for storage by the
    /// embedding application. The snapshot contains identity metadata, not
    /// secrets; protect its integrity and access at the storage layer.
    ///
    /// Format: NSTI | version:u16 | count:u32 | sorted entries | SHA-256 checksum.
    /// Each entry is fingerprint[32] | participant_id:u64 | revoked:u8.
    pub fn encode_snapshot(&self) -> Vec<u8> {
        let mut entries: Vec<_> = self.bindings.iter().collect();
        entries.sort_unstable_by_key(|(fingerprint, _)| fingerprint.0);
        let mut snapshot = Vec::with_capacity(10 + entries.len() * 41 + 32);
        snapshot.extend_from_slice(b"NSTI");
        snapshot.extend_from_slice(&1u16.to_be_bytes());
        snapshot.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (fingerprint, binding) in entries {
            snapshot.extend_from_slice(&fingerprint.0);
            snapshot.extend_from_slice(&binding.participant.0.to_be_bytes());
            snapshot.push(u8::from(binding.revoked));
        }
        let checksum = Sha256::digest(&snapshot);
        snapshot.extend_from_slice(&checksum);
        snapshot
    }

    /// Restore a registry snapshot. Rejects unknown versions, malformed or
    /// duplicate entries, invalid flags, oversized snapshots, and corruption.
    /// A checksum detects accidental damage; it is not a signature or MAC.
    pub fn decode_snapshot(
        snapshot: &[u8],
        capacity: usize,
    ) -> Result<Self, CertificateIdentityError> {
        const HEADER_LEN: usize = 10;
        const ENTRY_LEN: usize = 41;
        const CHECKSUM_LEN: usize = 32;
        if snapshot.len() < HEADER_LEN + CHECKSUM_LEN || &snapshot[..4] != b"NSTI" {
            return Err(CertificateIdentityError::InvalidSnapshot);
        }
        let version = u16::from_be_bytes([snapshot[4], snapshot[5]]);
        if version != 1 {
            return Err(CertificateIdentityError::InvalidSnapshot);
        }
        let count = u32::from_be_bytes(
            snapshot[6..10]
                .try_into()
                .map_err(|_| CertificateIdentityError::InvalidSnapshot)?,
        ) as usize;
        if count > capacity.clamp(1, MAX_CERTIFICATE_IDENTITIES) {
            return Err(CertificateIdentityError::CapacityReached);
        }
        let expected_len = HEADER_LEN
            .checked_add(
                count
                    .checked_mul(ENTRY_LEN)
                    .ok_or(CertificateIdentityError::InvalidSnapshot)?,
            )
            .and_then(|length| length.checked_add(CHECKSUM_LEN))
            .ok_or(CertificateIdentityError::InvalidSnapshot)?;
        if snapshot.len() != expected_len {
            return Err(CertificateIdentityError::InvalidSnapshot);
        }
        let checksum_offset = expected_len - CHECKSUM_LEN;
        let checksum = Sha256::digest(&snapshot[..checksum_offset]);
        if !bool::from(checksum.as_slice().ct_eq(&snapshot[checksum_offset..])) {
            return Err(CertificateIdentityError::SnapshotChecksumMismatch);
        }

        let mut registry = Self::new(capacity);
        for entry in snapshot[HEADER_LEN..checksum_offset].chunks_exact(ENTRY_LEN) {
            let mut fingerprint_bytes = [0u8; 32];
            fingerprint_bytes.copy_from_slice(&entry[..32]);
            let fingerprint = CertificateFingerprint(fingerprint_bytes);
            let participant = ParticipantId(u64::from_be_bytes(
                entry[32..40]
                    .try_into()
                    .map_err(|_| CertificateIdentityError::InvalidSnapshot)?,
            ));
            if participant.0 > MAX_CERTIFICATE_PARTICIPANT_ID {
                return Err(CertificateIdentityError::ReservedParticipantId);
            }
            let revoked = match entry[40] {
                0 => false,
                1 => true,
                _ => return Err(CertificateIdentityError::InvalidSnapshot),
            };
            if registry
                .bindings
                .insert(
                    fingerprint,
                    Binding {
                        participant,
                        revoked,
                    },
                )
                .is_some()
            {
                return Err(CertificateIdentityError::InvalidSnapshot);
            }
        }
        Ok(registry)
    }
}

#[cfg(test)]
mod tests {
    use super::{CertificateIdentityError, CertificateIdentityRegistry};
    use crate::ParticipantId;

    #[test]
    fn certificate_rotation_maps_multiple_fingerprints_to_one_principal() {
        let mut identities = CertificateIdentityRegistry::new(4);
        let old = identities
            .register_der(b"old test certificate", ParticipantId(42))
            .unwrap();
        let new = identities
            .register_der(b"new test certificate", ParticipantId(42))
            .unwrap();
        assert_eq!(
            identities.resolve_der(b"old test certificate"),
            Some(ParticipantId(42))
        );
        assert_eq!(
            identities.resolve_der(b"new test certificate"),
            Some(ParticipantId(42))
        );
        identities.revoke(old).unwrap();
        assert_eq!(identities.resolve_der(b"old test certificate"), None);
        assert_eq!(
            identities.resolve_der(b"new test certificate"),
            Some(ParticipantId(42))
        );
        assert_eq!(identities.active_len(), 1);
        assert_eq!(
            identities.register_fingerprint(old, ParticipantId(42)),
            Err(CertificateIdentityError::FingerprintAlreadyBound)
        );
        assert_ne!(old, new);
    }

    #[test]
    fn certificate_principals_cannot_use_the_anonymous_id_namespace() {
        use crate::session::ANONYMOUS_PARTICIPANT_ID_START;
        use sha2::{Digest, Sha256};

        let mut identities = CertificateIdentityRegistry::new(4);
        assert_eq!(
            identities.register_der(
                b"reserved principal",
                ParticipantId(ANONYMOUS_PARTICIPANT_ID_START)
            ),
            Err(CertificateIdentityError::ReservedParticipantId)
        );
        identities
            .register_der(
                b"highest certificate principal",
                ParticipantId(ANONYMOUS_PARTICIPANT_ID_START - 1),
            )
            .expect("highest certificate principal is valid");

        // Snapshot import must enforce the same namespace rule as registration.
        let mut valid = identities.encode_snapshot();
        let participant_offset = 10 + 32;
        valid[participant_offset..participant_offset + 8]
            .copy_from_slice(&ANONYMOUS_PARTICIPANT_ID_START.to_be_bytes());
        let checksum = Sha256::digest(&valid[..valid.len() - 32]);
        let checksum_offset = valid.len() - 32;
        valid[checksum_offset..].copy_from_slice(&checksum);
        assert_eq!(
            CertificateIdentityRegistry::decode_snapshot(&valid, 4).err(),
            Some(CertificateIdentityError::ReservedParticipantId)
        );
    }

    #[test]
    fn fingerprint_hex_round_trips_and_rejects_malformed_input() {
        let fingerprint = super::CertificateFingerprint::from_der(b"certificate").unwrap();
        let encoded = fingerprint.to_hex();
        assert_eq!(
            super::CertificateFingerprint::from_hex(&encoded).unwrap(),
            fingerprint
        );
        assert_eq!(
            super::CertificateFingerprint::from_hex(&encoded.to_uppercase()).unwrap(),
            fingerprint
        );
        assert_eq!(
            super::CertificateFingerprint::from_hex("xyz"),
            Err(CertificateIdentityError::InvalidFingerprint)
        );
    }

    #[test]
    fn snapshot_round_trip_preserves_rotation_and_revocation_tombstones() {
        let mut original = CertificateIdentityRegistry::new(8);
        let revoked = original
            .register_der(b"revoked cert", ParticipantId(7))
            .unwrap();
        original
            .register_der(b"active cert", ParticipantId(7))
            .unwrap();
        original.revoke(revoked).unwrap();

        let encoded = original.encode_snapshot();
        let mut restored = CertificateIdentityRegistry::decode_snapshot(&encoded, 8).unwrap();
        assert_eq!(restored.len(), 2);
        assert_eq!(restored.active_len(), 1);
        assert_eq!(restored.resolve_der(b"revoked cert"), None);
        assert_eq!(restored.resolve_der(b"active cert"), Some(ParticipantId(7)));
        assert_eq!(encoded, restored.encode_snapshot());
        assert_eq!(
            restored.register_der(b"revoked cert", ParticipantId(7)),
            Err(CertificateIdentityError::FingerprintAlreadyBound)
        );
    }

    #[test]
    fn snapshot_rejects_corruption_and_capacity_overflow() {
        let mut original = CertificateIdentityRegistry::new(2);
        original.register_der(b"one", ParticipantId(1)).unwrap();
        original.register_der(b"two", ParticipantId(2)).unwrap();
        let encoded = original.encode_snapshot();
        assert_eq!(
            CertificateIdentityRegistry::decode_snapshot(&encoded, 1).err(),
            Some(CertificateIdentityError::CapacityReached)
        );

        let mut corrupted = encoded.clone();
        corrupted[12] ^= 0x80;
        assert_eq!(
            CertificateIdentityRegistry::decode_snapshot(&corrupted, 2).err(),
            Some(CertificateIdentityError::SnapshotChecksumMismatch)
        );
        assert_eq!(
            CertificateIdentityRegistry::decode_snapshot(b"not a snapshot", 2).err(),
            Some(CertificateIdentityError::InvalidSnapshot)
        );
    }

    #[test]
    fn rejects_empty_unknown_conflicting_and_over_capacity_entries() {
        let mut identities = CertificateIdentityRegistry::new(1);
        assert_eq!(
            identities.register_der(b"", ParticipantId(1)),
            Err(CertificateIdentityError::EmptyCertificate)
        );
        let first = identities
            .register_der(b"cert one", ParticipantId(1))
            .unwrap();
        assert_eq!(
            identities.register_der(b"cert two", ParticipantId(2)),
            Err(CertificateIdentityError::CapacityReached)
        );
        assert_eq!(
            identities.register_fingerprint(first, ParticipantId(2)),
            Err(CertificateIdentityError::FingerprintAlreadyBound)
        );
        let unknown = super::CertificateFingerprint::from_der(b"unknown").unwrap();
        assert_eq!(
            identities.revoke(unknown),
            Err(CertificateIdentityError::UnknownFingerprint)
        );
        identities.revoke(first).unwrap();
        assert_eq!(
            identities.revoke(first),
            Err(CertificateIdentityError::AlreadyRevoked)
        );
    }
}
