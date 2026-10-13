// SPDX-License-Identifier: Apache-2.0
// Copyright 2025 Keylime Authors

//! EK certificate verification against a TPM manufacturer trust store.
//!
//! Mirrors the behavior of the Python tenant's `cert_utils.verify_cert()`:
//! loads all `*.pem` CA certificates from a trust store directory and verifies
//! the EK certificate chain using OpenSSL's X.509 store verification.

use openssl::stack::Stack;
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::{X509StoreContext, X509};
use std::path::Path;
use thiserror::Error;

/// Errors produced by EK certificate operations.
#[derive(Debug, Error)]
pub enum EkCertError {
    /// Failed to read or parse PEM files from the trust store directory.
    #[error("Failed to load cert store from '{path}': {source}")]
    StoreLoad {
        /// Directory path that could not be loaded.
        path: String,
        /// Underlying OpenSSL error.
        source: openssl::error::ErrorStack,
    },
    /// The trust store directory exists but contains no parseable CA certs.
    #[error("No CA certificates found in trust store directory: {0}")]
    EmptyStore(String),
    /// The EK certificate bytes could not be parsed as DER or PEM.
    #[error("Failed to parse EK certificate: {source}")]
    ParseError {
        /// Underlying OpenSSL error.
        source: openssl::error::ErrorStack,
    },
    /// The EK certificate is not trusted by any CA in the store.
    #[error("EK certificate verification failed: {0}")]
    VerificationFailed(String),
    /// An I/O error occurred while reading the trust store directory.
    #[error("I/O error reading trust store directory '{path}': {source}")]
    Io {
        /// Directory path.
        path: String,
        /// Underlying I/O error.
        source: std::io::Error,
    },
}

/// Load all `*.pem` files from `dir` into an OpenSSL [`X509Store`].
///
/// Returns [`EkCertError::EmptyStore`] if the directory exists but contains
/// no parseable CA certificates (so callers get a clear error rather than
/// silently accepting every EK cert).
pub fn load_cert_store(dir: &Path) -> Result<X509Store, EkCertError> {
    let dir_str = dir.display().to_string();

    let entries = std::fs::read_dir(dir).map_err(|e| EkCertError::Io {
        path: dir_str.clone(),
        source: e,
    })?;

    let mut builder =
        X509StoreBuilder::new().map_err(|e| EkCertError::StoreLoad {
            path: dir_str.clone(),
            source: e,
        })?;

    let mut loaded = 0usize;

    for entry in entries {
        let entry = entry.map_err(|e| EkCertError::Io {
            path: dir_str.clone(),
            source: e,
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("pem") {
            continue;
        }

        let pem_data = std::fs::read(&path).map_err(|e| EkCertError::Io {
            path: path.display().to_string(),
            source: e,
        })?;

        // A PEM file may contain multiple certs; parse them all.
        match X509::stack_from_pem(&pem_data) {
            Ok(certs) => {
                for cert in certs {
                    builder.add_cert(cert).map_err(|e| {
                        EkCertError::StoreLoad {
                            path: dir_str.clone(),
                            source: e,
                        }
                    })?;
                    loaded += 1;
                }
            }
            Err(_) => {
                log::debug!(
                    "Skipping non-parseable PEM file: {}",
                    path.display()
                );
            }
        }
    }

    if loaded == 0 {
        return Err(EkCertError::EmptyStore(dir_str));
    }

    Ok(builder.build())
}

/// Return `true` if `data` is the `"emulator"` placeholder used by software TPMs.
///
/// The Python registrar stores `"emulator"` (as bytes, possibly base64-decoded)
/// when no real EK certificate is available from a TPM emulator.
pub fn is_emulator_cert(data: &[u8]) -> bool {
    data == b"emulator" || data.trim_ascii() == b"emulator"
}

/// Verify an EK certificate (DER-encoded bytes) against a trust store.
///
/// Uses OpenSSL's X.509 chain verification, which handles both direct CA
/// signatures and intermediate CA chains present in the store.
pub fn verify_ek_cert(
    ek_cert_der: &[u8],
    store: &X509Store,
) -> Result<(), EkCertError> {
    // Parse DER; fall back to PEM if DER parsing fails.
    let cert = X509::from_der(ek_cert_der)
        .or_else(|_| X509::from_pem(ek_cert_der))
        .map_err(|e| EkCertError::ParseError { source: e })?;

    let chain = Stack::new().map_err(|e| EkCertError::StoreLoad {
        path: String::new(),
        source: e,
    })?;

    let mut ctx =
        X509StoreContext::new().map_err(|e| EkCertError::StoreLoad {
            path: String::new(),
            source: e,
        })?;

    let verified = ctx
        .init(store, &cert, &chain, |c| c.verify_cert())
        .map_err(|e| {
            EkCertError::VerificationFailed(format!("OpenSSL error: {e}"))
        })?;

    if verified {
        Ok(())
    } else {
        Err(EkCertError::VerificationFailed(ctx.error().to_string()))
    }
}

/// Verify the EK certificate for an agent during pull-model enrollment.
///
/// Decodes the base64 EK cert from the registrar response, handles the TPM
/// emulator bypass (`KEYLIME_TEST=1`), and verifies the certificate chain
/// against the configured trust store.
///
/// Returns `Ok(())` if verification succeeds or is skipped (e.g., emulator
/// mode, `require_ek_cert = false`). Returns `Err(CommandError)` when
/// `require_ek_cert = true` and verification fails.
pub fn check_ek_cert(
    ekcert_b64: Option<&str>,
    tpm_cfg: &crate::config::TpmConfig,
    agent_id: &str,
    output: &crate::output::OutputHandler,
) -> Result<(), crate::commands::error::CommandError> {
    use crate::commands::error::CommandError;
    use base64::{engine::general_purpose::STANDARD, Engine};

    let is_test_mode = std::env::var("KEYLIME_TEST").as_deref() == Ok("1");

    let ek_cert_der = match ekcert_b64 {
        None | Some("") => {
            if tpm_cfg.require_ek_cert {
                return Err(CommandError::agent_operation_failed(
                    agent_id,
                    "ek_cert_verification",
                    "No EK certificate provided by registrar; \
                     set require_ek_cert = false to skip verification",
                ));
            }
            log::warn!(
                "Agent {agent_id}: no EK certificate provided, \
                 skipping verification (require_ek_cert=false)"
            );
            return Ok(());
        }
        Some(b64) => STANDARD.decode(b64).map_err(|e| {
            CommandError::agent_operation_failed(
                agent_id,
                "ek_cert_verification",
                format!("Failed to base64-decode EK certificate: {e}"),
            )
        })?,
    };

    // Emulator bypass: software TPMs produce the literal string "emulator".
    if is_emulator_cert(&ek_cert_der) {
        if is_test_mode {
            output.info(format!(
                "Agent {agent_id}: TPM emulator detected, \
                 skipping EK cert verification (KEYLIME_TEST=1)"
            ));
            return Ok(());
        }
        if !tpm_cfg.require_ek_cert {
            log::warn!(
                "Agent {agent_id}: TPM emulator EK cert without KEYLIME_TEST=1; \
                 skipping (require_ek_cert=false)"
            );
            return Ok(());
        }
        return Err(CommandError::agent_operation_failed(
            agent_id,
            "ek_cert_verification",
            "TPM emulator detected but KEYLIME_TEST=1 is not set; \
             set KEYLIME_TEST=1 for emulator testing or \
             require_ek_cert = false to suppress this check",
        ));
    }

    output.progress(format!("Verifying EK certificate for agent {agent_id}"));

    let cert_store_path = Path::new(&tpm_cfg.cert_store);
    let store = load_cert_store(cert_store_path).map_err(|e| {
        CommandError::agent_operation_failed(
            agent_id,
            "ek_cert_verification",
            format!(
                "Failed to load EK CA trust store from '{}': {e}",
                tpm_cfg.cert_store
            ),
        )
    })?;

    match verify_ek_cert(&ek_cert_der, &store) {
        Ok(()) => {
            output.info(format!(
                "Agent {agent_id}: EK certificate verified successfully"
            ));
            Ok(())
        }
        Err(e) => {
            if tpm_cfg.require_ek_cert {
                Err(CommandError::agent_operation_failed(
                    agent_id,
                    "ek_cert_verification",
                    format!("EK certificate verification failed: {e}"),
                ))
            } else {
                log::warn!(
                    "Agent {agent_id}: EK cert verification failed \
                     (require_ek_cert=false): {e}"
                );
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_is_emulator_cert_positive() {
        assert!(is_emulator_cert(b"emulator"));
        assert!(is_emulator_cert(b"emulator\n"));
        assert!(is_emulator_cert(b" emulator "));
    }

    #[test]
    fn test_is_emulator_cert_negative() {
        // Random DER-like bytes
        assert!(!is_emulator_cert(b"\x30\x82\x01\x02"));
        assert!(!is_emulator_cert(b""));
        assert!(!is_emulator_cert(b"emulato"));
    }

    #[test]
    fn test_load_cert_store_empty_dir() {
        let tmp = TempDir::new().unwrap(); //#[allow_ci]
        let result = load_cert_store(tmp.path());
        assert!(matches!(result, Err(EkCertError::EmptyStore(_))));
    }

    #[test]
    fn test_load_cert_store_nonexistent() {
        let result =
            load_cert_store(Path::new("/nonexistent/path/tpm_cert_store"));
        assert!(matches!(result, Err(EkCertError::Io { .. })));
    }

    #[test]
    fn test_load_cert_store_ignores_non_pem_files() {
        let tmp = TempDir::new().unwrap(); //#[allow_ci]
                                           // Create a non-pem file
        std::fs::write(tmp.path().join("not_a_cert.txt"), b"junk").unwrap(); //#[allow_ci]
        let result = load_cert_store(tmp.path());
        // Only .pem files are loaded; txt file is ignored → EmptyStore
        assert!(matches!(result, Err(EkCertError::EmptyStore(_))));
    }
}
