use std::sync::Once;

/// Ensures a process-wide rustls crypto provider is installed.
///
/// rustls cannot auto-select a provider when both `ring` and `aws-lc-rs`
/// features are enabled in the dependency graph.
pub fn ensure_rustls_crypto_provider() {
    static RUSTLS_PROVIDER_INIT: Once = Once::new();
    RUSTLS_PROVIDER_INIT.call_once(|| {
        // Prefer aws-lc-rs' broader WebPKI signature set. Installation remains
        // best-effort because another provider may already be installed, and
        // some embedded Linux environments expose a reduced aws-lc algorithm
        // set. Keep the provider installed instead of terminating the process;
        // rustls will still reject a certificate that actually requires an
        // unsupported verification scheme.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}
