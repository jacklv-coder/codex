use codex_utils_rustls_provider::ensure_rustls_crypto_provider;

#[test]
fn ensure_provider_installs_the_available_aws_lc_algorithms() {
    let expected_schemes = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .supported_schemes();

    ensure_rustls_crypto_provider();

    let Some(provider) = rustls::crypto::CryptoProvider::get_default() else {
        panic!("rustls provider should be installed");
    };
    assert_eq!(
        provider
            .signature_verification_algorithms
            .supported_schemes(),
        expected_schemes
    );
}
