mod initial_data_extract_stream;
#[cfg(windows)]
mod load_certs_windows;
mod stream;

pub use stream::SslStreamFactory;
pub(crate) use stream::{CompatibilityAuthorization, NodeLeaf, ObservedLeaf};

// PKI data is versioned and signed with the application. Never take roots
// from a profile or remote configuration. Only the normal trust path uses it.
#[cfg(any(windows, test))]
fn bundled_roots(
    builder: &mut openssl::x509::store::X509StoreBuilder,
) -> Result<usize, openssl::error::ErrorStack> {
    let roots = openssl::x509::X509::stack_from_pem(include_bytes!("../../../../ca/cacert.pem"))?;
    let mut count = 0;
    for root in roots {
        builder.add_cert(root)?;
        count += 1;
    }
    Ok(count)
}

#[test]
fn bundled_ca_store_is_complete() {
    use sha2::{Digest, Sha256};
    let bytes = include_bytes!("../../../../ca/cacert.pem");
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12"
    );
    let mut store = openssl::x509::store::X509StoreBuilder::new().unwrap();
    assert_eq!(bundled_roots(&mut store).unwrap(), 113);
}
