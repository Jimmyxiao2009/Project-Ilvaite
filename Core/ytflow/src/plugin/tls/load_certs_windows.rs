use std::os::raw::{c_int, c_void};
use std::sync::OnceLock;

use foreign_types_shared::ForeignType;
use openssl::ssl::SslConnectorBuilder;
use openssl::x509::store::{X509Store, X509StoreBuilder};
use openssl::x509::X509;
use windows::core::ComInterface;
use windows::Security::Cryptography::Certificates;
use windows::Storage::Streams::IBuffer;
use windows::Win32::System::WinRT::IBufferByteAccess;

static CERT_STORE: OnceLock<X509Store> = OnceLock::new();

pub(crate) fn query_slice_from_ibuffer_mut(buf: &mut IBuffer) -> &mut [u8] {
    let len = buf.Length().unwrap() as _;
    let byte_access: IBufferByteAccess = buf.cast().unwrap();
    #[allow(unused_unsafe)]
    unsafe {
        let ptr = byte_access.Buffer().unwrap();
        std::slice::from_raw_parts_mut(ptr, len)
    }
}

fn load_store() -> X509Store {
    use crate::plugin::diagnostics as log;
    let mut builder = X509StoreBuilder::new().unwrap();
    match super::bundled_roots(&mut builder) {
        Ok(n) => log::code("TLS 已加载内置根证书数", n as i32),
        Err(_) => {
            builder = X509StoreBuilder::new().unwrap();
            log::event("内置根证书读取失败，使用系统根证书");
        }
    }
    let mut count = 0;
    let result = (|| -> windows::core::Result<()> {
        let cert_query = Certificates::CertificateQuery::new()?;
        cert_query.SetStoreName(&"ROOT".into())?;
        let all = Certificates::CertificateStores::FindAllWithQueryAsync(&cert_query)?.get()?;
        for cert in all {
            let Ok(mut buf) = cert.GetCertificateBlob() else {
                continue;
            };
            let Ok(cert) = X509::from_der(query_slice_from_ibuffer_mut(&mut buf)) else {
                continue;
            };
            if builder.add_cert(cert).is_ok() {
                count += 1;
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        log::code("无法读取系统 ROOT，HRESULT", error.code().0);
    }
    log::code("TLS 已加载系统根证书数", count);
    builder.build()
}

extern "C" {
    fn X509_STORE_up_ref(v: *mut c_void) -> c_int;
}

pub(super) fn load(builder: &mut SslConnectorBuilder) {
    let store_ref = CERT_STORE.get_or_init(load_store);
    let store_ptr = store_ref.as_ptr();
    let store = unsafe {
        if unsafe { X509_STORE_up_ref(store_ptr as _) } != 1 {
            panic!("Failed to clone x509 store ref");
        }
        X509Store::from_ptr(store_ptr)
    };
    builder.set_cert_store(store);
}
