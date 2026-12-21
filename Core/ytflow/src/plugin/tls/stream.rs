use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;

use async_trait::async_trait;
use futures::future::poll_fn;
use openssl::{
    ssl,
    x509::{store::X509StoreBuilder, X509},
};
use tokio::io::AsyncWriteExt;

use super::initial_data_extract_stream::InitialDataExtractStream;
use crate::flow::*;
use crate::plugin::diagnostics as log;

// Untrusted and scoped to this selection. Only an explicit local decision can
// add a certificate to the verifier. Never replace an earlier observation.
#[derive(Default, Clone)]
pub(crate) struct ObservedLeaf(Arc<Mutex<Observation>>);

#[derive(Default)]
struct Observation {
    first: Option<Vec<u8>>,
    multiple: bool,
    large: bool,
}

impl ObservedLeaf {
    fn record(&self, der: Vec<u8>) {
        let Ok(mut state) = self.0.lock() else { return };
        if der.len() > 3000 {
            state.large = true;
        } else if let Some(first) = &state.first {
            if *first != der {
                state.multiple = true;
            }
        } else {
            state.first = Some(der);
        }
    }

    pub(crate) fn status(&self) -> &'static str {
        self.0.lock().map(|s| s.status()).unwrap_or("unavailable")
    }

    pub(crate) fn snapshot(&self) -> (&'static str, String) {
        use base64::Engine;
        let Ok(state) = self.0.lock() else {
            return ("unavailable", String::new());
        };
        (
            state.status(),
            state
                .first
                .as_ref()
                .map(|der| base64::engine::general_purpose::STANDARD.encode(der))
                .unwrap_or_default(),
        )
    }
}

impl Observation {
    fn status(&self) -> &'static str {
        match (&self.first, self.multiple, self.large) {
            (Some(_), true, _) | (Some(_), _, true) => "multiple",
            (Some(_), _, _) => "ready",
            (None, _, true) => "large",
            _ => "empty",
        }
    }
}

#[derive(Clone)]
pub(crate) struct NodeLeaf {
    pub trusted: Vec<X509>,
    pub candidate: ObservedLeaf,
}

#[test]
fn observed_certificate_cannot_be_silently_replaced() {
    let a = ObservedLeaf::default();
    assert_eq!(a.snapshot().0, "empty");
    a.record(vec![1]);
    a.record(vec![1]);
    assert_eq!(a.snapshot(), ("ready", "AQ==".to_string()));
    a.record(vec![2]);
    a.record(vec![1]);
    assert_eq!(a.snapshot(), ("multiple", "AQ==".to_string()));
    let b = ObservedLeaf::default();
    b.record(vec![0; 3001]);
    assert_eq!(b.snapshot(), ("large", String::new()));
}

pub struct SslStreamFactory {
    ctx: ssl::SslConnector,
    leaf: Vec<X509>,
    sni: Option<String>,
    alpn_set: bool,
    verified: bool,
    next: Weak<dyn StreamOutboundFactory>,
}

fn encode_alpn(alpn: &[&str]) -> Vec<u8> {
    let mut alpn_buf = Vec::with_capacity(alpn.iter().map(|a| a.len() + 1).sum());
    for alpn in alpn {
        let len = alpn.len().min(255);
        alpn_buf.push(len as u8);
        alpn_buf.extend_from_slice(&alpn.as_bytes()[..len]);
    }
    alpn_buf
}

impl SslStreamFactory {
    pub fn new(
        next: Weak<dyn StreamOutboundFactory>,
        alpn: Vec<&str>,
        skip_cert_check: bool,
        sni: Option<String>,
    ) -> Self {
        Self::with_leaf(next, alpn, skip_cert_check, sni, None)
    }

    pub(crate) fn with_leaf(
        next: Weak<dyn StreamOutboundFactory>,
        alpn: Vec<&str>,
        skip_cert_check: bool,
        sni: Option<String>,
        node: Option<NodeLeaf>,
    ) -> Self {
        let skip_cert_check = skip_cert_check && node.is_none();
        let (leaf, observation) = match node {
            Some(node) => (node.trusted, Some(node.candidate)),
            None => (Vec::new(), None),
        };
        let alpn = encode_alpn(&alpn);
        let mut alpn_set = false;
        let mut builder = ssl::SslConnector::builder(ssl::SslMethod::tls())
            .expect("Failed to create SSL Context builder");
        if !alpn.is_empty() {
            builder.set_alpn_protos(&alpn).expect("Failed to set ALPN");
            alpn_set = true;
        }
        if skip_cert_check {
            builder.set_verify_callback(openssl::ssl::SslVerifyMode::NONE, |_, _| true);
        }
        if !leaf.is_empty() {
            // Never modify the shared Windows store. Hostname, validity and
            // server purpose are still checked by the default OpenSSL verifier.
            let mut store = X509StoreBuilder::new().expect("TLS certificate store");
            for cert in &leaf {
                store
                    .add_cert(cert.clone())
                    .expect("distinct local certificates");
            }
            builder.set_cert_store(store.build());
        } else if !skip_cert_check {
            #[cfg(windows)]
            super::load_certs_windows::load(&mut builder);
        }
        if let Some(candidate) = observation {
            // Preserve OpenSSL's verdict. Never send credentials on a rejected handshake.
            builder.set_verify_callback(ssl::SslVerifyMode::PEER, move |ok, ctx| {
                if !ok && ctx.error_depth() == 0 && ctx.error().as_raw() == 18 {
                    if let Some(der) = ctx.current_cert().and_then(|cert| cert.to_der().ok()) {
                        candidate.record(der);
                    }
                }
                ok
            });
        }
        Self {
            leaf,
            verified: !skip_cert_check,
            ctx: builder.build(),
            sni,
            alpn_set,
            next,
        }
    }
}

#[async_trait]
impl StreamOutboundFactory for SslStreamFactory {
    async fn create_outbound(
        &self,
        context: &mut FlowContext,
        initial_data: &'_ [u8],
    ) -> FlowResult<(Box<dyn Stream>, Buffer)> {
        let Self {
            ctx,
            leaf,
            verified,
            sni,
            alpn_set,
            next,
        } = self;
        let outbound_factory = next.upgrade().ok_or(FlowError::NoOutbound)?;

        let ssl_config = ctx.configure().map_err(|_| {
            log::event("TLS 初始化失败");
            FlowError::UnexpectedData
        })?;
        let mut ssl = if let Some(sni) = sni.as_ref() {
            ssl_config.into_ssl(sni)
        } else {
            let host = context.remote_peer.host.to_string();
            ssl_config.into_ssl(&host)
        }
        .map_err(|_| {
            log::event("TLS 主机名或 SNI 配置无效");
            FlowError::UnexpectedData
        })?;
        if !alpn_set {
            let alpn = encode_alpn(&context.application_layer_protocol);
            if !alpn.is_empty() {
                ssl.set_alpn_protos(&alpn).expect("Failed to set ALPN");
            }
        }

        // Extract initial data from handshake to sent to lower
        let initial_data_container = Arc::new(Mutex::new(Some(Buffer::new())));
        let mut ssl_stream = tokio_openssl::SslStream::new(
            ssl,
            CompatStream {
                reader: StreamReader::new(4096, Buffer::new()),
                inner: Box::new(InitialDataExtractStream {
                    data: initial_data_container.clone(),
                }),
            },
        )
        .expect("SslStream: Cannot set BIO");
        // Poll once.
        poll_fn(|cx| {
            let p = Pin::new(&mut ssl_stream).poll_connect(cx);
            if p.is_pending() {
                Poll::Ready(Ok(()))
            } else {
                p
            }
        })
        .await
        .map_err(|_| {
            log::event("TLS 无法生成客户端握手数据");
            FlowError::UnexpectedData
        })?;
        {
            let initial_data = initial_data_container
                .lock()
                .unwrap()
                .take()
                .unwrap_or_default();
            let (lower, initial_res) = outbound_factory
                .create_outbound(context, &initial_data)
                .await
                .map_err(|e| {
                    match &e {
                        FlowError::Io(err) => log::io("TLS 下层连接或首包发送失败", err),
                        FlowError::NoOutbound => log::event("TLS 下层无可用出站或 DNS 结果"),
                        _ => log::event("TLS 下层出站失败"),
                    }
                    e
                })?;
            *ssl_stream.get_mut() = CompatStream {
                reader: StreamReader::new(4096, initial_res),
                inner: lower,
            };
        }

        log::event(if sni.is_some() {
            "TLS 等待握手，指定 SNI"
        } else {
            "TLS 等待握手，默认主机名"
        });
        if let Err(error) = Pin::new(&mut ssl_stream).do_handshake().await {
            let verify = ssl_stream.ssl().verify_result().as_raw();
            if !leaf.is_empty() && matches!(verify, 18 | 19 | 20 | 21) {
                log::code("TLS 未匹配已绑定证书或链无效，请核对新证书", verify);
            } else if verify != 0 {
                log::verify_error(verify);
            } else if let Some(io) = error.io_error() {
                log::io("TLS 握手期间连接中断", io);
            } else if let Some(reason) = error.ssl_error().and_then(|s| s.errors().last()) {
                log::code("TLS 握手失败，OpenSSL 原因码", reason.reason_code());
            } else {
                log::code("TLS 协商失败，SSL 错误码", error.code().as_raw());
            }
            return Err(FlowError::UnexpectedData);
        }
        if !leaf.is_empty() {
            // Match the exact DER leaf even if the imported certificate is
            // capable of signing other valid certificates.
            let actual = ssl_stream
                .ssl()
                .peer_certificate()
                .and_then(|c| c.to_der().ok());
            if !actual.is_some_and(|der| {
                leaf.iter()
                    .any(|cert| cert.to_der().is_ok_and(|expected| expected == der))
            }) {
                log::event("TLS 节点证书已变化，拒绝发送认证数据");
                return Err(FlowError::UnexpectedData);
            }
            log::event("TLS 节点绑定证书完全匹配");
        }
        log::event(match (*verified, ssl_stream.ssl().version_str()) {
            (true, "TLSv1.3") => "TLS 1.3 证书校验通过",
            (true, "TLSv1.2") => "TLS 1.2 证书校验通过",
            (true, _) => "TLS 证书校验通过",
            _ => "TLS 未校验证书",
        });

        if let Some(alpn) = ssl_stream.ssl().selected_alpn_protocol() {
            context
                .application_layer_protocol
                .retain(|a| a.as_bytes() == alpn);
        }

        Pin::new(&mut ssl_stream).write_all(initial_data).await?;

        let mut flow = CompatFlow::new(ssl_stream, 4096);
        flow.tls_state = match (!leaf.is_empty(), *verified) {
            (true, true) => TlsState::Pinned,
            (false, true) => TlsState::Verified,
            (_, false) => TlsState::Encrypted,
        };
        Ok((Box::new(flow), Buffer::new()))
    }
}
