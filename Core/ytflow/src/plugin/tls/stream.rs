use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::Poll;

use async_trait::async_trait;
use futures::future::poll_fn;
use openssl::ssl;
use tokio::io::AsyncWriteExt;

use super::initial_data_extract_stream::InitialDataExtractStream;
use crate::flow::*;
use crate::plugin::diagnostics as log;

pub struct SslStreamFactory {
    ctx: ssl::SslConnector,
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
        #[cfg(windows)]
        if !skip_cert_check {
            super::load_certs_windows::load(&mut builder);
        }
        Self {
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
            if verify != 0 {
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
        flow.verified_tls = *verified;
        Ok((Box::new(flow), Buffer::new()))
    }
}
