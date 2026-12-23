//! No public endpoints, no permanent trust changes. Use with native_anytls.py.
use base64::Engine;
use std::{env, future::poll_fn, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ytflow::{
    control::PluginResponder,
    data::*,
    flow::*,
    plugin::dyn_outbound::Responder,
    plugin::{diagnostics, dyn_outbound::DynOutbound, null::Null, socket::SocketOutboundFactory},
    tokio,
};
use ytflow_app_util::{proxy::data::compose_data_proxy_v1, subscription::decode_subscription};

#[test]
fn full_subscription() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(75), run())
                .await
                .unwrap_or_else(|_| panic!("integration timeout\n{}", diagnostics::snapshot()))
        });
}

async fn run() {
    if let Ok(root) = env::var("BATCH_ROOT") {
        return mixed(std::path::Path::new(&root)).await;
    }
    let port: u16 = env::var("ANY_PORT").unwrap().parse().unwrap();
    let db = Database::open(env::var("ANY_DB").unwrap()).unwrap();
    let mut conn = db.connect().unwrap();
    let group = ProxyGroup::create("test".into(), "manual".into(), &conn).unwrap();
    let mut links = String::new();
    let mut yaml = String::from("proxies:\n");
    for (password, sni) in [
        ("test-pass", "localhost"),
        ("test-pass", "wrong.example"),
        ("wrong-pass", "localhost"),
    ] {
        yaml.push_str(&format!("  - {{name: private-label, type: anytls, server: 127.0.0.1, port: {port}, password: {password}, sni: {sni}, udp: true, skip-cert-verify: true, client-fingerprint: chrome, tfo: true, alpn: [h2, http/1.1]}}\n"));
        links.push_str(&format!("anytls://{password}@127.0.0.1:{port}?fp=chrome&insecure=1&sni={sni}&type=tcp#private-label\n"));
    }
    let ss = env::var_os("SS_TEST").is_some();
    let ws = env::var_os("WS_TEST").is_some();
    let extra = env::var("WS_EXTRA").ok();
    let feed = if let Some(kind) = extra.as_deref() {
        let auth = if kind == "trojan" {
            "password: test-pass"
        } else {
            "uuid: 11111111-1111-1111-1111-111111111111, alterId: 0, cipher: aes-128-gcm"
        };
        yaml.push_str(&format!("  - {{name: ws, type: {kind}, server: 127.0.0.1, port: {port}, {auth}, network: ws, tls: true, servername: localhost, ws-opts: {{path: /r2, headers: {{Host: localhost}}}}}}\n"));
        yaml
    } else if ws {
        yaml.push_str(&format!("  - {{name: ws, type: vless, server: 127.0.0.1, port: {port}, uuid: 11111111-1111-1111-1111-111111111111, network: ws, packet-encoding: xudp, tls: true, servername: localhost, udp: true, ws-opts: {{path: /r2, headers: {{Host: localhost}}}}}}\n"));
        yaml
    } else if ss {
        yaml.push_str(&format!("  - {{name: relay, type: ss, server: 127.0.0.1, port: {port}, password: test-pass, cipher: aes-128-gcm, udp: true}}\n"));
        yaml
    } else if env::var_os("LEAF").is_some() {
        yaml
    } else {
        base64::engine::general_purpose::STANDARD.encode(links)
    };
    let (sub, _) = decode_subscription(feed.as_bytes()).unwrap();
    assert_eq!(sub.proxies.len(), if ss || ws { 4 } else { 3 });
    for proxy in sub.proxies {
        let bytes = compose_data_proxy_v1(&proxy).unwrap();
        Proxy::create(group.into(), proxy.name, bytes, 0, &conn).unwrap();
    }
    let mut tcp_only =
        decode_subscription(b"proxies: [{name: tcp, type: http, server: 127.0.0.1, port: 8080}]")
            .unwrap()
            .0
            .proxies
            .remove(0);
    tcp_only.udp_supported = false;
    let data = compose_data_proxy_v1(&tcp_only).unwrap();
    Proxy::create(group.into(), "tcp".into(), data, 0, &conn).unwrap();
    let mut test_group = 0;
    if ws && extra.is_none() {
        test_group = ProxyGroup::create_subscription(
            "feed".into(),
            "clash".into(),
            "https://example.invalid".into(),
            &mut conn,
        )
        .unwrap();
        let proxy = Proxy::query_all_by_group(group.into(), &conn)
            .unwrap()
            .remove(3);
        // Match the UWP ProxyInput JSON binary_t -> CBOR byte string, not an integer array.
        #[derive(serde::Serialize)]
        struct Input {
            name: &'static str,
            proxy: serde_bytes::ByteBuf,
            proxy_version: u16,
            profile: serde_json::Value,
        }
        let inputs = [Input {
            name: "ws",
            proxy: proxy.proxy,
            proxy_version: 0,
            profile: serde_json::json!({"source":"proxies: []","groups":[{"name":"pick","kind":"fallback","members":["ws"]}]}),
        }];
        let inputs = cbor4ii::serde::to_vec(vec![], &inputs).unwrap();
        Proxy::batch_update_by_group(
            test_group.into(),
            cbor4ii::serde::from_slice(&inputs).unwrap(),
            &mut conn,
        )
        .unwrap();
    }
    let resolver: Arc<dyn Resolver> = Arc::new(Null);
    let sockets = Arc::new(SocketOutboundFactory {
        bind_addr_v4: Some("0.0.0.0:0".parse().unwrap()),
        bind_addr_v6: None,
        resolver: Arc::downgrade(&resolver),
    });
    let raw: Arc<dyn StreamOutboundFactory> = sockets.clone();
    let udp: Arc<dyn DatagramSessionFactory> = sockets;
    let mut outbound = DynOutbound::new(
        db,
        PluginCache::new(1.into(), None),
        vec![],
        Arc::downgrade(&raw),
        Arc::downgrade(&udp),
    )
    .with_compatibility_reader(|_| true); // A manual group must never inherit subscription consent.
    outbound.load_proxies().unwrap();
    let shared = Arc::new(outbound);
    let rpc = Responder::new(shared.clone());
    let mut hash = 0;
    assert!(rpc.collect_info(&mut hash).is_some());
    assert!(rpc.collect_info(&mut hash).is_none());
    let stale = cbor4ii::serde::to_vec(vec![], &(123u32, 0u32)).unwrap();
    let rejection = rpc.on_request("select_checked", &stale).unwrap();
    assert!(cbor4ii::serde::from_slice::<String>(&rejection)
        .unwrap()
        .contains("刷新"));
    drop(rpc);
    outbound = Arc::try_unwrap(shared).ok().unwrap();
    println!("PASS unchanged status suppression and stale list rejection");
    let pinned = env::var_os("LEAF").is_some();
    let ports = env::var("ANY_TARGETS").unwrap();
    for (i, p) in ports.split(',').enumerate() {
        let host = if i % 2 == 0 { "127.0.0.1" } else { "::1" };
        let dest = DestinationAddr {
            host: HostName::Ip(host.parse().unwrap()),
            port: p.parse().unwrap(),
        };
        let mut ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
        if i == 0 && (ws || ss) {
            outbound.manual_select(4).unwrap();
            let flow = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
            assert!(matches!(
                outbound.bind(Box::new(flow)).await,
                Err(FlowError::NoOutbound)
            ));
            println!("PASS TCP-only proxy cannot route UDP directly");
        }
        if (ws || ss) && i == 0 {
            outbound.manual_select(3).unwrap();
        } else if i == 0 {
            assert!(outbound.create_outbound(&mut ctx, b"").await.is_err());
            if pinned {
                outbound.manual_select(0).unwrap();
                let mut dial = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
                assert!(outbound.create_outbound(&mut dial, b"").await.is_err());
                let rejected = diagnostics::snapshot();
                assert!(
                    rejected
                        .lines()
                        .any(|line| line.contains("自签名证书不受信任") && line.ends_with("[18]")),
                    "{rejected}"
                );
                let shared = Arc::new(outbound);
                let rpc = Responder::new(shared.clone());
                let info = rpc.collect_info(&mut 0).unwrap();
                let info: serde_json::Value = cbor4ii::serde::from_slice(&info).unwrap();
                assert_eq!(info["hints"]["skip_cert_verify"], true);
                assert_eq!(info["hints"]["client_fingerprint"], "chrome");
                assert_eq!(info["hints"]["tfo"], true);
                println!("PASS YAML AnyTLS preferences reach the selected proxy");
                let key = info["leaf_key"].as_str().unwrap();
                let read = |key: &str| -> (String, String) {
                    let params = cbor4ii::serde::to_vec(vec![], &key).unwrap();
                    let reply = rpc.on_request("observed_leaf", &params).unwrap();
                    cbor4ii::serde::from_slice(&reply).unwrap()
                };
                assert_eq!(read("different").0, "unavailable");
                let (state, encoded) = read(key);
                assert_eq!(state, "ready");
                assert!(!rejected.contains(&encoded));
                let observed = base64::engine::general_purpose::STANDARD
                    .decode(encoded)
                    .unwrap();
                let fixture = env::var("LEAF").unwrap();
                assert_eq!(observed, std::fs::read(&fixture).unwrap());
                // Persist the actual RPC output as the local trust fixture.
                std::fs::write(format!("{fixture}.reviewed"), observed).unwrap();
                shared.manual_select(1).unwrap();
                assert_eq!(read(key).0, "unavailable");
                shared.manual_select(0).unwrap();
                assert_eq!(read(key).0, "empty");
                drop(rpc);
                outbound = Arc::try_unwrap(shared).ok().unwrap();
                println!("PASS rejected certificate review RPC, selection isolation and capture");
                outbound = outbound.with_leaf_reader(|_| Ok(Some(vec![0; 8])));
                assert!(outbound.manual_select(0).is_err());
                outbound = outbound.with_leaf_reader(|key| {
                    if key.len() != 64 {
                        return Ok(None);
                    }
                    Ok(Some(std::fs::read(env::var("OTHER").unwrap()).unwrap()))
                });
                outbound.manual_select(0).unwrap();
                let mut dial = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
                assert!(outbound.create_outbound(&mut dial, b"").await.is_err());
                assert!(!diagnostics::snapshot().contains("认证数据已发出"));
                outbound.manual_select(0).unwrap();
                let shared = Arc::new(outbound);
                let rpc = Responder::new(shared.clone());
                let info = || -> serde_json::Value {
                    cbor4ii::serde::from_slice(&rpc.collect_info(&mut 0).unwrap()).unwrap()
                };
                let start = |key: &str| -> bool {
                    let params = cbor4ii::serde::to_vec(vec![], &key).unwrap();
                    cbor4ii::serde::from_slice(&rpc.on_request("probe_current", &params).unwrap())
                        .unwrap()
                };
                assert_eq!(info()["pin_count"], 1);
                assert_eq!(info()["candidate"], "empty");
                assert!(!start("other"));
                assert!(start(info()["leaf_key"].as_str().unwrap()));
                while info()["probe"]["running"] == true {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert_eq!(info()["probe"]["current_delay"], -1);
                assert_eq!(info()["candidate"], "ready");
                assert!(!diagnostics::snapshot().contains("认证数据已发出"));
                drop(rpc);
                outbound = Arc::try_unwrap(shared).ok().unwrap();
                println!("PASS current node check detects another self-signed leaf before authentication");
                outbound = outbound.with_leaf_reader(|key| {
                    if key.len() == 64 {
                        return Ok(Some(std::fs::read(env::var("OTHER").unwrap()).unwrap()));
                    }
                    if key.ends_with(".2") {
                        return Ok(None);
                    }
                    assert!(key.ends_with(".1"));
                    Ok(Some(
                        std::fs::read(format!("{}.reviewed", env::var("LEAF").unwrap())).unwrap(),
                    ))
                });
                println!("PASS AnyTLS error 18, malformed and wrong local certificates fail before authentication");
            }
            for bad in [1, 2] {
                outbound.manual_select(bad).unwrap();
                let mut badctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
                assert!(outbound.create_outbound(&mut badctx, b"").await.is_err());
            }
            assert!(
                diagnostics::snapshot().contains("请检查 SNI"),
                "{}",
                diagnostics::snapshot()
            );
            if pinned {
                assert!(diagnostics::snapshot().contains("重新连接并独立校验"));
                assert!(diagnostics::snapshot().contains("绑定证书完全匹配"));
                println!("PASS second approved node certificate, hostname still checked");
            }
            outbound.manual_select(0).unwrap();
            println!("PASS AnyTLS no selection, mismatched hostname and wrong password rejected");
        }
        let protocol = if let Some(kind) = extra.as_deref() {
            kind
        } else if ws {
            "VLESS WebSocket + TLS (XUDP)"
        } else if ss {
            "Shadowsocks AES-128-GCM"
        } else {
            "AnyTLS"
        };
        if i < 2 {
            let data = vec![0x51; 70000];
            let (inner, prefix) = outbound
                .create_outbound(&mut ctx, &data[..37])
                .await
                .unwrap();
            let stream = CompatStream {
                inner,
                reader: StreamReader::new(4096, prefix),
            };
            // Like StreamForward, drain replies while uploading. Both halves
            // have bounded buffers smaller than this echo request.
            let (mut rx, mut tx) = tokio::io::split(stream);
            let mut got = vec![0; data.len()];
            tokio::join!(
                async {
                    // SS AEAD frames have a 14-bit payload length.
                    for chunk in data[37..].chunks(if ss || extra.is_some() { 4096 } else { 70000 })
                    {
                        tx.write_all(chunk).await.unwrap();
                    }
                    tx.flush().await.unwrap();
                },
                async { rx.read_exact(&mut got).await.unwrap() }
            );
            assert!(got == data);
            println!("PASS {protocol} production TCP {host}");
        } else {
            let mut session = outbound.bind(Box::new(ctx)).await.unwrap();
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01";
            poll_fn(|cx| session.poll_send_ready(cx)).await;
            session.send_to(dest.clone(), query.to_vec());
            // Socket outbound queues a datagram. Drive the send before
            // blocking on receive, just like the duplex phone forwarder.
            if ss {
                poll_fn(|cx| session.poll_send_ready(cx)).await;
            }
            let (peer, reply) = poll_fn(|cx| session.poll_recv_from(cx)).await.unwrap();
            assert_eq!(peer, dest);
            assert_eq!(&reply[..4], b"\x12\x34\x81\x80");
            assert!(reply.ends_with(&[192, 0, 2, 10]));
            if ws {
                let mut other = dest.clone();
                other.port = env::var("XUDP_ECHO").unwrap().parse().unwrap();
                other.host = HostName::Ip("127.0.0.1".parse().unwrap());
                for seq in [1u8, 2] {
                    let mut datagram = query.to_vec();
                    datagram[1] = seq;
                    poll_fn(|cx| session.poll_send_ready(cx)).await;
                    session.send_to(other.clone(), datagram);
                    let (from, response) = tokio::time::timeout(
                        Duration::from_secs(5),
                        poll_fn(|cx| session.poll_recv_from(cx)),
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    assert_eq!(from, other);
                    assert_eq!(&response[..4], &[0x12, seq, 0x81, 0x80]);
                }
                println!("PASS XUDP continuation to a second target from {host}");
            }
            poll_fn(|cx| session.poll_shutdown(cx)).await.unwrap();
            println!("PASS {protocol} production UDP DNS {host}");
        }
    }
    if ss {
        route_matrix(Arc::new(outbound), raw, udp, &resolver, &ports).await;
    } else if ws && extra.is_none() {
        let shared = Arc::new(outbound);
        let rpc = Responder::new(shared.clone());
        let info = || -> serde_json::Value {
            cbor4ii::serde::from_slice(&rpc.collect_info(&mut 0).unwrap()).unwrap()
        };
        let port = env::var("PROBE_PORT").unwrap();
        let start = |auto, current, idx: u32| {
            let params = serde_json::json!([0,auto,current,idx,{"url":format!("https://probe.test:{port}/check"),"parallel":1,"seconds":5,"fallback":true,"group":test_group,"policy":"pick"}]);
            let params = cbor4ii::serde::to_vec(vec![], &params).unwrap();
            assert!(cbor4ii::serde::from_slice::<bool>(
                &rpc.on_request("measure", &params).unwrap()
            )
            .unwrap());
        };
        start(false, true, 3);
        while info()["probe"]["running"] == true {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            info()["probe"]["current_delay"].as_i64().unwrap() > 0,
            "{}",
            diagnostics::snapshot()
        );
        start(true, false, 3);
        while info()["probe"]["running"] == true {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(info()["probe"]["done"], 1);
        assert_eq!(
            info()["current_proxy_idx"],
            5,
            "{}",
            diagnostics::snapshot()
        );
        rpc.on_request("stop_probe", &[]).unwrap();
        assert_eq!(info()["probe"]["automatic"], false);
        start(false, false, 5);
        let first = Proxy::query_all_by_group(group.into(), &conn).unwrap()[0]
            .id
            .0;
        Proxy::delete(first, &conn).unwrap();
        rpc.on_request("list_proxies", &[]).unwrap();
        tokio::task::yield_now().await;
        let state = info();
        assert_eq!(state["current_proxy_idx"], 4);
        assert_eq!(state["revision"], 1);
        assert_eq!(state["probe"]["running"], false);
        assert_eq!(state["probe"]["done"], 0);
        println!("PASS WS TLS single and grouped HTTPS 204, auto switching, cancellation and identity after refresh");
    }
    let log = diagnostics::snapshot();
    if ws {
        assert!(log.contains("证书校验通过"));
    }
    if ss || ws {
        assert!(!log.contains("AnyTLS 开始"));
    } else {
        assert!(log.contains("证书校验通过") && log.contains("已收到开流确认"));
    }
    for forbidden in [
        "test-pass",
        "wrong-pass",
        "localhost",
        "wrong.example",
        "127.0.0.1",
        "private-label",
    ] {
        assert!(!log.contains(forbidden));
    }
    println!("PASS proxy diagnostics omit private fields");
}

async fn mixed(root: &std::path::Path) {
    use serde_json::{json, Value};
    let ports: Vec<u16> = env::var("BATCH_PORTS")
        .unwrap()
        .split(',')
        .map(|s| s.parse().unwrap())
        .collect();
    let db = Database::open(root.join("batch.db").to_str().unwrap().to_string()).unwrap();
    let mut conn = db.connect().unwrap();
    let restart = env::var_os("BATCH_RESTART").is_some();
    let group: u32 = if restart {
        std::fs::read_to_string(root.join("group-id"))
            .unwrap()
            .parse()
            .unwrap()
    } else {
        let group = ProxyGroup::create_subscription(
            "mixed".into(),
            "clash".into(),
            "https://example.invalid".into(),
            &mut conn,
        )
        .unwrap();
        let mut yaml = String::from("proxies:\n");
        for (i, field) in [
            "skip-cert-verify: true",
            "insecure: true",
            "skip-cert-verify: false",
        ]
        .iter()
        .enumerate()
        {
            let port = ports[i % 2];
            yaml.push_str(&format!("  - {{name: node-{i}, type: anytls, server: 127.0.0.1, port: {port}, password: test-pass, sni: localhost, udp: true, {field}, alpn: [h2, http/1.1]}}\n"));
        }
        yaml.push_str("  - {name: offline, type: http, server: 127.0.0.1, port: 1}\n");
        let original = "proxy-providers:\n  lab: {type: http, url: 'https://example.invalid/fixture'}\nproxy-groups:\n  - {name: round, type: select, proxies: [pool]}\n  - {name: pool, type: load-balance, strategy: round-robin, use: [lab]}\n";
        let yaml = ytflow_app_util::subscription::providers::resolve(
            original,
            "https://example.invalid",
            &[yaml],
        )
        .unwrap();
        let (sub, _) = decode_subscription(yaml.as_bytes()).unwrap();
        assert_eq!(sub.proxies.len(), 4);
        assert_eq!(sub.groups.len(), 2);
        let mut profile = Some(CachedProfile {
            original_source: Some(original.into()),
            source: yaml,
            groups: sub.groups,
        });
        let inputs = sub
            .proxies
            .into_iter()
            .map(|proxy| ProxyInput {
                proxy: serde_bytes::ByteBuf::from(compose_data_proxy_v1(&proxy).unwrap()),
                proxy_version: 0,
                name: proxy.name,
                profile: profile.take(),
            })
            .collect();
        Proxy::batch_update_by_group(group.into(), inputs, &mut conn).unwrap();
        std::fs::write(root.join("group-id"), group.to_string()).unwrap();
        group
    };
    let resolver: Arc<dyn Resolver> = Arc::new(Null);
    let sockets = Arc::new(SocketOutboundFactory {
        bind_addr_v4: Some("0.0.0.0:0".parse().unwrap()),
        bind_addr_v6: None,
        resolver: Arc::downgrade(&resolver),
    });
    let raw: Arc<dyn StreamOutboundFactory> = sockets.clone();
    let udp: Arc<dyn DatagramSessionFactory> = sockets;
    let outbound = DynOutbound::new(
        db,
        PluginCache::new(1.into(), None),
        vec![],
        Arc::downgrade(&raw),
        Arc::downgrade(&udp),
    )
    .with_leaf_reader(|key| {
        let path = std::path::PathBuf::from(env::var("BATCH_ROOT").unwrap()).join(key);
        if !path.exists() {
            return Ok(None);
        }
        std::fs::read(path).map(Some).map_err(|_| ())
    })
    .with_compatibility_reader(|key| {
        std::fs::read_to_string(
            std::path::PathBuf::from(env::var("BATCH_ROOT").unwrap()).join("compat-key"),
        )
        .is_ok_and(|approved| approved == key)
    });
    outbound.load_proxies().unwrap();
    let shared = Arc::new(outbound);
    shared.manual_select(0).unwrap();
    let rpc = Responder::new(shared.clone());
    let call = |cmd: &str, args: Value| -> Value {
        let p = cbor4ii::serde::to_vec(vec![], &args).unwrap();
        cbor4ii::serde::from_slice(&rpc.on_request(cmd, &p).unwrap()).unwrap()
    };
    let info =
        || -> Value { cbor4ii::serde::from_slice(&rpc.collect_info(&mut 0).unwrap()).unwrap() };
    let measure = |auto: bool, fallback: bool, port: u16, current: bool| {
        assert_eq!(
            call(
                "measure",
                json!([0,auto,current,info()["current_proxy_idx"],{
                    "url":format!("https://localhost:{port}/check"),"parallel":2,"seconds":4,"fallback":fallback,"group":group
                }])
            ),
            true
        );
    };
    let wait = || async {
        while info()["probe"]["running"] == true {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    };
    let dns = |port: u16| {
        let outbound = shared.clone();
        async move {
            let dest = DestinationAddr {
                host: HostName::Ip("127.0.0.1".parse().unwrap()),
                port,
            };
            let ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest.clone());
            let mut session = outbound.bind(Box::new(ctx)).await.unwrap();
            let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01";
            poll_fn(|cx| session.poll_send_ready(cx)).await;
            session.send_to(dest.clone(), query.to_vec());
            let (peer, reply) = poll_fn(|cx| session.poll_recv_from(cx)).await.unwrap();
            assert_eq!(peer, dest);
            assert_eq!(&reply[..4], b"\x12\x34\x81\x80");
            assert!(reply.ends_with(&[192, 0, 2, 10]));
            poll_fn(|cx| session.poll_shutdown(cx)).await.unwrap();
        }
    };
    if restart {
        assert_eq!(info()["pin_count"], 1);
        assert_eq!(info()["current_proxy_idx"], 0);
        measure(true, true, ports[2], false);
        wait().await;
        let report = info();
        assert_eq!(report["probe"]["delays"][0], -1);
        assert!(report["probe"]["delays"][1].as_i64().unwrap() > 0);
        assert_eq!(report["current_proxy_idx"], 1);
        assert_eq!(report["pin_count"], 1);
        assert_eq!(report["probe"]["review_count"], 0);
        dns(ports[8]).await;
        call("stop_probe", Value::Null);
        println!("PASS persisted AnyTLS pins in fresh process, preferred server down, fallback to second server and UDP DNS");
        return;
    }
    measure(false, false, ports[2], false);
    wait().await;
    assert_eq!(
        info()["probe"]["delays"],
        json!([-1, -1, -1, -1]),
        "{}",
        diagnostics::snapshot()
    );
    assert_eq!(
        info()["probe"]["review_count"],
        2,
        "{}",
        diagnostics::snapshot()
    );
    // Use the same creation-time serialization consumed by the UWP FFI.
    let creation = serde_json::to_value(
        ProxyGroup::query_by_id(group as usize, &conn)
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let key = format!("{group}.{}", creation["created_at"].as_str().unwrap());
    let consent = root.join("compat-key");
    std::fs::write(&consent, &key).unwrap();
    shared.manual_select(0).unwrap();
    assert_eq!(info()["compatibility_active"], true);
    assert_eq!(info()["pin_count"], 0);
    for fallback in [false, true] {
        measure(true, fallback, ports[2], false);
        wait().await;
        let report = info();
        let delays = &report["probe"]["delays"];
        for i in 0..2 {
            assert!(
                delays[i].as_i64().unwrap() > 0,
                "{report}\n{}",
                diagnostics::snapshot()
            );
        }
        assert_eq!(delays[2], -1);
        assert_eq!(delays[3], -1);
        assert_eq!(report["compatibility_active"], true);
        assert_eq!(report["pin_count"], 0);
        call("stop_probe", Value::Null);
    }
    measure(false, false, ports[3], false);
    wait().await;
    assert_eq!(info()["probe"]["delays"], json!([-1, -1, -1, -1]));
    assert_eq!(
        call(
            "measure",
            json!([0,true,false,info()["current_proxy_idx"],{
                "url":format!("https://localhost:{}/check", ports[2]), "parallel":2,"seconds":4,
                "fallback":false,"group":group,"policy":"round"
            }])
        ),
        true
    );
    wait().await;
    assert_eq!(info()["probe"]["rotating"], 2);
    for i in 0..2 {
        call("clear_diagnostics", Value::Null);
        let dest = DestinationAddr {
            host: HostName::Ip("127.0.0.1".parse().unwrap()),
            port: ports[9 + i],
        };
        let mut ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest);
        let (inner, prefix) = shared.create_outbound(&mut ctx, b"echo").await.unwrap();
        let mut stream = CompatStream {
            inner,
            reader: StreamReader::new(4096, prefix),
        };
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"echo");
        dns(ports[11 + i]).await;
        let log = diagnostics::snapshot();
        for net in ["TCP", "UDP"] {
            assert!(
                log.contains(&format!("代理 {net} 开始，节点序号 [{}]", i + 1)),
                "{log}"
            );
        }
    }
    call("stop_probe", Value::Null);
    assert_eq!(info()["probe"]["rotating"], 0);
    println!("PASS round-robin of two healthy AnyTLS nodes with independent TCP and UDP cursors, then stop");
    std::fs::remove_file(&consent).unwrap();
    assert_eq!(info()["compatibility_active"], false);
    let mut context = FlowContext::new(
        ([127, 0, 0, 1], 0).into(),
        DestinationAddr {
            host: HostName::Ip("127.0.0.1".parse().unwrap()),
            port: ports[9],
        },
    );
    assert!(shared.create_outbound(&mut context, b"echo").await.is_err());
    shared.manual_select(0).unwrap();
    measure(false, false, ports[2], false);
    wait().await;
    assert_eq!(info()["probe"]["delays"], json!([-1, -1, -1, -1]));
    assert_eq!(info()["probe"]["review_count"], 2);
    println!("PASS scoped subscription opt-in, no pins, strict sibling, target TLS, TCP/UDP, auto/fallback and revocation");
    assert!(call("review_batch", json!([9, group])).is_null());
    assert!(call("review_batch", json!([0, group + 1])).is_null());
    let reviewed = call("review_batch", json!([0, group]));
    assert_eq!(reviewed.as_array().unwrap().len(), 2);
    for (i, item) in reviewed.as_array().unwrap().iter().enumerate() {
        assert_eq!(item["idx"], i);
        let key = item["key"].as_str().unwrap();
        assert!(key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit()));
        let der = base64::engine::general_purpose::STANDARD
            .decode(item["der"].as_str().unwrap())
            .unwrap();
        // Independent fixture identities stand in for the reviewer's fingerprint check.
        assert_eq!(
            der,
            std::fs::read(root.join(format!("{i}/leaf.der"))).unwrap()
        );
        std::fs::write(root.join(key), der).unwrap();
    }
    assert_eq!(call("reload_batch", json!([0, group])), true);
    assert_eq!(info()["pin_count"], 1);
    measure(false, false, ports[2], true);
    wait().await;
    assert!(
        info()["probe"]["current_delay"].as_i64().unwrap() > 0,
        "{}",
        diagnostics::snapshot()
    );
    for fallback in [false, true] {
        measure(true, fallback, ports[2], false);
        wait().await;
        let report = info();
        let delays = &report["probe"]["delays"];
        for i in [0usize, 1] {
            assert!(
                delays[i].as_i64().unwrap() > 0,
                "{report}\n{}",
                diagnostics::snapshot()
            );
        }
        assert_eq!(delays[2], -1);
        assert_eq!(delays[3], -1);
        assert_eq!(report["probe"]["review_count"], 0);
        assert_eq!(report["probe"]["switched"], true);
        let best = if fallback || delays[0].as_i64() <= delays[1].as_i64() {
            0
        } else {
            1
        };
        assert_eq!(report["current_proxy_idx"], best);
        call("stop_probe", Value::Null);
    }
    measure(false, false, ports[3], false);
    wait().await;
    assert_eq!(info()["probe"]["delays"], json!([-1, -1, -1, -1]));
    assert_eq!(info()["probe"]["review_count"], 0);
    for i in 0..2 {
        shared.manual_select(i).unwrap();
        let dest = DestinationAddr {
            host: HostName::Ip("127.0.0.1".parse().unwrap()),
            port: ports[4 + i],
        };
        let mut ctx = FlowContext::new(([127, 0, 0, 1], 0).into(), dest);
        let (inner, prefix) = shared.create_outbound(&mut ctx, b"echo").await.unwrap();
        let mut stream = CompatStream {
            inner,
            reader: StreamReader::new(4096, prefix),
        };
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"echo");
        dns(ports[6 + i]).await;
    }
    println!("PASS mixed AnyTLS batch review, two independent pins, strict sibling isolation, HTTPS target isolation, current, best, fallback and production TCP/UDP DNS");
}

// Exercise real flow handlers and both sockets. The proxy path goes through
// the selected Xray SS relay. The direct path has independent byte counters.
async fn route_matrix(
    proxy: Arc<DynOutbound>,
    direct: Arc<dyn StreamOutboundFactory>,
    direct_udp: Arc<dyn DatagramSessionFactory>,
    resolver: &Arc<dyn Resolver>,
    ports: &str,
) {
    use std::{
        sync::atomic::Ordering,
        task::{Context, Poll},
    };
    use ytflow::plugin::{forward::*, rule_dispatcher::*, switch};
    struct Query(
        Option<DestinationAddr>,
        Option<tokio::sync::oneshot::Sender<Buffer>>,
    );
    impl DatagramSession for Query {
        fn poll_recv_from(&mut self, _: &mut Context) -> Poll<Option<(DestinationAddr, Buffer)>> {
            if let Some(dest) = self.0.take() {
                return Poll::Ready(Some((dest, b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x07example\x03org\x00\x00\x01\x00\x01".to_vec())));
            }
            if self.1.is_none() {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }
        fn poll_send_ready(&mut self, _: &mut Context) -> Poll<()> {
            Poll::Ready(())
        }
        fn send_to(&mut self, _: DestinationAddr, data: Buffer) {
            self.1.take().unwrap().send(data).unwrap();
        }
        fn poll_shutdown(&mut self, _: &mut Context) -> Poll<FlowResult<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let ports: Vec<u16> = ports.split(',').map(|s| s.parse().unwrap()).collect();
    dns_round_trip(&direct_udp).await;
    let stats = [StatHandle::default(), StatHandle::default()];
    let proxy_tcp: Arc<dyn StreamOutboundFactory> = proxy.clone();
    let proxy_udp: Arc<dyn DatagramSessionFactory> = proxy;
    let tcp = [&direct, &proxy_tcp]
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            Arc::new(StreamForwardHandler {
                stat: stats[i].clone(),
                request_timeout: 2,
                outbound: Arc::downgrade(f),
            }) as Arc<dyn StreamHandler>
        })
        .collect::<Vec<_>>();
    let udp = [&direct_udp, &proxy_udp]
        .into_iter()
        .enumerate()
        .map(|(i, f)| {
            Arc::new(DatagramForwardHandler {
                stat: stats[i].clone(),
                outbound: Arc::downgrade(f),
            }) as Arc<dyn DatagramSessionHandler>
        })
        .collect::<Vec<_>>();
    let action = |i: usize| Action {
        tcp_next: Arc::downgrade(&tcp[i]),
        udp_next: Arc::downgrade(&udp[i]),
        resolver: Arc::downgrade(resolver),
    };
    let mut builder = RuleDispatcherBuilder::default();
    let map = std::collections::BTreeMap::from([
        ("direct", builder.add_action(action(0)).unwrap()),
        ("proxy", builder.add_action(action(1)).unwrap()),
    ]);
    // Resolve a provider-backed rule through the same cached YAML path as the phone.
    use ytflow_app_util::subscription::{cached_rules, providers};
    let origin = "https://lab.invalid/sub";
    let config="proxies: [{type: http, name: sample, server: example.org, port: 8080}]\nrule-providers:\n  loop: {type: http, behavior: ipcidr, url: 'https://lab.invalid/ips'}\nrules: ['GEOSITE,cn,DIRECT','RULE-SET,loop,DIRECT','MATCH,PROXY']";
    let resolved =
        providers::resolve(config, origin, &["payload: ['127.0.0.0/8']".into()]).unwrap();
    let (lines, _) =
        ytflow::config::plugin::phone_rules(&cached_rules(&resolved).unwrap(), &[]).unwrap();
    let rules = RuleSet::load_quanx_filter(lines.iter().map(String::as_str), &map, None).unwrap();
    let route = Arc::new_cyclic(|me| builder.build(rules, action(0), me.clone()));
    let choice = |name: &str, a: Action| switch::Choice {
        name: name.to_owned(),
        description: String::new(),
        tcp_next: a.tcp_next,
        udp_next: a.udp_next,
    };
    let r = switch::Responder {
        choices: vec![
            switch::Choice {
                name: "Rule".into(),
                description: String::new(),
                tcp_next: Arc::downgrade(&route) as _,
                udp_next: Arc::downgrade(&route) as _,
            },
            choice("Proxy", action(1)),
            choice("Direct", action(0)),
        ],
        cache: PluginCache::new(1.into(), None),
        transaction: Default::default(),
        switch: Arc::new(switch::Switch {
            current_choice: Arc::new(switch::CurrentChoice {
                idx: 0,
                tcp_next: Arc::downgrade(&route) as _,
                udp_next: Arc::downgrade(&route) as _,
            })
            .into(),
        }),
    };
    let count = |i: usize| stats[i].inner.downlink_written.load(Ordering::Relaxed);
    for (mode, af, exit) in [
        (1, 0, 1),
        (0, 0, 0),
        (0, 1, 1),
        (2, 0, 0),
        (1, 1, 1),
        (2, 0, 0),
    ] {
        r.switch(mode).unwrap();
        let host = HostName::Ip(if af == 0 { "127.0.0.1" } else { "::1" }.parse().unwrap());
        let ctx = |i: usize| {
            Box::new(FlowContext::new(
                ([127, 0, 0, 1], 0).into(),
                DestinationAddr {
                    host: host.clone(),
                    port: ports[i + af],
                },
            ))
        };
        let (mut client, lower) = tokio::io::duplex(256);
        let before = [count(0), count(1)];
        let echo = [0x51, mode as u8, af as u8];
        r.switch.on_stream(
            Box::new(CompatFlow::new(lower, 4096)),
            echo.to_vec(),
            ctx(0),
        );
        let mut response = [0; 3];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(response, echo);
        client.shutdown().await.unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let context = ctx(2);
        r.switch.on_session(
            Box::new(Query(Some(context.remote_peer.clone()), Some(tx))),
            context,
        );
        let reply = rx.await.unwrap();
        assert!(reply.ends_with(&[192, 0, 2, 10]));
        assert_eq!(count(exit), before[exit] + 3 + reply.len() as u64);
        assert_eq!(count(1 - exit), before[1 - exit]);
        println!("PASS native route mode {mode} af {af} TCP echo + UDP DNS exit {exit}");
    }
}

async fn dns_round_trip(next: &Arc<dyn DatagramSessionFactory>) {
    use ytflow::plugin::{host_resolver::HostResolver, redirect::DatagramSessionRedirectFactory};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = socket.local_addr().unwrap();
    let relay: Arc<dyn DatagramSessionFactory> = Arc::new(DatagramSessionRedirectFactory {
        remote_peer: move || dest.into(),
        next: Arc::downgrade(next),
    });
    let service = tokio::spawn(async move {
        for kind in [1u8, 28] {
            let mut question = [0; 2048];
            let (size, peer) = socket.recv_from(&mut question).await.unwrap();
            let end = 12 + question[12..size].iter().position(|&b| b == 0).unwrap() + 5;
            assert_eq!(question[end - 3], kind);
            let mut reply = question[..end].to_vec();
            reply[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            reply.extend_from_slice(&[0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 30, 0]);
            if kind == 1 {
                reply.extend_from_slice(&[4, 192, 0, 2, 10])
            } else {
                reply.push(16);
                reply.extend_from_slice(&std::net::Ipv6Addr::LOCALHOST.octets());
            }
            socket.send_to(&reply, peer).await.unwrap();
        }
    });
    let dns = HostResolver::new([Arc::downgrade(&relay)], []).with_ipv6(false);
    assert!(dns
        .resolve_ipv6("www.example.org".into())
        .await
        .unwrap()
        .is_empty());
    let a = dns.resolve_ipv4("www.example.org".into()).await.unwrap();
    assert_eq!(a[0].octets(), [192, 0, 2, 10]);
    let aaaa = dns
        .with_ipv6(true)
        .resolve_ipv6("www.example.org".into())
        .await
        .unwrap();
    assert_eq!(aaaa[0], std::net::Ipv6Addr::LOCALHOST);
    service.await.unwrap();
    println!("PASS real DNS A/AAAA over loopback HostResolver, IPv6 off/on and UDP redirect");
}
