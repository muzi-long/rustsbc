use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsipstack::EndpointBuilder;
use rsipstack::dialog::dialog::{Dialog, DialogState};
use rsipstack::dialog::dialog_layer::DialogLayer;
use rsipstack::dialog::invitation::InviteOption;
use rsipstack::sip::prelude::HeadersExt;
use rsipstack::sip::{Header, Method, StatusCode, Uri};
use rsipstack::transport::TransportLayer;
use rsipstack::transport::udp::UdpConnection;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use rustsbc::config::{
    AuthBootstrap, LbPolicy, MediaMode, MediaProfile, PeerConfig, PeerGroupConfig, RealmConfig,
    RegistrarConfig, RouteConfig, RouteTarget, RuntimeConfig, SecurityConfig, SipTransport,
    TopologyMode,
};
use rustsbc::media::sdp;
use rustsbc::sip::SbcEngine;
use rustsbc::state::AppState;
use rustsbc::storage::Storage;

fn make_sdp(ip: &str, port: u16) -> String {
    format!(
        "v=0\r\n\
         o=test 100 1 IN IP4 {ip}\r\n\
         s=test\r\n\
         c=IN IP4 {ip}\r\n\
         t=0 0\r\n\
         m=audio {port} RTP/AVP 8 101\r\n\
         a=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\n\
         a=sendrecv\r\n"
    )
}

fn fake_rtp_packet(seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, 0x08];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    p.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
    p.extend_from_slice(&[0x33; 160]);
    p
}

/// 启动一个总是回 503 的上游节点，用于测试 Failover。
async fn spawn_failing_uas(cancel: CancellationToken) -> SocketAddr {
    let tl = TransportLayer::new(cancel.clone());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    let addr = udp.get_addr().get_socketaddr().unwrap();
    tl.add_transport(udp.into());
    let ep = EndpointBuilder::new()
        .with_cancel_token(cancel.clone())
        .with_transport_layer(tl)
        .with_user_agent("mock-failing-uas")
        .build();
    let mut incoming = ep.incoming_transactions().unwrap();
    let inner = ep.inner.clone();
    tokio::spawn(async move {
        let _ = inner.serve().await;
    });
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            if tx.original.method == Method::Invite {
                let _ = tx.reply(StatusCode::ServiceUnavailable).await;
            }
        }
    });
    addr
}

/// 启动一个健康的上游 UAS：接听 INVITE，校验 Call-ID 与 SDP 隔离，并原样回显收到的 RTP。
async fn spawn_echo_uas(
    cancel: CancellationToken,
    forbidden_call_id: String,
    forbidden_rtp_port: u16,
) -> SocketAddr {
    let tl = TransportLayer::new(cancel.clone());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    let addr = udp.get_addr().get_socketaddr().unwrap();
    tl.add_transport(udp.into());
    let ep = EndpointBuilder::new()
        .with_cancel_token(cancel.clone())
        .with_transport_layer(tl)
        .with_user_agent("mock-echo-uas")
        .build();
    let dl = Arc::new(DialogLayer::new(ep.inner.clone()));
    let mut incoming = ep.incoming_transactions().unwrap();
    let inner = ep.inner.clone();
    tokio::spawn(async move {
        let _ = inner.serve().await;
    });

    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            if tx.original.method == Method::Invite {
                let b_call_id = tx
                    .original
                    .call_id_header()
                    .map(|c| c.value().to_string())
                    .unwrap_or_default();
                assert_ne!(
                    b_call_id, forbidden_call_id,
                    "B2BUA must isolate Call-ID across legs"
                );
                let offer_str = String::from_utf8_lossy(&tx.original.body).to_string();
                let parsed = sdp::parse_sdp(&offer_str).unwrap();
                let remote_rtp = parsed.remote_rtp.unwrap();
                assert_ne!(
                    remote_rtp.port(),
                    forbidden_rtp_port,
                    "B2BUA media anchor must hide caller RTP port"
                );

                let rtp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let local_rtp_port = rtp_sock.local_addr().unwrap().port();
                let answer_sdp = make_sdp("127.0.0.1", local_rtp_port);

                let (st_tx, mut st_rx) = dl.new_dialog_state_channel();
                let dialog = dl
                    .get_or_create_server_invite(&tx, st_tx, None, None)
                    .unwrap();
                let mut d_handle = dialog.clone();
                tokio::spawn(async move {
                    let _ = d_handle.handle(&mut tx).await;
                });

                dialog
                    .accept(
                        Some(vec![Header::ContentType("application/sdp".into())]),
                        Some(answer_sdp.into_bytes()),
                    )
                    .unwrap();

                let rtp_cancel = cancel.child_token();
                let rtp_c = rtp_cancel.clone();
                let sock_c = rtp_sock.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        tokio::select! {
                            _ = rtp_c.cancelled() => break,
                            Ok((n, from)) = sock_c.recv_from(&mut buf) => {
                                let _ = sock_c.send_to(&buf[..n], from).await;
                            }
                        }
                    }
                });

                tokio::spawn(async move {
                    while let Some(st) = st_rx.recv().await {
                        if let DialogState::Terminated(_, _) = st {
                            rtp_cancel.cancel();
                            break;
                        }
                    }
                });
            } else if let Some(Dialog::Invite(mut d)) = dl.match_dialog(&tx) {
                tokio::spawn(async move {
                    let _ = d.handle(&mut tx).await;
                });
            }
        }
    });

    addr
}

#[tokio::test]
async fn end_to_end_b2bua_dual_realm_failover_rtp_and_cdr() {
    let cancel = CancellationToken::new();
    let _guard = cancel.clone().drop_guard();

    // UAC 侧 RTP Socket
    let uac_rtp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let uac_rtp_port = uac_rtp.local_addr().unwrap().port();
    let uac_call_id = "uac-leg-a-call-id-001".to_string();

    // 启动 1 个 503 故障节点 + 1 个健康回显节点
    let failing_addr = spawn_failing_uas(cancel.child_token()).await;
    let healthy_addr =
        spawn_echo_uas(cancel.child_token(), uac_call_id.clone(), uac_rtp_port).await;

    // 构造双 Realm（public <-> private）+ Failover 路由配置
    let runtime_cfg = RuntimeConfig {
        topology: TopologyMode::ExtToInt,
        realms: vec![
            RealmConfig {
                name: "public".into(),
                description: "test public realm".into(),
                sip_bind: "127.0.0.1:0".into(),
                sip_advertise: None,
                transports: vec![SipTransport::Udp],
                tls_bind: None,
                wss_bind: None,
                rtp_bind_ip: "127.0.0.1".into(),
                rtp_advertise_ip: Some("127.0.0.1".into()),
                rtp_port_min: 34000,
                rtp_port_max: 34100,
                enabled: true,
            },
            RealmConfig {
                name: "private".into(),
                description: "test private realm".into(),
                sip_bind: "127.0.0.1:0".into(),
                sip_advertise: None,
                transports: vec![SipTransport::Udp],
                tls_bind: None,
                wss_bind: None,
                rtp_bind_ip: "127.0.0.1".into(),
                rtp_advertise_ip: Some("127.0.0.1".into()),
                rtp_port_min: 34200,
                rtp_port_max: 34300,
                enabled: true,
            },
        ],
        peers: vec![
            PeerConfig {
                name: "pbx-failing".into(),
                realm: "private".into(),
                target: failing_addr.to_string(),
                match_cidrs: vec![],
                media_profile: MediaProfile::Rtp,
                weight: 100,
                max_calls: 100,
                options_ping: false,
                ping_interval_secs: 30,
                auth_username: None,
                auth_password: None,
                enabled: true,
            },
            PeerConfig {
                name: "pbx-healthy".into(),
                realm: "private".into(),
                target: healthy_addr.to_string(),
                match_cidrs: vec![],
                media_profile: MediaProfile::Rtp,
                weight: 100,
                max_calls: 100,
                options_ping: false,
                ping_interval_secs: 30,
                auth_username: None,
                auth_password: None,
                enabled: true,
            },
        ],
        peer_groups: vec![PeerGroupConfig {
            name: "pbx-pool".into(),
            policy: LbPolicy::Failover,
            peers: vec!["pbx-failing".into(), "pbx-healthy".into()],
            failover_on_5xx: true,
        }],
        routes: vec![RouteConfig {
            name: "public-to-pbx".into(),
            priority: 10,
            inbound_realm: "public".into(),
            source_peer: None,
            caller_pattern: Some("^1001$".into()),
            callee_pattern: Some("^9000$".into()),
            target: RouteTarget::PeerGroup {
                name: "pbx-pool".into(),
            },
            media_mode: MediaMode::Anchor,
            header_rules: Vec::new(),
            enabled: true,
        }],
        registrar: RegistrarConfig::default(),
        security: SecurityConfig::default(),
        hep_target: None,
    };
    runtime_cfg.validate().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(Storage::open(&dir.path().join("b2bua.db")).unwrap());
    let init = storage.bootstrap(&AuthBootstrap::default()).unwrap();
    let state = Arc::new(AppState::new(
        runtime_cfg,
        init.active_revision,
        storage.clone(),
        init.jwt_secret,
    ));

    let sbc = SbcEngine::start(state.clone(), cancel.child_token())
        .await
        .unwrap();
    let public_sip_addr = sbc.realm_local_addr("public").unwrap();

    // 启动外部 UAC 发起呼叫
    let uac_tl = TransportLayer::new(cancel.child_token());
    let uac_udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    let uac_sip_addr = uac_udp.get_addr().get_socketaddr().unwrap();
    uac_tl.add_transport(uac_udp.into());
    let uac_ep = EndpointBuilder::new()
        .with_cancel_token(cancel.child_token())
        .with_transport_layer(uac_tl)
        .with_user_agent("test-uac")
        .build();
    let uac_dl = Arc::new(DialogLayer::new(uac_ep.inner.clone()));
    let uac_inner = uac_ep.inner.clone();
    tokio::spawn(async move {
        let _ = uac_inner.serve().await;
    });
    let mut uac_incoming = uac_ep.incoming_transactions().unwrap();
    let uac_dl_in = uac_dl.clone();
    tokio::spawn(async move {
        while let Some(mut tx) = uac_incoming.recv().await {
            if let Some(Dialog::Invite(mut d)) = uac_dl_in.match_dialog(&tx) {
                tokio::spawn(async move {
                    let _ = d.handle(&mut tx).await;
                });
            }
        }
    });

    let (uac_st_tx, _uac_st_rx) = uac_dl.new_dialog_state_channel();
    let invite_opt = InviteOption {
        caller: Uri::try_from(format!("sip:1001@{uac_sip_addr}").as_str()).unwrap(),
        callee: Uri::try_from(format!("sip:9000@{public_sip_addr}").as_str()).unwrap(),
        contact: Uri::try_from(format!("sip:1001@{uac_sip_addr}").as_str()).unwrap(),
        content_type: Some("application/sdp".into()),
        offer: Some(make_sdp("127.0.0.1", uac_rtp_port).into_bytes()),
        call_id: Some(uac_call_id),
        ..Default::default()
    };

    let (uac_dialog, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        uac_dl.do_invite(invite_opt, uac_st_tx),
    )
    .await
    .expect("INVITE timed out")
    .expect("INVITE failed");

    let resp = resp.expect("expected final response");
    assert_eq!(
        u16::from(resp.status_code),
        200,
        "should succeed after 503 failover"
    );

    let answer_sdp = String::from_utf8_lossy(&resp.body).to_string();
    let parsed_ans = sdp::parse_sdp(&answer_sdp).unwrap();
    let sbc_public_rtp = parsed_ans.remote_rtp.unwrap();
    assert!(
        (34000..=34100).contains(&sbc_public_rtp.port()),
        "answer RTP port {} must come from public realm range",
        sbc_public_rtp.port()
    );

    // 双向 RTP 穿透验证（UAC -> SBC public -> SBC private -> UAS Echo -> SBC private -> SBC public -> UAC）
    let mut recv_buf = [0u8; 2048];
    for seq in 1..=5u16 {
        let pkt = fake_rtp_packet(seq);
        uac_rtp.send_to(&pkt, sbc_public_rtp).await.unwrap();
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(2), uac_rtp.recv_from(&mut recv_buf))
                .await
                .expect("did not receive echoed RTP through B2BUA")
                .unwrap();
        assert_eq!(from, sbc_public_rtp);
        assert_eq!(&recv_buf[..n], pkt.as_slice());
    }

    // 校验活跃通话状态与 RTP 统计
    let active = state.list_active_calls();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].state, "answered");
    assert_eq!(active[0].peer, "pbx-healthy");
    assert_eq!(active[0].inbound_realm, "public");
    assert_eq!(active[0].outbound_realm, "private");
    assert_eq!(active[0].media.leg_a_rx_packets, 5);
    assert_eq!(active[0].media.leg_b_rx_packets, 5);

    // UAC 挂机 -> 校验清理与 CDR 落库
    uac_dialog.bye().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    assert_eq!(state.list_active_calls().len(), 0);
    let cdrs = storage.list_cdrs(10).unwrap();
    assert_eq!(cdrs.len(), 1);
    assert_eq!(cdrs[0].caller, "1001");
    assert_eq!(cdrs[0].callee, "9000");
    assert_eq!(cdrs[0].inbound_realm, "public");
    assert_eq!(cdrs[0].outbound_realm, "private");
    assert!(cdrs[0].answered_at.is_some());

    sbc.stop();
}
