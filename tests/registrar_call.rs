use std::sync::Arc;
use std::time::Duration;

use rsipstack::EndpointBuilder;
use rsipstack::dialog::authenticate::Credential;
use rsipstack::dialog::dialog::{Dialog, DialogState};
use rsipstack::dialog::dialog_layer::DialogLayer;
use rsipstack::dialog::invitation::InviteOption;
use rsipstack::dialog::registration::Registration;
use rsipstack::sip::prelude::HeadersExt;
use rsipstack::sip::{Header, Method, Uri};
use rsipstack::transport::TransportLayer;
use rsipstack::transport::udp::UdpConnection;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use rustsbc::config::{
    AuthBootstrap, MediaMode, RealmConfig, RegistrarConfig, RouteConfig, RouteTarget,
    RuntimeConfig, SecurityConfig, SipTransport, TopologyMode,
};
use rustsbc::media::sdp;
use rustsbc::sip::SbcEngine;
use rustsbc::state::AppState;
use rustsbc::storage::{NewSipAccount, Storage};

fn make_sdp(ip: &str, port: u16) -> String {
    format!(
        "v=0\r\n\
         o=phone 200 1 IN IP4 {ip}\r\n\
         s=phone\r\n\
         c=IN IP4 {ip}\r\n\
         t=0 0\r\n\
         m=audio {port} RTP/AVP 8\r\n\
         a=rtpmap:8 PCMA/8000\r\n\
         a=sendrecv\r\n"
    )
}

fn fake_rtp(seq: u16) -> Vec<u8> {
    let mut p = vec![0x80, 0x08];
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&(u32::from(seq) * 160).to_be_bytes());
    p.extend_from_slice(&0x1122_3344u32.to_be_bytes());
    p.extend_from_slice(&[0x22; 160]);
    p
}

#[tokio::test]
async fn end_to_end_register_digest_auth_and_call_to_registered_user() {
    let cancel = CancellationToken::new();
    let _guard = cancel.clone().drop_guard();

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(Storage::open(&dir.path().join("reg.db")).unwrap());
    let init = storage.bootstrap(&AuthBootstrap::default()).unwrap();
    storage
        .create_account(&NewSipAccount {
            username: "1008".into(),
            realm: "public".into(),
            password: "secret123".into(),
            display_name: "Agent 1008".into(),
            max_contacts: 2,
            enabled: true,
        })
        .unwrap();

    let runtime_cfg = RuntimeConfig {
        topology: TopologyMode::ExtToExt,
        realms: vec![RealmConfig {
            name: "public".into(),
            description: "public registrar realm".into(),
            sip_bind: "127.0.0.1:0".into(),
            sip_advertise: None,
            transports: vec![SipTransport::Udp],
            tls_bind: None,
            wss_bind: None,
            rtp_bind_ip: "127.0.0.1".into(),
            rtp_advertise_ip: Some("127.0.0.1".into()),
            rtp_port_min: 35000,
            rtp_port_max: 35100,
            enabled: true,
        }],
        peers: Vec::new(),
        peer_groups: Vec::new(),
        routes: vec![RouteConfig {
            name: "public-to-registered".into(),
            priority: 10,
            inbound_realm: "public".into(),
            source_peer: None,
            caller_pattern: None,
            callee_pattern: Some(".*".into()),
            target: RouteTarget::Registrar,
            media_mode: MediaMode::Anchor,
            header_rules: Vec::new(),
            enabled: true,
        }],
        registrar: RegistrarConfig::default(),
        security: SecurityConfig::default(),
        hep_target: None,
    };
    runtime_cfg.validate().unwrap();

    let state = Arc::new(AppState::new(
        runtime_cfg,
        init.active_revision,
        storage,
        init.jwt_secret,
    ));

    let sbc = SbcEngine::start(state.clone(), cancel.child_token())
        .await
        .unwrap();
    let sbc_addr = sbc.realm_local_addr("public").unwrap();

    // 1. 启动被叫终端 1008（执行 REGISTER + 接听来电回显 RTP）
    let phone_tl = TransportLayer::new(cancel.child_token());
    let phone_udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    phone_tl.add_transport(phone_udp.into());
    let phone_ep = EndpointBuilder::new()
        .with_cancel_token(cancel.child_token())
        .with_transport_layer(phone_tl)
        .with_user_agent("TestPhone/1.0")
        .build();
    let phone_dl = Arc::new(DialogLayer::new(phone_ep.inner.clone()));
    let phone_inner = phone_ep.inner.clone();
    tokio::spawn(async move {
        let _ = phone_inner.serve().await;
    });

    // 来电接听协程
    let mut phone_incoming = phone_ep.incoming_transactions().unwrap();
    let phone_dl_in = phone_dl.clone();
    let phone_cancel = cancel.child_token();
    tokio::spawn(async move {
        while let Some(mut tx) = phone_incoming.recv().await {
            if tx.original.method == Method::Invite {
                let rtp_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                let local_rtp_port = rtp_sock.local_addr().unwrap().port();
                let (st_tx, mut st_rx) = phone_dl_in.new_dialog_state_channel();
                let dialog = phone_dl_in
                    .get_or_create_server_invite(&tx, st_tx, None, None)
                    .unwrap();
                let mut d_h = dialog.clone();
                tokio::spawn(async move {
                    let _ = d_h.handle(&mut tx).await;
                });
                dialog
                    .accept(
                        Some(vec![Header::ContentType("application/sdp".into())]),
                        Some(make_sdp("127.0.0.1", local_rtp_port).into_bytes()),
                    )
                    .unwrap();

                let c = phone_cancel.child_token();
                let c_rtp = c.clone();
                let sock_c = rtp_sock.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        tokio::select! {
                            _ = c_rtp.cancelled() => break,
                            Ok((n, from)) = sock_c.recv_from(&mut buf) => {
                                let _ = sock_c.send_to(&buf[..n], from).await;
                            }
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Some(st) = st_rx.recv().await {
                        if let DialogState::Terminated(_, _) = st {
                            c.cancel();
                            break;
                        }
                    }
                });
            } else if let Some(Dialog::Invite(mut d)) = phone_dl_in.match_dialog(&tx) {
                tokio::spawn(async move {
                    let _ = d.handle(&mut tx).await;
                });
            }
        }
    });

    // 执行 Digest REGISTER（401 -> 200）
    let mut reg = Registration::new(
        phone_ep.inner.clone(),
        Some(Credential {
            username: "1008".into(),
            password: "secret123".into(),
            realm: None,
            auth_username: None,
        }),
    );
    let server_uri = Uri::try_from(format!("sip:{sbc_addr}").as_str()).unwrap();
    let reg_resp = tokio::time::timeout(
        Duration::from_secs(5),
        reg.register(server_uri.clone(), Some(120)),
    )
    .await
    .expect("REGISTER timeout")
    .expect("REGISTER failed");
    assert_eq!(u16::from(reg_resp.status_code), 200);

    let online = state.locations.list_all();
    assert_eq!(online.len(), 1);
    assert_eq!(online[0].username, "1008");
    assert_eq!(online[0].realm, "public");

    // 2. 启动主叫 2001 呼叫已注册的 1008
    let uac_rtp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let uac_rtp_port = uac_rtp.local_addr().unwrap().port();
    let uac_tl = TransportLayer::new(cancel.child_token());
    let uac_udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    let uac_sip = uac_udp.get_addr().get_socketaddr().unwrap();
    uac_tl.add_transport(uac_udp.into());
    let uac_ep = EndpointBuilder::new()
        .with_cancel_token(cancel.child_token())
        .with_transport_layer(uac_tl)
        .with_user_agent("Caller/1.0")
        .build();
    let uac_dl = Arc::new(DialogLayer::new(uac_ep.inner.clone()));
    let uac_inner = uac_ep.inner.clone();
    tokio::spawn(async move {
        let _ = uac_inner.serve().await;
    });

    let (uac_st_tx, _uac_st_rx) = uac_dl.new_dialog_state_channel();
    let invite_opt = InviteOption {
        caller: Uri::try_from(format!("sip:2001@{uac_sip}").as_str()).unwrap(),
        callee: Uri::try_from(format!("sip:1008@{sbc_addr}").as_str()).unwrap(),
        contact: Uri::try_from(format!("sip:2001@{uac_sip}").as_str()).unwrap(),
        content_type: Some("application/sdp".into()),
        offer: Some(make_sdp("127.0.0.1", uac_rtp_port).into_bytes()),
        ..Default::default()
    };

    let (uac_dialog, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        uac_dl.do_invite(invite_opt, uac_st_tx),
    )
    .await
    .expect("INVITE timeout")
    .expect("INVITE failed");
    let resp = resp.unwrap();
    assert_eq!(u16::from(resp.status_code), 200);

    let parsed = sdp::parse_sdp(&String::from_utf8_lossy(&resp.body)).unwrap();
    let sbc_rtp = parsed.remote_rtp.unwrap();

    // 验证双向 RTP 经过 SBC 锚定到达已注册终端 1008 并回显
    let pkt = fake_rtp(1);
    uac_rtp.send_to(&pkt, sbc_rtp).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), uac_rtp.recv_from(&mut buf))
        .await
        .expect("no echoed RTP from registered endpoint")
        .unwrap();
    assert_eq!(&buf[..n], pkt.as_slice());

    // 挂断并校验内置 SIP 信令追踪包含 REGISTER 与 INVITE
    uac_dialog.bye().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let traces = state.traces.query(None, 50);
    assert!(traces.iter().any(|t| t.method_or_status == "REGISTER"));
    assert!(traces.iter().any(|t| t.method_or_status == "INVITE"));

    let call_sessions = state.traces.list_sessions(None, Some("call"), 10);
    assert_eq!(call_sessions.len(), 1);
    assert!(call_sessions[0].legs.contains(&"A".to_string()));
    assert!(call_sessions[0].legs.contains(&"B".to_string()));
    let detail = state
        .traces
        .get_session(&call_sessions[0].session_id)
        .unwrap();
    assert!(detail.events.len() >= 4);

    // 3. 注销（Expires: 0）-> 在线终端清零
    let unreg_resp = reg.register(server_uri, Some(0)).await.unwrap();
    assert_eq!(u16::from(unreg_resp.status_code), 200);
    assert_eq!(state.locations.list_all().len(), 0);

    sbc.stop();
}

#[tokio::test]
async fn hot_rebind_preset_to_lan_only_and_1001_calls_1002() {
    let cancel = CancellationToken::new();
    let _guard = cancel.clone().drop_guard();

    let dir = tempfile::tempdir().unwrap();
    let storage = Arc::new(Storage::open(&dir.path().join("rebind.db")).unwrap());
    let init = storage.bootstrap(&AuthBootstrap::default()).unwrap();
    for user in ["1001", "1002"] {
        storage
            .create_account(&NewSipAccount {
                username: user.into(),
                realm: "lan".into(),
                password: "pass".into(),
                display_name: user.into(),
                max_contacts: 2,
                enabled: true,
            })
            .unwrap();
    }

    // 先以 ExtToInt 风格旧域（public）启动
    let initial_cfg = RuntimeConfig {
        topology: TopologyMode::ExtToExt,
        realms: vec![RealmConfig {
            name: "public".into(),
            description: "initial public".into(),
            sip_bind: "127.0.0.1:0".into(),
            sip_advertise: None,
            transports: vec![SipTransport::Udp],
            tls_bind: None,
            wss_bind: None,
            rtp_bind_ip: "127.0.0.1".into(),
            rtp_advertise_ip: None,
            rtp_port_min: 37000,
            rtp_port_max: 37100,
            enabled: true,
        }],
        peers: Vec::new(),
        peer_groups: Vec::new(),
        routes: vec![],
        registrar: RegistrarConfig::default(),
        security: SecurityConfig::default(),
        hep_target: None,
    };

    let state = Arc::new(AppState::new(
        initial_cfg,
        init.active_revision,
        storage,
        init.jwt_secret,
    ));
    let sbc = SbcEngine::start(state.clone(), cancel.child_token())
        .await
        .unwrap();
    assert!(sbc.realm_local_addr("public").is_some());

    // 运行期热切换到 LanOnly（realm 名变为 "lan"，端口同样复用 127.0.0.1:0）
    let mut lan_cfg = RuntimeConfig::preset(TopologyMode::LanOnly, "127.0.0.1", None);
    lan_cfg.realms[0].sip_bind = "127.0.0.1:0".into();
    lan_cfg.realms[0].rtp_port_min = 37200;
    lan_cfg.realms[0].rtp_port_max = 37300;
    state.config.swap(lan_cfg);
    state.notify_config_changed();

    // 等待 Realm 热重建完成
    let mut lan_addr = None;
    for _ in 0..30 {
        if let Some(a) = sbc.realm_local_addr("lan") {
            lan_addr = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let lan_addr = lan_addr.expect("lan realm must be hot-rebound automatically");
    assert!(sbc.realm_local_addr("public").is_none());

    // 启动分机 1001 并注册到热重建后的 lan 域
    let p1_tl = TransportLayer::new(cancel.child_token());
    let p1_udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    p1_tl.add_transport(p1_udp.into());
    let p1_ep = EndpointBuilder::new()
        .with_cancel_token(cancel.child_token())
        .with_transport_layer(p1_tl)
        .with_user_agent("Ext1001")
        .build();
    let p1_dl = Arc::new(DialogLayer::new(p1_ep.inner.clone()));
    let p1_inner = p1_ep.inner.clone();
    tokio::spawn(async move {
        let _ = p1_inner.serve().await;
    });
    let mut p1_in = p1_ep.incoming_transactions().unwrap();
    let p1_dl_in = p1_dl.clone();
    tokio::spawn(async move {
        while let Some(mut tx) = p1_in.recv().await {
            if tx.original.method == Method::Invite {
                let rtp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let port = rtp_sock.local_addr().unwrap().port();
                let (st_tx, _) = p1_dl_in.new_dialog_state_channel();
                let dialog = p1_dl_in
                    .get_or_create_server_invite(&tx, st_tx, None, None)
                    .unwrap();
                let mut d_h = dialog.clone();
                tokio::spawn(async move {
                    let _ = d_h.handle(&mut tx).await;
                });
                dialog
                    .accept(
                        Some(vec![Header::ContentType("application/sdp".into())]),
                        Some(make_sdp("127.0.0.1", port).into_bytes()),
                    )
                    .unwrap();
            } else if let Some(Dialog::Invite(mut d)) = p1_dl_in.match_dialog(&tx) {
                tokio::spawn(async move {
                    let _ = d.handle(&mut tx).await;
                });
            }
        }
    });

    let server_uri = Uri::try_from(format!("sip:{lan_addr}").as_str()).unwrap();
    let mut reg1 = Registration::new(
        p1_ep.inner.clone(),
        Some(Credential {
            username: "1001".into(),
            password: "pass".into(),
            realm: None,
            auth_username: None,
        }),
    );
    let r1 = reg1.register(server_uri.clone(), Some(120)).await.unwrap();
    assert_eq!(u16::from(r1.status_code), 200);

    // 启动分机 1002 注册并呼叫 1001
    let p2_tl = TransportLayer::new(cancel.child_token());
    let p2_udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(cancel.child_token()),
    )
    .await
    .unwrap();
    let p2_addr = p2_udp.get_addr().get_socketaddr().unwrap();
    p2_tl.add_transport(p2_udp.into());
    let p2_ep = EndpointBuilder::new()
        .with_cancel_token(cancel.child_token())
        .with_transport_layer(p2_tl)
        .with_user_agent("Ext1002")
        .build();
    let p2_dl = Arc::new(DialogLayer::new(p2_ep.inner.clone()));
    let p2_inner = p2_ep.inner.clone();
    tokio::spawn(async move {
        let _ = p2_inner.serve().await;
    });

    let mut reg2 = Registration::new(
        p2_ep.inner.clone(),
        Some(Credential {
            username: "1002".into(),
            password: "pass".into(),
            realm: None,
            auth_username: None,
        }),
    );
    let r2 = reg2.register(server_uri, Some(120)).await.unwrap();
    assert_eq!(u16::from(r2.status_code), 200);

    let p2_rtp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (st_tx, _) = p2_dl.new_dialog_state_channel();
    let (dlg, resp) = tokio::time::timeout(
        Duration::from_secs(5),
        p2_dl.do_invite(
            InviteOption {
                caller: Uri::try_from(format!("sip:1002@{p2_addr}").as_str()).unwrap(),
                callee: Uri::try_from(format!("sip:1001@{lan_addr}").as_str()).unwrap(),
                contact: Uri::try_from(format!("sip:1002@{p2_addr}").as_str()).unwrap(),
                content_type: Some("application/sdp".into()),
                offer: Some(
                    make_sdp("127.0.0.1", p2_rtp.local_addr().unwrap().port()).into_bytes(),
                ),
                ..Default::default()
            },
            st_tx,
        ),
    )
    .await
    .expect("1002 -> 1001 INVITE timed out")
    .expect("1002 -> 1001 INVITE failed");
    let ok_resp = resp.unwrap();
    assert_eq!(u16::from(ok_resp.status_code.clone()), 200);
    // 验证 A 腿 200 OK 的 Contact 使用对端可达回环 IP（不泄露本机局域网网卡 IP）
    let contact_str = ok_resp.contact_header().unwrap().value().to_string();
    assert!(
        contact_str.contains("127.0.0.1:"),
        "expected loopback Contact on A-leg 200 OK, got: {contact_str}"
    );
    dlg.bye().await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 校验传输层抓包完整性：必须包含 ACK 与 BYE 及 200 OK (BYE)，且 B 腿出向 Via 不泄露 LAN IP、无重复状态码
    let call_sessions = state.traces.list_sessions(None, Some("call"), 10);
    assert_eq!(call_sessions.len(), 1);
    let detail = state
        .traces
        .get_session(&call_sessions[0].session_id)
        .unwrap();
    assert!(
        detail.events.iter().any(|e| e.method_or_status == "ACK"),
        "wire trace must capture ACK"
    );
    assert!(
        detail
            .events
            .iter()
            .any(|e| e.leg == "B" && e.direction == "out" && e.method_or_status == "BYE"),
        "wire trace must capture B-leg outbound BYE"
    );
    assert!(
        detail
            .events
            .iter()
            .any(|e| e.leg == "B" && e.direction == "in" && e.method_or_status == "200 OK (BYE)"),
        "wire trace must capture B-leg 200 OK (BYE)"
    );
    assert!(
        !detail
            .events
            .iter()
            .any(|e| e.method_or_status.starts_with("200 200")
                || e.method_or_status.starts_with("180 180")),
        "status code must not be duplicated"
    );
    let b_inv = detail
        .events
        .iter()
        .find(|e| e.leg == "B" && e.direction == "out" && e.method_or_status == "INVITE")
        .expect("B-leg INVITE missing");
    assert!(
        b_inv.raw_message.contains("Via: SIP/2.0/UDP 127.0.0.1:"),
        "B-leg INVITE Via should use loopback egress IP, got:\n{}",
        b_inv.raw_message
    );
    sbc.stop();
}
