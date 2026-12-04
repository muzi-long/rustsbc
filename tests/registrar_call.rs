use std::sync::Arc;
use std::time::Duration;

use rsipstack::EndpointBuilder;
use rsipstack::dialog::authenticate::Credential;
use rsipstack::dialog::dialog::{Dialog, DialogState};
use rsipstack::dialog::dialog_layer::DialogLayer;
use rsipstack::dialog::invitation::InviteOption;
use rsipstack::dialog::registration::Registration;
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

    // 3. 注销（Expires: 0）-> 在线终端清零
    let unreg_resp = reg.register(server_uri, Some(0)).await.unwrap();
    assert_eq!(u16::from(unreg_resp.status_code), 200);
    assert_eq!(state.locations.list_all().len(), 0);

    sbc.stop();
}
