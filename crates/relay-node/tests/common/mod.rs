//! Minimal local SOCKS5 proxy + HTTP target for Tor transport integration tests.

use std::net::SocketAddr;

use axum::routing::post;
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Spawn local SOCKS5 and HTTP test servers.
///
/// # Errors
/// Returns I/O errors from binding local TCP sockets.
pub async fn spawn_local_socks5_and_target() -> Result<(SocketAddr, SocketAddr), std::io::Error> {
    let target_app = Router::new()
        .route(
            "/rpc",
            post(|Json(body): Json<Value>| async move {
                Json(json!({ "ok": true, "echo_method": body.get("method").cloned() }))
            }),
        )
        .route(
            "/huge",
            post(|| async move { "A".repeat(1024 * 1024 + 64) }),
        );
    let target_listener = TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(target_listener, target_app).await;
    });

    let socks_listener = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((client, _)) = socks_listener.accept().await {
            tokio::spawn(handle_socks5(client));
        }
    });
    Ok((socks_addr, target_addr))
}

async fn handle_socks5(mut client: TcpStream) {
    let mut hdr = [0_u8; 3];
    if client.read_exact(&mut hdr).await.is_err() {
        return;
    }
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }
    let mut req = [0_u8; 4];
    if client.read_exact(&mut req).await.is_err() {
        return;
    }
    let host = match req[3] {
        0x01 => {
            let mut ip = [0_u8; 4];
            if client.read_exact(&mut ip).await.is_err() {
                return;
            }
            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
        }
        0x03 => {
            let mut len = [0_u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut buf = vec![0_u8; usize::from(len[0])];
            if client.read_exact(&mut buf).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&buf).into_owned()
        }
        _ => return,
    };
    let mut port_bytes = [0_u8; 2];
    if client.read_exact(&mut port_bytes).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_bytes);
    if let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await {
        let reply = [0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0];
        if client.write_all(&reply).await.is_ok() {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    }
}
