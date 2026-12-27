//! Pure-Tokio RFC 6455 WebSocket server & client framing.
//! Zero external WebSocket dependencies required.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::sha1::sha1;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

pub fn compute_accept_key(sec_key: &str) -> String {
    let mut input = String::with_capacity(sec_key.len() + WS_GUID.len());
    input.push_str(sec_key.trim());
    input.push_str(WS_GUID);
    B64.encode(sha1(input.as_bytes()))
}

pub async fn read_frame<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<WsMessage>> {
    let mut header = [0u8; 2];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let fin = (header[0] & 0x80) != 0;
    let opcode = header[0] & 0x0F;
    let masked = (header[1] & 0x80) != 0;
    let mut len = (header[1] & 0x7F) as u64;

    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext).await?;
        len = u16::from_be_bytes(ext) as u64;
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext).await?;
        len = u64::from_be_bytes(ext);
    }

    if len > 64 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "WebSocket frame exceeds 64MB limit",
        ));
    }

    let mask = if masked {
        let mut m = [0u8; 4];
        stream.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };

    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
    }

    // Handle fragmented frames if needed
    let mut full_payload = payload;
    let mut is_fin = fin;
    while !is_fin {
        let mut h2 = [0u8; 2];
        stream.read_exact(&mut h2).await?;
        is_fin = (h2[0] & 0x80) != 0;
        let cont_masked = (h2[1] & 0x80) != 0;
        let mut clen = (h2[1] & 0x7F) as u64;
        if clen == 126 {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).await?;
            clen = u16::from_be_bytes(ext) as u64;
        } else if clen == 127 {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).await?;
            clen = u64::from_be_bytes(ext);
        }
        let cmask = if cont_masked {
            let mut m = [0u8; 4];
            stream.read_exact(&mut m).await?;
            Some(m)
        } else {
            None
        };
        let mut chunk = vec![0u8; clen as usize];
        if clen > 0 {
            stream.read_exact(&mut chunk).await?;
            if let Some(m) = cmask {
                for (i, b) in chunk.iter_mut().enumerate() {
                    *b ^= m[i & 3];
                }
            }
        }
        full_payload.extend_from_slice(&chunk);
    }

    match opcode {
        0x1 => {
            let s = String::from_utf8(full_payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Ok(Some(WsMessage::Text(s)))
        }
        0x2 => Ok(Some(WsMessage::Binary(full_payload))),
        0x8 => Ok(Some(WsMessage::Close)),
        0x9 => Ok(Some(WsMessage::Ping(full_payload))),
        0xA => Ok(Some(WsMessage::Pong(full_payload))),
        _ => Ok(Some(WsMessage::Binary(full_payload))),
    }
}

pub async fn write_frame<S: AsyncWrite + Unpin>(
    stream: &mut S,
    opcode: u8,
    payload: &[u8],
    mask_client: bool,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(14);
    header.push(0x80 | (opcode & 0x0F));

    let mask_bit = if mask_client { 0x80 } else { 0x00 };
    let len = payload.len();
    if len < 126 {
        header.push(mask_bit | (len as u8));
    } else if len <= u16::MAX as usize {
        header.push(mask_bit | 126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(mask_bit | 127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    if mask_client {
        let mask: [u8; 4] = rand::random();
        header.extend_from_slice(&mask);
        stream.write_all(&header).await?;
        let mut masked = payload.to_vec();
        for (i, b) in masked.iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }
        stream.write_all(&masked).await?;
    } else {
        stream.write_all(&header).await?;
        if !payload.is_empty() {
            stream.write_all(payload).await?;
        }
    }
    stream.flush().await?;
    Ok(())
}

pub async fn write_text<S: AsyncWrite + Unpin>(stream: &mut S, text: &str) -> io::Result<()> {
    write_frame(stream, 0x1, text.as_bytes(), false).await
}

pub async fn write_binary<S: AsyncWrite + Unpin>(stream: &mut S, data: &[u8]) -> io::Result<()> {
    write_frame(stream, 0x2, data, false).await
}
