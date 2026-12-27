use crate::session::ConsoleSession;

const SOH: u8 = 0x01; // 128-byte block
const STX: u8 = 0x02; // 1024-byte block
const EOT: u8 = 0x04;
const ACK: u8 = 0x06;
const NAK: u8 = 0x15;
const CAN: u8 = 0x18;
const CRC_REQ: u8 = b'C';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialTransferProtocol {
    XmodemCrc,
    Xmodem1k,
    Ymodem,
}

impl SerialTransferProtocol {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_lowercase().as_str() {
            "xmodem" | "xmodem-crc" => Ok(Self::XmodemCrc),
            "xmodem-1k" | "xmodem1k" => Ok(Self::Xmodem1k),
            "ymodem" => Ok(Self::Ymodem),
            other => Err(format!(
                "Unsupported protocol '{}': expected 'ymodem', 'xmodem', or 'xmodem-1k'",
                other
            )),
        }
    }
}

fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= (b as u16) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

async fn wait_for_byte(
    sess: &mut dyn ConsoleSession,
    targets: &[u8],
    timeout_ms: u64,
) -> Result<u8, String> {
    let start = std::time::Instant::now();
    let deadline = std::time::Duration::from_millis(timeout_ms);
    while start.elapsed() < deadline {
        let rem = deadline
            .saturating_sub(start.elapsed())
            .as_millis()
            .min(200) as u64;
        let chunk = sess.read(rem.max(20)).await?;
        for b in chunk {
            if b == CAN {
                return Err("Receiver cancelled transfer (CAN)".to_string());
            }
            if targets.contains(&b) {
                return Ok(b);
            }
        }
    }
    Err(format!(
        "Timed out after {}ms waiting for receiver handshake",
        timeout_ms
    ))
}

async fn send_packet(
    sess: &mut dyn ConsoleSession,
    block_num: u8,
    payload: &[u8],
    use_1k: bool,
    timeout_ms: u64,
) -> Result<(), String> {
    let block_size = if use_1k { 1024 } else { 128 };
    let mut pkt = Vec::with_capacity(3 + block_size + 2);
    pkt.push(if use_1k { STX } else { SOH });
    pkt.push(block_num);
    pkt.push(!block_num);

    let mut body = vec![0x1A; block_size]; // CP/M EOF padding
    let copy_len = payload.len().min(block_size);
    body[..copy_len].copy_from_slice(&payload[..copy_len]);
    pkt.extend_from_slice(&body);

    let crc = crc16_xmodem(&body);
    pkt.push((crc >> 8) as u8);
    pkt.push((crc & 0xFF) as u8);

    for attempt in 0..10 {
        sess.send(&pkt).await?;
        match wait_for_byte(sess, &[ACK, NAK, CRC_REQ], timeout_ms).await {
            Ok(ACK) => return Ok(()),
            Ok(NAK | CRC_REQ) => {
                if attempt == 9 {
                    return Err(format!("Block {} failed after 10 retries", block_num));
                }
            }
            Ok(_) => {}
            Err(e) => {
                if attempt == 9 {
                    return Err(e);
                }
            }
        }
    }
    Err(format!("Block {} failed", block_num))
}

/// Sends a local file over a serial ConsoleSession using XMODEM-CRC, XMODEM-1K, or YMODEM.
pub async fn send_file_serial(
    sess: &mut dyn ConsoleSession,
    file_name: &str,
    data: &[u8],
    protocol: SerialTransferProtocol,
    handshake_timeout_ms: u64,
) -> Result<usize, String> {
    // Wait for initial 'C' (CRC request) from receiver (e.g. U-Boot `loady` / `loadx`)
    let _ = wait_for_byte(sess, &[CRC_REQ, NAK], handshake_timeout_ms).await?;

    if protocol == SerialTransferProtocol::Ymodem {
        // Block 0: filename\0size_in_decimal\0
        let mut header = Vec::with_capacity(128);
        header.extend_from_slice(file_name.as_bytes());
        header.push(0);
        header.extend_from_slice(data.len().to_string().as_bytes());
        header.push(0);
        // Zero-pad block 0 to 128 bytes
        header.resize(128, 0);

        let mut pkt0 = Vec::with_capacity(133);
        pkt0.push(SOH);
        pkt0.push(0);
        pkt0.push(0xFF);
        pkt0.extend_from_slice(&header);
        let crc = crc16_xmodem(&header);
        pkt0.push((crc >> 8) as u8);
        pkt0.push((crc & 0xFF) as u8);

        sess.send(&pkt0).await?;
        let resp = wait_for_byte(sess, &[ACK, NAK], 5000).await?;
        if resp != ACK {
            return Err("YMODEM header block 0 rejected by receiver".to_string());
        }
        // Receiver sends another 'C' after ACKing block 0
        let _ = wait_for_byte(sess, &[CRC_REQ], 5000).await?;
    }

    let use_1k = matches!(
        protocol,
        SerialTransferProtocol::Xmodem1k | SerialTransferProtocol::Ymodem
    );
    let chunk_size = if use_1k { 1024 } else { 128 };
    let mut block_num: u8 = 1;
    let mut offset = 0usize;

    while offset < data.len() {
        let end = (offset + chunk_size).min(data.len());
        send_packet(sess, block_num, &data[offset..end], use_1k, 5000).await?;
        block_num = block_num.wrapping_add(1);
        offset = end;
    }

    // Send EOT
    sess.send(&[EOT]).await?;
    let eot_resp = wait_for_byte(sess, &[ACK, NAK], 5000).await?;
    if eot_resp == NAK && protocol == SerialTransferProtocol::Ymodem {
        sess.send(&[EOT]).await?;
        let _ = wait_for_byte(sess, &[ACK], 5000).await?;
    }

    if protocol == SerialTransferProtocol::Ymodem {
        // Wait for 'C' and send empty block 0 to terminate YMODEM batch
        if wait_for_byte(sess, &[CRC_REQ], 3000).await.is_ok() {
            let empty = vec![0u8; 128];
            let mut end_pkt = Vec::with_capacity(133);
            end_pkt.push(SOH);
            end_pkt.push(0);
            end_pkt.push(0xFF);
            end_pkt.extend_from_slice(&empty);
            let crc = crc16_xmodem(&empty);
            end_pkt.push((crc >> 8) as u8);
            end_pkt.push((crc & 0xFF) as u8);
            sess.send(&end_pkt).await?;
            let _ = wait_for_byte(sess, &[ACK], 3000).await;
        }
    }

    Ok(data.len())
}
