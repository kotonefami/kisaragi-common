use alloc::vec::Vec;

use crate::crypto;
use crate::error::ProtocolError;

/// データグラムの最大サイズ
pub const MAX_DATAGRAM: usize = 1400;

/// フレームのマジック値
pub const MAGIC: [u8; 4] = *b"VMUX";

/// 平文フレームのヘッダ長
pub const PLAIN_HEADER_LEN: usize = 4 + 1 + 8 + 8 + 2;

/// Hello ペイロードの2バイト目に載せるプロトコルバージョン
pub const PROTOCOL_VERSION: u8 = 3;

/// フレームの種別
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// 役割の宣告
    Hello = 0,
    /// Owner から Converter へのマイク PCM
    Mic = 1,
    /// Converter から Owner への RVC PCM
    Rvc = 2,
    /// keepalive
    Ping = 3,
    /// 終了通知
    Bye = 4,
    /// Ping の送信時刻をそのまま返す keepalive の応答
    Pong = 5,
    /// Converter から Owner への資源情報
    Stats = 6,
}

impl FrameKind {
    /// バイト値から種別を復元します。
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Hello),
            1 => Some(Self::Mic),
            2 => Some(Self::Rvc),
            3 => Some(Self::Ping),
            4 => Some(Self::Bye),
            5 => Some(Self::Pong),
            6 => Some(Self::Stats),
            _ => None,
        }
    }
}

/// Bye のペイロードに載せる終了理由
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// 入力の終端に達した終了
    Eof,
    /// 送信がタイムアウトした終了
    SendTimeout,
    /// 入力の読み取りに失敗した終了
    ReadError,
    /// 停止要求による終了
    Shutdown,
    /// 理由コードを読み取れない終了
    Unknown,
}

impl CloseReason {
    /// 終了理由を1バイトの理由コードへ変換します。
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Eof => 0,
            Self::SendTimeout => 1,
            Self::ReadError => 2,
            Self::Shutdown => 3,
            Self::Unknown => u8::MAX,
        }
    }

    /// 1バイトの理由コードから終了理由を復元します。
    pub fn from_byte(value: u8) -> Self {
        match value {
            0 => Self::Eof,
            1 => Self::SendTimeout,
            2 => Self::ReadError,
            3 => Self::Shutdown,
            _ => Self::Unknown,
        }
    }

    /// Bye のペイロードへ変換します。
    pub fn to_payload(self) -> Vec<u8> {
        vec![self.to_byte()]
    }

    /// Bye のペイロードから終了理由を復元します。
    ///
    /// ペイロードが空、または理由コードが未知の場合は Unknown を返します。
    pub fn from_payload(payload: &[u8]) -> Self {
        payload
            .first()
            .copied()
            .map(Self::from_byte)
            .unwrap_or(Self::Unknown)
    }
}

impl core::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let label = match self {
            Self::Eof => "Eof",
            Self::SendTimeout => "SendTimeout",
            Self::ReadError => "ReadError",
            Self::Shutdown => "Shutdown",
            Self::Unknown => "Unknown",
        };
        f.write_str(label)
    }
}

/// 1つの論理フレーム
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// 種別
    pub kind: FrameKind,
    /// シーケンス番号
    pub seq: u64,
    /// 送信側の単調時計で打刻した送信時刻。ミリ秒
    pub sent_at_ms: u64,
    /// ペイロード
    pub payload: Vec<u8>,
}

impl Frame {
    /// 平文の全長を返します。ペイロードが u16 を超える場合はエラーを返します。
    fn plain_len(&self) -> Result<usize, ProtocolError> {
        u16::try_from(self.payload.len()).map_err(|_| ProtocolError::PayloadTooLarge {
            size: self.payload.len(),
        })?;
        Ok(PLAIN_HEADER_LEN + self.payload.len())
    }

    /// 平文形式に直列化します。
    ///
    /// ペイロードが u16 で表せる長さを超える場合はエラーを返します。
    pub fn encode_plain(&self) -> Result<Vec<u8>, ProtocolError> {
        let total = self.plain_len()?;
        let mut out = vec![0u8; total];
        self.encode_plain_into(&mut out)?;
        Ok(out)
    }

    /// 平文を buf へ書き込み、書き込んだバイト数を返します。
    ///
    /// buf が不足する場合は FrameTooLarge を返します。
    pub fn encode_plain_into(&self, buf: &mut [u8]) -> Result<usize, ProtocolError> {
        let total = self.plain_len()?;
        if buf.len() < total {
            return Err(ProtocolError::FrameTooLarge { size: total });
        }
        let len = self.payload.len() as u16;
        buf[..4].copy_from_slice(&MAGIC);
        buf[4] = self.kind as u8;
        buf[5..13].copy_from_slice(&self.seq.to_be_bytes());
        buf[13..21].copy_from_slice(&self.sent_at_ms.to_be_bytes());
        buf[21..23].copy_from_slice(&len.to_be_bytes());
        buf[23..total].copy_from_slice(&self.payload);
        Ok(total)
    }

    /// 平文形式から復元します。
    pub fn decode_plain(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < PLAIN_HEADER_LEN {
            return Err(ProtocolError::FrameParse("ヘッダが短すぎます"));
        }
        if bytes[0..4] != MAGIC {
            return Err(ProtocolError::FrameParse("マジックが一致しません"));
        }
        let kind = FrameKind::from_u8(bytes[4])
            .ok_or_else(|| ProtocolError::FrameParse("未知の種別です"))?;
        let seq = u64::from_be_bytes(bytes[5..13].try_into().unwrap());
        let sent_at_ms = u64::from_be_bytes(bytes[13..21].try_into().unwrap());
        let len = u16::from_be_bytes(bytes[21..23].try_into().unwrap()) as usize;
        if bytes.len() != PLAIN_HEADER_LEN + len {
            return Err(ProtocolError::FrameParse(
                "ペイロード長が一致しません",
            ));
        }
        let payload = bytes[PLAIN_HEADER_LEN..PLAIN_HEADER_LEN + len].to_vec();
        Ok(Self {
            kind,
            seq,
            sent_at_ms,
            payload,
        })
    }

    /// 暗号化されたデータグラムに変換します。
    pub fn to_datagram(&self, key: &crypto::Key, nonce: &[u8; 12]) -> Result<Vec<u8>, ProtocolError> {
        let plain = self.encode_plain()?;
        let datagram_len = 12 + plain.len() + 16;
        if datagram_len > MAX_DATAGRAM {
            return Err(ProtocolError::FrameTooLarge { size: datagram_len });
        }
        let ct = crypto::encrypt(key, nonce, &plain).map_err(|_| ProtocolError::DecryptFailed)?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// 暗号化されたデータグラムを buf へ書き込み、書き込んだバイト数を返します。
    ///
    /// アロケータを使わずに送信フレームを作るために使います。
    /// buf が不足する場合は FrameTooLarge を返します。
    pub fn encode_datagram_into(
        &self,
        key: &crypto::Key,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<usize, ProtocolError> {
        let plain_len = self.plain_len()?;
        let total = 12 + plain_len + 16;
        if total > MAX_DATAGRAM {
            return Err(ProtocolError::FrameTooLarge { size: total });
        }
        if buf.len() < total {
            return Err(ProtocolError::FrameTooLarge { size: total });
        }
        buf[..12].copy_from_slice(nonce);
        self.encode_plain_into(&mut buf[12..12 + plain_len])?;
        crypto::encrypt_in_place(key, nonce, &mut buf[12..total], plain_len)
            .map_err(|_| ProtocolError::DecryptFailed)?;
        Ok(total)
    }

    /// データグラムから復元します。
    pub fn from_datagram(key: &crypto::Key, data: &[u8]) -> Result<(Self, [u8; 12]), ProtocolError> {
        if data.len() < 12 + 16 {
            return Err(ProtocolError::TooShort);
        }
        let nonce: [u8; 12] = data[..12].try_into().unwrap();
        let ct = &data[12..];
        let pt = crypto::decrypt(key, &nonce, ct).map_err(|_| ProtocolError::DecryptFailed)?;
        let frame = Self::decode_plain(&pt)?;
        Ok((frame, nonce))
    }
}

/// 借用したペイロードを持つフレーム
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameRef<'a> {
    /// 種別
    pub kind: FrameKind,
    /// シーケンス番号
    pub seq: u64,
    /// 送信側の単調時計で打刻した送信時刻。ミリ秒
    pub sent_at_ms: u64,
    /// ペイロード
    pub payload: &'a [u8],
}

impl<'a> FrameRef<'a> {
    /// 平文から借用版を復元します。
    pub fn decode_plain(bytes: &'a [u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < PLAIN_HEADER_LEN {
            return Err(ProtocolError::FrameParse("ヘッダが短すぎます"));
        }
        if bytes[0..4] != MAGIC {
            return Err(ProtocolError::FrameParse("マジックが一致しません"));
        }
        let kind = FrameKind::from_u8(bytes[4])
            .ok_or(ProtocolError::FrameParse("未知の種別です"))?;
        let seq = u64::from_be_bytes(bytes[5..13].try_into().unwrap());
        let sent_at_ms = u64::from_be_bytes(bytes[13..21].try_into().unwrap());
        let len = u16::from_be_bytes(bytes[21..23].try_into().unwrap()) as usize;
        if bytes.len() != PLAIN_HEADER_LEN + len {
            return Err(ProtocolError::FrameParse("ペイロード長が一致しません"));
        }
        Ok(Self {
            kind,
            seq,
            sent_at_ms,
            payload: &bytes[PLAIN_HEADER_LEN..PLAIN_HEADER_LEN + len],
        })
    }

    /// データグラムを scratch 上で復号し、借用版を返します。
    ///
    /// payload は scratch を借用するため、ペイロードのコピーが不要です。
    pub fn from_datagram_into(
        key: &crypto::Key,
        data: &[u8],
        scratch: &'a mut [u8],
    ) -> Result<(Self, [u8; 12]), ProtocolError> {
        if data.len() < 12 + 16 {
            return Err(ProtocolError::TooShort);
        }
        let nonce: [u8; 12] = data[..12].try_into().unwrap();
        let ciphertext = &data[12..];
        if scratch.len() < ciphertext.len() {
            return Err(ProtocolError::FrameTooLarge {
                size: ciphertext.len(),
            });
        }
        scratch[..ciphertext.len()].copy_from_slice(ciphertext);
        let plain_len = crypto::decrypt_in_place(key, &nonce, scratch, ciphertext.len())?;
        let decoded: &'a [u8] = scratch;
        let frame = Self::decode_plain(&decoded[..plain_len])?;
        Ok((frame, nonce))
    }

    /// 所有版へ変換します。アロケータが必要です。
    pub fn to_owned(&self) -> Frame {
        Frame {
            kind: self.kind,
            seq: self.seq,
            sent_at_ms: self.sent_at_ms,
            payload: self.payload.to_vec(),
        }
    }
}

/// 項目が未取得であることを示す百分率の番兵
pub const STATS_UNAVAILABLE_PERCENT: u8 = u8::MAX;

/// 項目が未取得であることを示すバイト数の番兵
pub const STATS_UNAVAILABLE_BYTES: u64 = u64::MAX;

/// 項目が未取得であることを示す時間の番兵
pub const STATS_UNAVAILABLE_MILLIS: f32 = f32::NAN;

/// 項目が未取得であることを示す回数の番兵
pub const STATS_UNAVAILABLE_COUNT: u64 = u64::MAX;

/// 項目が未取得であることを示す状態の番兵
pub const STATS_UNAVAILABLE_STATE: u8 = u8::MAX;

/// 接続中を示す接続状態の値
pub const CONNECTION_ALIVE: u8 = 1;

/// 切断を示す接続状態の値
pub const CONNECTION_DISCONNECTED: u8 = 0;

/// 未接続を示す接続状態の値
pub const CONNECTION_NOT_CONNECTED: u8 = 2;

/// Stats ペイロードの固定長
pub const STATS_PAYLOAD_LEN: usize = 1 + 8 + 1 + 1 + 8 + 1 + 4 + 4 + 8 + 1 + 1 + 1 + 1;

/// Converter が報告する資源情報
#[derive(Debug, Clone, Copy)]
pub struct StatsPayload {
    /// CPU 利用率。百分率。
    ///
    /// 番兵は未取得を表す u8::MAX です。
    pub cpu_percent: u8,
    /// 使用中のメモリ。バイト。
    ///
    /// 番兵は未取得を表す u64::MAX です。
    pub memory_bytes: u64,
    /// メモリの使用率。百分率。
    ///
    /// 番兵は未取得を表す u8::MAX です。
    pub memory_percent: u8,
    /// GPU 利用率。百分率。
    ///
    /// 番兵は未取得を表す u8::MAX です。
    pub gpu_percent: u8,
    /// 使用中の GPU メモリ。バイト。
    ///
    /// 番兵は未取得を表す u64::MAX です。
    pub gpu_memory_bytes: u64,
    /// GPU メモリの使用率。百分率。
    ///
    /// 番兵は未取得を表す u8::MAX です。
    pub vram_percent: u8,
    /// vcclient が報告した直近の処理時間。ミリ秒。
    ///
    /// 番兵は未取得を表す f32::NAN です。
    pub vcclient_processing_ms: f32,
    /// vcclient の起動からストリーム開始までの概算。ミリ秒。
    ///
    /// 番兵は未取得を表す f32::NAN です。
    pub vcclient_model_load_ms: f32,
    /// 入力プロセスが vcclient へ PCM を渡せなかった回数
    ///
    /// 番兵は未取得を表す u64::MAX です。
    pub input_send_failed: u64,
    /// 入力プロセスが Bye を送ったかどうか
    ///
    /// 0 は未送信、1 は送信済みを表します。番兵は未取得を表す u8::MAX です。
    pub input_bye_sent: u8,
    /// 出力プロセスが Bye を送ったかどうか
    ///
    /// 0 は未送信、1 は送信済みを表します。番兵は未取得を表す u8::MAX です。
    pub output_bye_sent: u8,
    /// 入力プロセス自身が持つ接続状態
    ///
    /// 1 は接続中、0 は切断、2 は未接続を表します。番兵は未取得を表す u8::MAX です。
    pub input_connection_alive: u8,
    /// 出力プロセス自身が持つ接続状態
    ///
    /// 1 は接続中、0 は切断、2 は未接続を表します。番兵は未取得を表す u8::MAX です。
    pub output_connection_alive: u8,
}

impl PartialEq for StatsPayload {
    fn eq(&self, other: &Self) -> bool {
        self.cpu_percent == other.cpu_percent
            && self.memory_bytes == other.memory_bytes
            && self.memory_percent == other.memory_percent
            && self.gpu_percent == other.gpu_percent
            && self.gpu_memory_bytes == other.gpu_memory_bytes
            && self.vram_percent == other.vram_percent
            && self.vcclient_processing_ms.to_bits() == other.vcclient_processing_ms.to_bits()
            && self.vcclient_model_load_ms.to_bits() == other.vcclient_model_load_ms.to_bits()
            && self.input_send_failed == other.input_send_failed
            && self.input_bye_sent == other.input_bye_sent
            && self.output_bye_sent == other.output_bye_sent
            && self.input_connection_alive == other.input_connection_alive
            && self.output_connection_alive == other.output_connection_alive
    }
}

impl Eq for StatsPayload {}

impl StatsPayload {
    /// すべての項目が未取得の資源情報を作成します。
    pub fn unavailable() -> Self {
        Self {
            cpu_percent: STATS_UNAVAILABLE_PERCENT,
            memory_bytes: STATS_UNAVAILABLE_BYTES,
            memory_percent: STATS_UNAVAILABLE_PERCENT,
            gpu_percent: STATS_UNAVAILABLE_PERCENT,
            gpu_memory_bytes: STATS_UNAVAILABLE_BYTES,
            vram_percent: STATS_UNAVAILABLE_PERCENT,
            vcclient_processing_ms: STATS_UNAVAILABLE_MILLIS,
            vcclient_model_load_ms: STATS_UNAVAILABLE_MILLIS,
            input_send_failed: STATS_UNAVAILABLE_COUNT,
            input_bye_sent: STATS_UNAVAILABLE_STATE,
            output_bye_sent: STATS_UNAVAILABLE_STATE,
            input_connection_alive: STATS_UNAVAILABLE_STATE,
            output_connection_alive: STATS_UNAVAILABLE_STATE,
        }
    }

    /// vcclient の処理時間だけを設定した資源情報を作成します。
    pub fn vcclient_only(processing_ms: f32, model_load_ms: f32) -> Self {
        Self {
            vcclient_processing_ms: processing_ms,
            vcclient_model_load_ms: model_load_ms,
            ..Self::unavailable()
        }
    }

    /// 固定長のバイナリへ直列化します。
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATS_PAYLOAD_LEN);
        out.push(self.cpu_percent);
        out.extend_from_slice(&self.memory_bytes.to_be_bytes());
        out.push(self.memory_percent);
        out.push(self.gpu_percent);
        out.extend_from_slice(&self.gpu_memory_bytes.to_be_bytes());
        out.push(self.vram_percent);
        out.extend_from_slice(&self.vcclient_processing_ms.to_bits().to_be_bytes());
        out.extend_from_slice(&self.vcclient_model_load_ms.to_bits().to_be_bytes());
        out.extend_from_slice(&self.input_send_failed.to_be_bytes());
        out.push(self.input_bye_sent);
        out.push(self.output_bye_sent);
        out.push(self.input_connection_alive);
        out.push(self.output_connection_alive);
        out
    }

    /// 固定長のバイナリから復元します。
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != STATS_PAYLOAD_LEN {
            return Err(ProtocolError::FrameParse(
                "Stats のペイロード長が一致しません",
            ));
        }
        Ok(Self {
            cpu_percent: bytes[0],
            memory_bytes: u64::from_be_bytes(bytes[1..9].try_into().unwrap()),
            memory_percent: bytes[9],
            gpu_percent: bytes[10],
            gpu_memory_bytes: u64::from_be_bytes(bytes[11..19].try_into().unwrap()),
            vram_percent: bytes[19],
            vcclient_processing_ms: f32::from_bits(u32::from_be_bytes(
                bytes[20..24].try_into().unwrap(),
            )),
            vcclient_model_load_ms: f32::from_bits(u32::from_be_bytes(
                bytes[24..28].try_into().unwrap(),
            )),
            input_send_failed: u64::from_be_bytes(bytes[28..36].try_into().unwrap()),
            input_bye_sent: bytes[36],
            output_bye_sent: bytes[37],
            input_connection_alive: bytes[38],
            output_connection_alive: bytes[39],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 送信時刻を含むフレームが往復することを確認します。
    #[test]
    fn frame_roundtrip_keeps_sent_at_ms() {
        let frame = Frame {
            kind: FrameKind::Rvc,
            seq: 42,
            sent_at_ms: 1_700_000_000_123,
            payload: b"pcm".to_vec(),
        };
        let encoded = frame.encode_plain().unwrap();
        assert_eq!(encoded.len(), PLAIN_HEADER_LEN + 3);
        assert_eq!(Frame::decode_plain(&encoded).unwrap(), frame);
    }

    /// 平文のバイト列が変わらないことを確認します。
    #[test]
    fn encode_plain_uses_stable_byte_layout() {
        let frame = Frame {
            kind: FrameKind::Ping,
            seq: 1,
            sent_at_ms: 2,
            payload: b"hi".to_vec(),
        };
        let expected = vec![
            0x56, 0x4D, 0x55, 0x58, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 2,
            0x68, 0x69,
        ];
        assert_eq!(frame.encode_plain().unwrap(), expected);
    }

    /// 固定バッファへ書いた平文が可変長版と一致することを確認します。
    #[test]
    fn encode_plain_into_matches_encode_plain() {
        let frame = Frame {
            kind: FrameKind::Mic,
            seq: 9,
            sent_at_ms: 12_345,
            payload: b"pcm".to_vec(),
        };
        let expected = frame.encode_plain().unwrap();
        let mut buf = vec![0u8; expected.len() + 8];
        let written = frame.encode_plain_into(&mut buf).unwrap();
        assert_eq!(written, expected.len());
        assert_eq!(&buf[..written], expected.as_slice());
        assert!(buf[written..].iter().all(|&byte| byte == 0));
    }

    /// 固定バッファへ書いたデータグラムが往復することを確認します。
    #[test]
    fn encode_datagram_into_matches_to_datagram() {
        let key = crypto::Key::from_bytes([7u8; 32]);
        let nonce = [3u8; 12];
        let frame = Frame {
            kind: FrameKind::Rvc,
            seq: 11,
            sent_at_ms: 500,
            payload: b"converted".to_vec(),
        };
        let expected = frame.to_datagram(&key, &nonce).unwrap();
        let mut buf = vec![0u8; expected.len() + 8];
        let written = frame.encode_datagram_into(&key, &nonce, &mut buf).unwrap();
        assert_eq!(written, expected.len());
        assert_eq!(&buf[..written], expected.as_slice());

        let (decoded, parsed_nonce) = Frame::from_datagram(&key, &buf[..written]).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(parsed_nonce, nonce);
    }

    /// 固定バッファが不足したときにエラーになることを確認します。
    #[test]
    fn encode_datagram_into_rejects_small_buffer() {
        let key = crypto::Key::from_bytes([7u8; 32]);
        let nonce = [3u8; 12];
        let frame = Frame {
            kind: FrameKind::Ping,
            seq: 1,
            sent_at_ms: 2,
            payload: b"hi".to_vec(),
        };
        let needed = frame.to_datagram(&key, &nonce).unwrap().len();
        let mut buf = vec![0u8; needed - 1];
        assert!(matches!(
            frame.encode_datagram_into(&key, &nonce, &mut buf),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
    }

    /// 借用版が平文のペイロードを借りることを確認します。
    #[test]
    fn frame_ref_decode_plain_borrows_payload() {
        let frame = Frame {
            kind: FrameKind::Mic,
            seq: 21,
            sent_at_ms: 700,
            payload: b"sample".to_vec(),
        };
        let plain = frame.encode_plain().unwrap();
        let borrowed = FrameRef::decode_plain(&plain).unwrap();
        assert_eq!(borrowed.kind, frame.kind);
        assert_eq!(borrowed.seq, frame.seq);
        assert_eq!(borrowed.sent_at_ms, frame.sent_at_ms);
        assert_eq!(borrowed.payload, frame.payload.as_slice());
    }

    /// 借用版の復号が所有版と一致することを確認します。
    #[test]
    fn frame_ref_from_datagram_into_matches_from_datagram() {
        let key = crypto::Key::from_bytes([7u8; 32]);
        let nonce = [5u8; 12];
        let frame = Frame {
            kind: FrameKind::Rvc,
            seq: 22,
            sent_at_ms: 701,
            payload: b"converted".to_vec(),
        };
        let datagram = frame.to_datagram(&key, &nonce).unwrap();
        let mut scratch = [0u8; MAX_DATAGRAM];
        let (borrowed, parsed_nonce) =
            FrameRef::from_datagram_into(&key, &datagram, &mut scratch).unwrap();
        assert_eq!(parsed_nonce, nonce);
        assert_eq!(borrowed.kind, frame.kind);
        assert_eq!(borrowed.payload, frame.payload.as_slice());
        assert_eq!(borrowed.to_owned(), frame);
    }

    /// 改ざんされたデータグラムが拒否されることを確認します。
    #[test]
    fn frame_ref_rejects_tampered_datagram() {
        let key = crypto::Key::from_bytes([7u8; 32]);
        let nonce = [5u8; 12];
        let frame = Frame {
            kind: FrameKind::Ping,
            seq: 23,
            sent_at_ms: 702,
            payload: b"hi".to_vec(),
        };
        let mut datagram = frame.to_datagram(&key, &nonce).unwrap();
        let last = datagram.len() - 1;
        datagram[last] ^= 0xFF;
        let mut scratch = [0u8; MAX_DATAGRAM];
        assert!(matches!(
            FrameRef::from_datagram_into(&key, &datagram, &mut scratch),
            Err(ProtocolError::DecryptFailed)
        ));
    }

    /// 作業領域が不足したときにエラーになることを確認します。
    #[test]
    fn frame_ref_rejects_small_scratch() {
        let key = crypto::Key::from_bytes([7u8; 32]);
        let nonce = [5u8; 12];
        let frame = Frame {
            kind: FrameKind::Ping,
            seq: 24,
            sent_at_ms: 703,
            payload: b"hi".to_vec(),
        };
        let datagram = frame.to_datagram(&key, &nonce).unwrap();
        let mut scratch = [0u8; 4];
        assert!(matches!(
            FrameRef::from_datagram_into(&key, &datagram, &mut scratch),
            Err(ProtocolError::FrameTooLarge { .. })
        ));
    }

    /// ヘッダを拡張した後も不正な長さが弾かれることを確認します。
    #[test]
    fn decode_plain_rejects_wrong_length() {
        let frame = Frame {
            kind: FrameKind::Ping,
            seq: 1,
            sent_at_ms: 10,
            payload: b"ping".to_vec(),
        };
        let mut encoded = frame.encode_plain().unwrap();
        encoded.push(0);
        assert!(Frame::decode_plain(&encoded).is_err());

        let truncated = &encoded[..PLAIN_HEADER_LEN - 1];
        assert!(Frame::decode_plain(truncated).is_err());
    }

    /// Pong が Ping の送信時刻をそのまま保持することを確認します。
    #[test]
    fn pong_keeps_ping_sent_at_ms() {
        let ping = Frame {
            kind: FrameKind::Ping,
            seq: 7,
            sent_at_ms: 12_345,
            payload: Vec::new(),
        };
        let pong = Frame {
            kind: FrameKind::Pong,
            seq: 8,
            sent_at_ms: ping.sent_at_ms,
            payload: Vec::new(),
        };
        let decoded = Frame::decode_plain(&pong.encode_plain().unwrap()).unwrap();
        assert_eq!(decoded.sent_at_ms, ping.sent_at_ms);
        assert_eq!(decoded.kind, FrameKind::Pong);
    }

    /// Stats のペイロードが往復し、番兵が保たれることを確認します。
    #[test]
    fn stats_payload_roundtrip_preserves_sentinels() {
        let all = StatsPayload {
            cpu_percent: 37,
            memory_bytes: 1_234_567_890,
            memory_percent: 64,
            gpu_percent: 88,
            gpu_memory_bytes: 512 * 1024 * 1024,
            vram_percent: 72,
            vcclient_processing_ms: 12.5,
            vcclient_model_load_ms: 3_000.0,
            input_send_failed: 7,
            input_bye_sent: 1,
            output_bye_sent: 0,
            input_connection_alive: 1,
            output_connection_alive: 2,
        };
        assert_eq!(StatsPayload::decode(&all.encode()).unwrap(), all);

        let unavailable = StatsPayload::unavailable();
        let encoded = unavailable.encode();
        assert_eq!(encoded.len(), STATS_PAYLOAD_LEN);
        assert_eq!(StatsPayload::decode(&encoded).unwrap(), unavailable);
        assert_eq!(unavailable.cpu_percent, u8::MAX);
        assert_eq!(unavailable.memory_bytes, u64::MAX);
        assert_eq!(unavailable.memory_percent, u8::MAX);
        assert_eq!(unavailable.gpu_percent, u8::MAX);
        assert_eq!(unavailable.gpu_memory_bytes, u64::MAX);
        assert_eq!(unavailable.vram_percent, u8::MAX);
        assert!(unavailable.vcclient_processing_ms.is_nan());
        assert!(unavailable.vcclient_model_load_ms.is_nan());
        assert_eq!(unavailable.input_send_failed, u64::MAX);
        assert_eq!(unavailable.input_bye_sent, u8::MAX);
        assert_eq!(unavailable.output_bye_sent, u8::MAX);
        assert_eq!(unavailable.input_connection_alive, u8::MAX);
        assert_eq!(unavailable.output_connection_alive, u8::MAX);
    }

    /// メモリと VRAM の使用率が往復することを確認します。
    #[test]
    fn stats_payload_roundtrip_keeps_usage_percents() {
        let stats = StatsPayload {
            memory_bytes: 3_000,
            memory_percent: 30,
            gpu_memory_bytes: 4_000,
            vram_percent: 50,
            ..StatsPayload::unavailable()
        };
        let decoded = StatsPayload::decode(&stats.encode()).expect("復元できます");
        assert_eq!(decoded.memory_percent, 30);
        assert_eq!(decoded.vram_percent, 50);
        assert_eq!(decoded, stats);
    }

    /// 追加したプロセスの状態が往復することを確認します。
    #[test]
    fn stats_payload_roundtrip_keeps_process_fields() {
        let stats = StatsPayload {
            input_send_failed: 9,
            input_bye_sent: 1,
            output_bye_sent: 1,
            input_connection_alive: 0,
            output_connection_alive: 2,
            ..StatsPayload::unavailable()
        };
        let decoded = StatsPayload::decode(&stats.encode()).unwrap();
        assert_eq!(decoded, stats);
        assert_eq!(decoded.input_send_failed, 9);
        assert_eq!(decoded.input_connection_alive, 0);
        assert_eq!(decoded.output_connection_alive, 2);
    }

    /// Stats のペイロードが最大データグラムに収まることを確認します。
    #[test]
    fn stats_payload_fits_in_max_datagram() {
        let frame = Frame {
            kind: FrameKind::Stats,
            seq: 1,
            sent_at_ms: 0,
            payload: StatsPayload::unavailable().encode(),
        };
        let key = crypto::Key::from_bytes([9u8; 32]);
        let datagram = frame
            .to_datagram(&key, &[0u8; 12])
            .expect("データグラムに変換できます");
        assert_eq!(
            datagram.len(),
            12 + PLAIN_HEADER_LEN + STATS_PAYLOAD_LEN + 16
        );
        assert!(datagram.len() <= MAX_DATAGRAM);
    }

    /// 時間の番兵を含む Stats がビット列ごと往復することを確認します。
    #[test]
    fn stats_payload_roundtrip_keeps_nan_bits() {
        let stats = StatsPayload::vcclient_only(STATS_UNAVAILABLE_MILLIS, 250.0);
        let decoded = StatsPayload::decode(&stats.encode()).unwrap();
        assert_eq!(decoded.vcclient_processing_ms.to_bits(), f32::NAN.to_bits());
        assert_eq!(decoded.vcclient_model_load_ms, 250.0);
        assert_eq!(decoded, stats);
    }

    /// Stats のペイロード長が違うと復元に失敗することを確認します。
    #[test]
    fn stats_payload_rejects_wrong_length() {
        let mut encoded = StatsPayload::unavailable().encode();
        encoded.pop();
        assert!(StatsPayload::decode(&encoded).is_err());
    }

    /// 追加した種別がバイト値から復元されることを確認します。
    #[test]
    fn new_frame_kinds_are_decoded() {
        assert_eq!(FrameKind::from_u8(5), Some(FrameKind::Pong));
        assert_eq!(FrameKind::from_u8(6), Some(FrameKind::Stats));
        assert_eq!(FrameKind::from_u8(7), None);
    }

    /// ペイロードが u16 の範囲を超えると平文へ変換できないことを確認します。
    #[test]
    fn encode_plain_rejects_oversized_payload() {
        let frame = Frame {
            kind: FrameKind::Mic,
            seq: 1,
            sent_at_ms: 0,
            payload: vec![0; u16::MAX as usize + 1],
        };
        assert!(frame.encode_plain().is_err());
    }

    /// 終了理由が理由コードとして往復することを確認します。
    #[test]
    fn close_reason_roundtrip() {
        for reason in [
            CloseReason::Eof,
            CloseReason::SendTimeout,
            CloseReason::ReadError,
            CloseReason::Shutdown,
            CloseReason::Unknown,
        ] {
            assert_eq!(CloseReason::from_byte(reason.to_byte()), reason);
            assert_eq!(CloseReason::from_payload(&reason.to_payload()), reason);
        }
    }

    /// 理由のない Bye と未知の理由コードが Unknown になることを確認します。
    #[test]
    fn empty_bye_payload_is_unknown() {
        assert_eq!(CloseReason::from_payload(&[]), CloseReason::Unknown);
        assert_eq!(CloseReason::from_payload(&[99]), CloseReason::Unknown);
    }

    /// プロトコルバージョンが3であることを確認します。
    #[test]
    fn protocol_version_is_three() {
        assert_eq!(PROTOCOL_VERSION, 3);
    }
}
