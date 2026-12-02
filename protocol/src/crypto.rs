use alloc::vec::Vec;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::aead::{Aead, AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};

use crate::error::ProtocolError;

/// 共有鍵
#[derive(Clone)]
pub struct Key {
    bytes: [u8; 32],
}

impl Key {
    /// バイト列から鍵を生成します。
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// 任意長のバイト列から鍵を生成します。
    ///
    /// 32 バイトの場合はそのまま使い、16 または 24 バイトの場合は末尾を 0 で埋めます。
    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        if slice.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(slice);
            Ok(Self { bytes })
        } else if slice.len() == 16 || slice.len() == 24 {
            let mut bytes = [0u8; 32];
            bytes[..slice.len()].copy_from_slice(slice);
            Ok(Self { bytes })
        } else {
            Err(ProtocolError::FrameParse("鍵の長さが不正です"))
        }
    }

    /// 鍵のバイト列を返します。
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl core::fmt::Debug for Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Key(***)")
    }
}

/// 平文を暗号化し、ciphertext と認証タグを連結して返します。
pub fn encrypt(
    key: &Key,
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::try_from(nonce.as_slice()).unwrap();
    cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| ProtocolError::Encrypt)
}

/// ciphertext と認証タグを復号し、平文を返します。
pub fn decrypt(
    key: &Key,
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::try_from(nonce.as_slice()).unwrap();
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| ProtocolError::Decrypt)
}

/// buf の先頭の平文をそのまま暗号化し、暗号文と認証タグの全長を返します。
///
/// buf には平文の長さに認証タグ16バイトを足した領域が必要です。
pub fn encrypt_in_place(
    key: &Key,
    nonce: &[u8; 12],
    buf: &mut [u8],
    plaintext_len: usize,
) -> Result<usize, ProtocolError> {
    let total = plaintext_len + 16;
    if buf.len() < total {
        return Err(ProtocolError::FrameTooLarge { size: total });
    }
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::try_from(nonce.as_slice()).unwrap();
    let tag = cipher
        .encrypt_inout_detached(&nonce, &[], InOutBuf::from(&mut buf[..plaintext_len]))
        .map_err(|_| ProtocolError::Encrypt)?;
    buf[plaintext_len..total].copy_from_slice(tag.as_slice());
    Ok(total)
}

/// buf の先頭の暗号文をそのまま復号し、平文の長さを返します。
///
/// buf には暗号文と認証タグが格納されている必要があります。
pub fn decrypt_in_place(
    key: &Key,
    nonce: &[u8; 12],
    buf: &mut [u8],
    ciphertext_len: usize,
) -> Result<usize, ProtocolError> {
    let plaintext_len = ciphertext_len
        .checked_sub(16)
        .ok_or(ProtocolError::TooShort)?;
    if buf.len() < ciphertext_len {
        return Err(ProtocolError::FrameTooLarge {
            size: ciphertext_len,
        });
    }

    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(&buf[plaintext_len..ciphertext_len]);
    let tag = chacha20poly1305::Tag::try_from(tag_bytes.as_slice()).unwrap();

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::try_from(nonce.as_slice()).unwrap();
    cipher
        .decrypt_inout_detached(&nonce, &[], InOutBuf::from(&mut buf[..plaintext_len]), &tag)
        .map_err(|_| ProtocolError::DecryptFailed)?;
    Ok(plaintext_len)
}
