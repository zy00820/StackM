//! 认证与加密：AuthKey KDF、HMAC 校验、AES-128-CCM 与 AES-128-CTR。
//!
//! 与小米 V2 协议保持一致（参考 Gadgetbridge XiaomiAuthService 与 AstroBox 实现）：
//! - `hmac_key = HMAC-SHA256(phone_nonce || watch_nonce, authkey)`
//! - `okm = HMAC-SHA256(hmac_key, prev || "miwear-auth" || counter)` 迭代 3 轮取 64 字节
//! - `rx_key = okm[0..16]`，`tx_key = okm[16..32]`，`rx_nonce = okm[32..36]`，`tx_nonce = okm[36..40]`
//! - 手环证明：`HMAC-SHA256(rx_key, watch_nonce || phone_nonce)`
//! - 手机证明：`HMAC-SHA256(tx_key, phone_nonce || watch_nonce)`
//! - 认证阶段的 `CompanionDevice` 用 AES-128-CCM（tag 4 字节、nonce 12 字节）加密
//! - 认证后的 V2 数据用 AES-128-CTR，IV 直接等于对应方向的密钥（设备协议如此）

use std::fmt;

use aes::cipher::{KeyIvInit, StreamCipher};
use aes::Aes128;
use anyhow::{bail, Result};
use ccm::aead::{Aead, Key, KeyInit, Nonce, Payload};
use ccm::consts::{U12, U4};
use ccm::Ccm;
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Aes128Ccm = Ccm<Aes128, U4, U12>;
type Aes128Ctr = Ctr128BE<Aes128>;
type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// 手环 -> 手机
    pub rx_key: [u8; 16],
    /// 手机 -> 手环
    pub tx_key: [u8; 16],
    pub rx_nonce: [u8; 4],
    pub tx_nonce: [u8; 4],
}

impl fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKeys")
            .field("rx_key", &"<redacted>")
            .field("tx_key", &"<redacted>")
            .field("rx_nonce", &hex::encode(self.rx_nonce))
            .field("tx_nonce", &hex::encode(self.tx_nonce))
            .finish()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

pub fn derive_session_keys(
    authkey: &[u8; 16],
    phone_nonce: &[u8; 16],
    watch_nonce: &[u8; 16],
) -> SessionKeys {
    let mut init_key = [0u8; 32];
    init_key[..16].copy_from_slice(phone_nonce);
    init_key[16..].copy_from_slice(watch_nonce);

    let hmac_key = hmac_sha256(&init_key, authkey);
    let tag = b"miwear-auth";
    let mut okm = [0u8; 64];
    let mut offset = 0usize;
    let mut prev: Vec<u8> = Vec::new();
    for counter in 1u8..=3 {
        let mut msg = Vec::with_capacity(prev.len() + tag.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(tag);
        msg.push(counter);
        let block = hmac_sha256(&hmac_key, &msg);
        let take = (64 - offset).min(32);
        okm[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
        prev = block.to_vec();
    }

    let mut keys = SessionKeys {
        rx_key: [0; 16],
        tx_key: [0; 16],
        rx_nonce: [0; 4],
        tx_nonce: [0; 4],
    };
    keys.rx_key.copy_from_slice(&okm[0..16]);
    keys.tx_key.copy_from_slice(&okm[16..32]);
    keys.rx_nonce.copy_from_slice(&okm[32..36]);
    keys.tx_nonce.copy_from_slice(&okm[36..40]);
    keys
}

/// 手环对手机的证明：HMAC-SHA256(rx_key, watch_nonce || phone_nonce)。
pub fn device_hmac(
    rx_key: &[u8; 16],
    watch_nonce: &[u8; 16],
    phone_nonce: &[u8; 16],
) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[..16].copy_from_slice(watch_nonce);
    msg[16..].copy_from_slice(phone_nonce);
    hmac_sha256(rx_key, &msg)
}

/// 手机对手环的证明：HMAC-SHA256(tx_key, phone_nonce || watch_nonce)。
pub fn phone_hmac(tx_key: &[u8; 16], phone_nonce: &[u8; 16], watch_nonce: &[u8; 16]) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[..16].copy_from_slice(phone_nonce);
    msg[16..].copy_from_slice(watch_nonce);
    hmac_sha256(tx_key, &msg)
}

/// 认证阶段 CompanionDevice 的 CCM nonce：tx_nonce(4) || 0u32 LE || 0u32 LE。
pub fn auth_ccm_nonce(tx_nonce: &[u8; 4]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(tx_nonce);
    nonce
}

pub fn aes128_ccm_encrypt(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut key_buf = Key::<Aes128Ccm>::default();
    key_buf.copy_from_slice(key);
    let cipher = Aes128Ccm::new(&key_buf);
    let mut nonce_buf = Nonce::<Aes128Ccm>::default();
    nonce_buf.copy_from_slice(nonce);
    cipher
        .encrypt(
            &nonce_buf,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("AES-CCM encryption failed")
}

pub fn aes128_ccm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>> {
    let mut key_buf = Key::<Aes128Ccm>::default();
    key_buf.copy_from_slice(key);
    let cipher = Aes128Ccm::new(&key_buf);
    let mut nonce_buf = Nonce::<Aes128Ccm>::default();
    nonce_buf.copy_from_slice(nonce);
    cipher
        .decrypt(
            &nonce_buf,
            Payload {
                msg: ciphertext_and_tag,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-CCM 解密或 tag 校验失败"))
}

pub fn aes128_ctr_crypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut buf = data.to_vec();
    let mut cipher = Aes128Ctr::new(key.into(), iv.into());
    cipher.apply_keystream(&mut buf);
    buf
}

/// 认证后的 V2 数据加解密：AES-128-CTR，IV 等于方向密钥本身。
pub fn session_encrypt(keys: &SessionKeys, plaintext: &[u8]) -> Vec<u8> {
    aes128_ctr_crypt(&keys.tx_key, &keys.tx_key, plaintext)
}

pub fn session_decrypt(keys: &SessionKeys, ciphertext: &[u8]) -> Vec<u8> {
    aes128_ctr_crypt(&keys.rx_key, &keys.rx_key, ciphertext)
}

/// 解析 32 位十六进制 AuthKey（允许 0x 前缀）。
pub fn parse_authkey(input: &str) -> Result<[u8; 16]> {
    let trimmed = input.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 32 {
        bail!(
            "AuthKey 必须是 32 位十六进制（16 字节），当前长度为 {}",
            hex_part.len()
        );
    }
    let bytes = hex::decode(hex_part).map_err(|e| anyhow::anyhow!("AuthKey 不是合法十六进制: {e}"))?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&bytes);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ([u8; 16], [u8; 16], [u8; 16]) {
        let mut authkey = [0u8; 16];
        let mut phone = [0u8; 16];
        let mut watch = [0u8; 16];
        for i in 0..16 {
            authkey[i] = i as u8;
            phone[i] = (i + 16) as u8;
            watch[i] = (i + 32) as u8;
        }
        (authkey, phone, watch)
    }

    #[test]
    fn kdf_matches_independent_vector() {
        let (authkey, phone, watch) = sample();
        let keys = derive_session_keys(&authkey, &phone, &watch);
        assert_eq!(hex::encode(keys.rx_key), "d738074e6570abb50d001db70f497a37");
        assert_eq!(hex::encode(keys.tx_key), "923e295e02aecb7619a8e1b9f574c988");
        assert_eq!(hex::encode(keys.rx_nonce), "8676d225");
        assert_eq!(hex::encode(keys.tx_nonce), "23869a15");
        assert_eq!(
            hex::encode(device_hmac(&keys.rx_key, &watch, &phone)),
            "17aa8eecac21d9d71cba6ea653d126d77abc2f4d0357f1cce01d433d40e42235"
        );
        assert_eq!(
            hex::encode(phone_hmac(&keys.tx_key, &phone, &watch)),
            "7e6e4d786282c1af4441b2ed315da93c8ae2c820a72df584d62315d73913a9dc"
        );
    }

    #[test]
    fn ccm_roundtrip_and_tamper_detection() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let plain = b"stackm companion device";
        let ct = aes128_ccm_encrypt(&key, &nonce, b"aad", plain);
        assert_eq!(ct.len(), plain.len() + 4);
        let pt = aes128_ccm_decrypt(&key, &nonce, b"aad", &ct).unwrap();
        assert_eq!(pt, plain);

        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(aes128_ccm_decrypt(&key, &nonce, b"aad", &bad).is_err());
    }

    #[test]
    fn ctr_roundtrip_with_key_as_iv() {
        let key = [0x5au8; 16];
        let data = b"hello miwear protobuf payload";
        let enc = aes128_ctr_crypt(&key, &key, data);
        assert_ne!(enc, data);
        let dec = aes128_ctr_crypt(&key, &key, &enc);
        assert_eq!(dec, data);
    }

    #[test]
    fn parse_authkey_accepts_prefix() {
        let raw = "000102030405060708090a0b0c0d0e0f";
        let a = parse_authkey(raw).unwrap();
        let b = parse_authkey(&format!("0x{raw}")).unwrap();
        assert_eq!(a, b);
        assert!(parse_authkey("abcd").is_err());
    }
}
