//! Only auth.bindTempAuthKey uses an MTProto 1.0 plaintext inside a v2 request.
use grammers_crypto::{AuthKey, aes};
use grammers_tl_types::{self as tl, Serializable};
use sha1::{Digest, Sha1};

/// The exact outer message ID and its single-use matching binding request.
/// Do not wrap the inner request in initConnection, or replay a stale pair.
pub struct Binding {
    pub msg_id: i64,
    pub request: tl::functions::auth::BindTempAuthKey,
}

fn binding_ige(key: &AuthKey, msg: &[u8]) -> ([u8; 32], [u8; 32]) {
    let k = key.to_bytes();
    let a = Sha1::new()
        .chain_update(msg)
        .chain_update(&k[..32])
        .finalize();
    let b = Sha1::new()
        .chain_update(&k[32..48])
        .chain_update(msg)
        .chain_update(&k[48..64])
        .finalize();
    let c = Sha1::new()
        .chain_update(&k[64..96])
        .chain_update(msg)
        .finalize();
    let d = Sha1::new()
        .chain_update(msg)
        .chain_update(&k[96..128])
        .finalize();
    let mut key = [0; 32];
    key[..8].copy_from_slice(&a[..8]);
    key[8..20].copy_from_slice(&b[8..]);
    key[20..].copy_from_slice(&c[4..16]);
    let mut iv = [0; 32];
    iv[..12].copy_from_slice(&a[8..]);
    iv[12..20].copy_from_slice(&b[..8]);
    iv[20..24].copy_from_slice(&c[16..]);
    iv[24..].copy_from_slice(&d[..8]);
    (key, iv)
}

#[derive(Debug, PartialEq)]
pub enum BindingError {
    Parameters,
    Entropy,
}

/// Build a new binding after allocating an ID on the temporary session.
pub fn prepare(
    permanent: &AuthKey,
    temporary: &AuthKey,
    session_id: i64,
    msg_id: i64,
    expires_at: i32,
) -> Result<Binding, BindingError> {
    if session_id == 0
        || msg_id <= 0
        || msg_id & 3 != 0
        || expires_at <= 0
        || permanent.key_id() == temporary.key_id()
    {
        return Err(BindingError::Parameters);
    }
    let mut random = [0; 40];
    getrandom::fill(&mut random).map_err(|_| BindingError::Entropy)?;
    let nonce = i64::from_le_bytes(random[..8].try_into().unwrap());
    let perm_auth_key_id = i64::from_le_bytes(permanent.key_id());
    let data = tl::enums::BindAuthKeyInner::Inner(tl::types::BindAuthKeyInner {
        nonce,
        perm_auth_key_id,
        temp_auth_key_id: i64::from_le_bytes(temporary.key_id()),
        temp_session_id: session_id,
        expires_at,
    })
    .to_bytes();
    let mut buf = Vec::with_capacity(24 + 32 + data.len() + 16);
    buf.extend_from_slice(&permanent.key_id());
    buf.extend_from_slice(&[0; 16]);
    buf.extend_from_slice(&random[8..24]);
    buf.extend_from_slice(&msg_id.to_le_bytes());
    buf.extend_from_slice(&0i32.to_le_bytes());
    buf.extend_from_slice(&(data.len() as i32).to_le_bytes());
    buf.extend_from_slice(&data);
    let digest = Sha1::digest(&buf[24..]);
    buf[8..24].copy_from_slice(&digest[4..]);
    let (key, iv) = binding_ige(permanent, &digest[4..]);
    let padding = (16 - (buf.len() - 24) % 16) % 16;
    buf.extend_from_slice(&random[24..24 + padding]);
    aes::ige_encrypt(&mut buf[24..], &key, &iv);
    Ok(Binding {
        msg_id,
        request: tl::functions::auth::BindTempAuthKey {
            perm_auth_key_id,
            nonce,
            expires_at,
            encrypted_message: buf,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use grammers_tl_types::Deserializable;
    #[test]
    fn outer_and_inner_identifiers_are_the_same() {
        let perm = AuthKey::from_bytes([1; 256]);
        let temp = AuthKey::from_bytes([2; 256]);
        for (s, id, expiry) in [(0, 4, 1), (1, 0, 1), (1, 5, 1), (1, 4, 0)] {
            assert_eq!(
                prepare(&perm, &temp, s, id, expiry).err(),
                Some(BindingError::Parameters)
            );
        }
        assert!(prepare(&perm, &perm, 1, 4, 1).is_err());
        let bound = prepare(&perm, &temp, 98765, 123456, 1900000000).unwrap();
        let repeated = prepare(&perm, &temp, 98765, 123460, 1900000000).unwrap();
        assert_ne!(repeated.request.nonce, bound.request.nonce);
        let mut bytes = bound.request.encrypted_message;
        assert_eq!(bytes[..8], perm.key_id());
        let (k, iv) = binding_ige(&perm, &bytes[8..24]);
        aes::ige_decrypt(&mut bytes[24..], &k, &iv);
        assert_eq!(&bytes[40..48], &bound.msg_id.to_le_bytes());
        assert_eq!(bytes[48..52], [0; 4]);
        let len = u32::from_le_bytes(bytes[52..56].try_into().unwrap()) as usize;
        assert_eq!(bytes[8..24], Sha1::digest(&bytes[24..56 + len])[4..]);
        let tl::enums::BindAuthKeyInner::Inner(inner) =
            tl::enums::BindAuthKeyInner::from_bytes(&bytes[56..56 + len]).unwrap();
        assert_eq!(inner.temp_session_id, 98765);
        assert_eq!(inner.nonce, bound.request.nonce);
        assert_eq!(inner.perm_auth_key_id, bound.request.perm_auth_key_id);
        assert_eq!(inner.temp_auth_key_id.to_le_bytes(), temp.key_id());
        assert_eq!(inner.expires_at, bound.request.expires_at);
    }
}
