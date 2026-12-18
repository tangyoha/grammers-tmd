//! Minimal, socket-independent framing for a logical MTProto session.
//! Request ownership, service notifications and retry policy stay at the caller.
use grammers_crypto::{AuthKey, decrypt_data_v2, encrypt_data_v2, get_padding_data_v2};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Length,
    Integrity,
    Session,
    Id,
    Sequence,
    Clock,
}

/// A message ID and sequence number allocated together, stable across reconnects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    pub id: i64,
    pub seq: i32,
}

pub struct Message<'a> {
    pub stamp: Stamp,
    pub salt: i64,
    pub body: &'a [u8],
}

pub struct Session {
    id: i64,
    pub salt: i64,
    offset: i32,
    last: i64,
    sequence: i32,
}

fn now() -> std::time::Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

pub fn seconds() -> i64 {
    now().as_secs() as i64
}

impl Session {
    fn fresh_id() -> Result<i64, Fault> {
        for _ in 0..4 {
            let id = getrandom::u64().map_err(|_| Fault::Session)? as i64;
            if id != 0 {
                return Ok(id);
            }
        }
        Err(Fault::Session)
    }
    pub fn new(salt: i64, offset: i32) -> Result<Self, Fault> {
        Ok(Self {
            id: Self::fresh_id()?,
            salt,
            offset,
            last: 0,
            sequence: 0,
        })
    }
    pub fn id(&self) -> i64 {
        self.id
    }
    pub fn offset(&self) -> i32 {
        self.offset
    }
    pub fn reset(&mut self) -> Result<(), Fault> {
        self.id = Self::fresh_id()?;
        self.sequence = 0;
        Ok(())
    }
    /// The caller must establish correlation with a live request first.
    pub fn correct(&mut self, server_id: i64, force: bool) -> Result<(), Fault> {
        if server_id <= 0 || server_id & 1 == 0 {
            return Err(Fault::Id);
        }
        self.offset = i32::try_from((server_id >> 32) - seconds()).map_err(|_| Fault::Clock)?;
        if force {
            self.last = 0;
        }
        Ok(())
    }
    pub fn accepts_time(&self, id: i64) -> bool {
        let delta = (id >> 32) - seconds() - i64::from(self.offset);
        (-300..=60).contains(&delta)
    }
    pub fn next_id(&mut self) -> i64 {
        let elapsed = now();
        let seconds = elapsed.as_secs() as i64 + i64::from(self.offset);
        let fraction = ((i64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000) & !3;
        let current = (seconds << 32) | fraction;
        self.last = current.max(self.last.saturating_add(4));
        self.last
    }
    pub fn allocate(&mut self, content: bool) -> Stamp {
        let seq = self.sequence + i32::from(content);
        if content {
            self.sequence += 2;
        }
        Stamp {
            id: self.next_id(),
            seq,
        }
    }
    pub fn seal(&self, key: &AuthKey, stamp: Stamp, body: &[u8]) -> Result<Vec<u8>, Fault> {
        if stamp.id <= 0 || stamp.id & 3 != 0 {
            return Err(Fault::Id);
        }
        if stamp.seq < 0 {
            return Err(Fault::Sequence);
        }
        if body.is_empty() || body.len() > 16 << 20 || body.len() % 4 != 0 {
            return Err(Fault::Length);
        }
        let mut frame = Vec::with_capacity(24 + 32 + body.len() + 32);
        frame.extend_from_slice(&key.key_id());
        frame.extend_from_slice(&[0; 16]);
        frame.extend_from_slice(&self.salt.to_le_bytes());
        frame.extend_from_slice(&self.id.to_le_bytes());
        frame.extend_from_slice(&stamp.id.to_le_bytes());
        frame.extend_from_slice(&stamp.seq.to_le_bytes());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        let (padding, n) = get_padding_data_v2(frame.len() - 24);
        frame.extend_from_slice(&padding[..n]);
        let msg_key = encrypt_data_v2(&mut frame[24..], key);
        frame[8..24].copy_from_slice(&msg_key);
        Ok(frame)
    }
    pub fn open<'a>(&self, key: &AuthKey, frame: &'a mut [u8]) -> Result<Message<'a>, Fault> {
        if frame.len() < 24 + 48 || frame.len() > 16 << 20 || (frame.len() - 24) % 16 != 0 {
            return Err(Fault::Length);
        }
        let plain = decrypt_data_v2(frame, key).map_err(|_| Fault::Integrity)?;
        self.validate(plain)
    }
    fn validate<'a>(&self, p: &'a [u8]) -> Result<Message<'a>, Fault> {
        if p.len() < 48 {
            return Err(Fault::Length);
        }
        let salt = i64::from_le_bytes(p[..8].try_into().unwrap());
        if p[8..16] != self.id.to_le_bytes() {
            return Err(Fault::Session);
        }
        let id = i64::from_le_bytes(p[16..24].try_into().unwrap());
        if id <= 0 || id & 1 == 0 {
            return Err(Fault::Id);
        }
        let seq = i32::from_le_bytes(p[24..28].try_into().unwrap());
        if seq < 0 {
            return Err(Fault::Sequence);
        }
        let len = u32::from_le_bytes(p[28..32].try_into().unwrap()) as usize;
        if len == 0
            || len % 4 != 0
            || len > p.len() - 32
            || !(12..=1024).contains(&(p.len() - 32 - len))
        {
            return Err(Fault::Length);
        }
        Ok(Message {
            stamp: Stamp { id, seq },
            salt,
            body: &p[32..32 + len],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn backwards_correction_moves_clock_but_reset_only_changes_session() {
        let mut s = Session::new(7, 100).unwrap();
        let a = s.allocate(true);
        let b = s.allocate(false);
        assert!(b.id > a.id && b.seq == 2 && a.seq == 1);
        s.correct((seconds() << 32) | 1, true).unwrap();
        let c = s.allocate(true);
        assert!(c.id < a.id && c.seq == 3);
        assert!(!s.accepts_time(a.id));
        assert!(s.accepts_time(c.id | 1));
        let previous = s.id();
        s.reset().unwrap();
        assert_ne!(s.id(), previous);
        assert_eq!(s.allocate(true).seq, 1);
    }
    #[test]
    fn accepts_only_correlated_complete_envelopes() {
        let s = Session::new(7, 0).unwrap();
        let mut bytes = [0; 48];
        bytes[8..16].copy_from_slice(&s.id().to_le_bytes());
        bytes[16] = 1;
        bytes[28] = 4;
        assert_eq!(s.validate(&bytes).unwrap().body, &[0; 4]);
        bytes[28] = 8;
        assert_eq!(s.validate(&bytes).err(), Some(Fault::Length));
        bytes[28] = 4;
        bytes[8] ^= 1;
        assert_eq!(s.validate(&bytes).err(), Some(Fault::Session));
        assert_eq!(
            s.open(&AuthKey::from_bytes([0; 256]), &mut [0; 72]).err(),
            Some(Fault::Integrity)
        );
    }
}
