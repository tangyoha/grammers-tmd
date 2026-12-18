// Copyright 2020 - developers of the `grammers` project.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use super::{Error, Tagged, Transport, UnpackedOffset};
use crate::DequeBuffer;

/// The lightest MTProto transport protocol available.
///
/// This is an implementation of the [abridged transport].
///
/// * Overhead: very small.
/// * Minimum envelope length: 1 byte.
/// * Maximum envelope length: 4 bytes.
///
/// It serializes the input payload as follows, if the length is small enough:
///
/// ```text
/// +-+----...----+
/// |L|  payload  |
/// +-+----...----+
///  ^ 1 byte
/// ```
///
/// Otherwise:
///
/// ```text
/// +----+----...----+
/// | len|  payload  |
/// +----+----...----+
///  ^^^^ 4 bytes
/// ```
///
/// [abridged transport]: https://core.telegram.org/mtproto/mtproto-transports#abridged
pub struct Abridged {
    init: bool,
}

#[allow(clippy::new_without_default)]
impl Abridged {
    pub fn new() -> Self {
        Self { init: false }
    }
}

impl Transport for Abridged {
    fn pack(&mut self, buffer: &mut DequeBuffer<u8>) {
        let len = buffer.len();
        assert_eq!(len % 4, 0);

        let len = len / 4;
        assert!(len < 1 << 24, "abridged frame exceeds 24-bit word count");
        if len < 127 {
            buffer.extend_front(&[len as u8]);
        } else {
            buffer.extend_front(&(0x7f | ((len as u32) << 8)).to_le_bytes());
        }

        if !self.init {
            buffer.extend_front(&[0xef]);
            self.init = true;
        }
    }

    fn unpack(&mut self, buffer: &mut [u8]) -> Result<UnpackedOffset, Error> {
        if buffer.is_empty() {
            return Err(Error::MissingBytes);
        }

        let header_len;
        let len = buffer[0];
        let len = if len == 0 || len > 127 {
            return Err(Error::BadLen { got: len.into() });
        } else if len < 127 {
            header_len = 1;
            len as i32
        } else {
            if buffer.len() < 4 {
                return Err(Error::MissingBytes);
            }

            header_len = 4;
            let words = (u32::from_le_bytes(buffer[0..4].try_into().unwrap()) >> 8) as i32;
            if !(127..=4 * 1024 * 1024).contains(&words) {
                return Err(Error::BadLen { got: words });
            }
            words
        };

        let len = len as usize * 4;
        if buffer.len() < header_len + len {
            return Err(Error::MissingBytes);
        }

        if len < 12 {
            let data = i32::from_le_bytes(buffer[1..5].try_into().unwrap());
            if data > 0 {
                return Err(Error::BadLen { got: data });
            }
            if data < 0 {
                return Err(Error::BadStatus {
                    status: data.unsigned_abs(),
                });
            }
        }

        // A zero short control frame is a NOP. Consumers skip it while
        // consuming the complete frame to preserve stream cipher alignment.
        Ok(UnpackedOffset {
            data_range: header_len..header_len + if len < 12 { 0 } else { len },
            next_offset: header_len + len,
        })
    }
}

impl Tagged for Abridged {
    fn init_tag(&mut self) -> [u8; 4] {
        self.init = true;
        [0xef, 0xef, 0xef, 0xef]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns a new abridged transport, and `n` bytes of input data for it.
    fn setup_pack(n: usize) -> (Abridged, DequeBuffer<u8>) {
        let mut buffer = DequeBuffer::with_capacity(n, 0);
        for i in 0..n {
            buffer.push((i & 0xff) as u8);
        }
        (Abridged::new(), buffer)
    }

    #[test]
    fn pack_empty() {
        let (mut transport, mut buffer) = setup_pack(0);
        transport.pack(&mut buffer);
        assert_eq!(&buffer[..], &[0xef, 0]);
    }

    #[test]
    #[should_panic]
    fn pack_non_padded() {
        let (mut transport, mut buffer) = setup_pack(7);
        transport.pack(&mut buffer);
    }

    #[test]
    fn pack_normal() {
        let (mut transport, mut buffer) = setup_pack(128);
        let orig = buffer.clone();
        transport.pack(&mut buffer);
        assert_eq!(&buffer[..2], &[0xef, 32]);
        assert_eq!(&buffer[2..], &orig[..]);
    }

    #[test]
    fn pack_large() {
        let (mut transport, mut buffer) = setup_pack(1024);
        let orig = buffer.clone();
        transport.pack(&mut buffer);
        assert_eq!(&buffer[..5], &[0xef, 127, 0, 1, 0]);
        assert_eq!(&buffer[5..], &orig[..]);
    }

    #[test]
    fn unpack_small() {
        let mut transport = Abridged::new();
        let mut buffer = DequeBuffer::with_capacity(1, 0);
        buffer.extend_back(&[1]);
        assert_eq!(transport.unpack(&mut buffer[..]), Err(Error::MissingBytes));
    }

    #[test]
    fn unpack_normal() {
        let (mut transport, mut buffer) = setup_pack(128);
        let orig = buffer.clone();
        transport.pack(&mut buffer);
        let n = 1; // init byte
        let offset = transport.unpack(&mut buffer[n..][..]).unwrap();
        assert_eq!(&buffer[n..][offset.data_range], &orig[..]);
    }

    #[test]
    fn unpack_two_at_once() {
        let (mut transport, mut buffer) = setup_pack(128);
        let orig = buffer.clone();

        let mut two_buffer = DequeBuffer::with_capacity(0, 0);
        transport.pack(&mut buffer);
        two_buffer.extend_back(&buffer[1..]); // init byte
        let single_size = two_buffer.len();

        buffer = orig.clone();
        transport.pack(&mut buffer);
        two_buffer.extend_back(&buffer[..]);

        let offset = transport.unpack(&mut two_buffer[..]).unwrap();
        assert_eq!(&buffer[offset.data_range], &orig[..]);
        assert_eq!(offset.next_offset, single_size);

        let n = offset.next_offset;
        let offset = transport.unpack(&mut two_buffer[n..]).unwrap();
        assert_eq!(&buffer[offset.data_range], &orig[..]);
    }

    #[test]
    fn unpack_large() {
        let (mut transport, mut buffer) = setup_pack(1024);
        let orig = buffer.clone();
        transport.pack(&mut buffer);
        let n = 1; // init byte
        let offset = transport.unpack(&mut buffer[n..]).unwrap();
        assert_eq!(&buffer[n..][offset.data_range], &orig[..]);
    }

    #[test]
    fn status_is_confined_to_short_control_frames() {
        let mut t = Abridged::new();
        let mut data = [0xff; 65];
        data[0] = 16;
        assert_eq!(t.unpack(&mut data).unwrap().data_range, 1..65);
        for code in [0i32, -429, -444, i32::MIN, 42] {
            let mut packet = [0; 9];
            packet[0] = 2;
            packet[1..5].copy_from_slice(&code.to_le_bytes());
            let result = t.unpack(&mut packet);
            if code == 0 {
                let parsed = result.unwrap();
                assert!(parsed.data_range.is_empty());
                assert_eq!(parsed.next_offset, 9);
            } else if code > 0 {
                assert!(matches!(result, Err(Error::BadLen { .. })));
            } else {
                assert_eq!(
                    result,
                    Err(Error::BadStatus {
                        status: code.unsigned_abs()
                    })
                );
            }
        }
        for mut bytes in [[0; 4], [127, 0, 0, 128], [127, 1, 0, 0], [128, 0, 0, 0]] {
            assert!(matches!(t.unpack(&mut bytes), Err(Error::BadLen { .. })));
        }
    }

    #[test]
    fn unpack_bad_status() {
        let mut transport = Abridged::new();
        let mut buffer = DequeBuffer::with_capacity(5, 0);
        buffer.push(1u8);
        buffer.extend_back(&(-404_i32).to_le_bytes());

        assert_eq!(
            transport.unpack(&mut buffer[..]),
            Err(Error::BadStatus { status: 404 })
        );
    }
}
