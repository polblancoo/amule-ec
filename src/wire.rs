//! Packets and tags as they travel over the socket.
//!
//! A packet is `flags (u32) · length (u32) · body`, all big endian. The body is the
//! opcode (u8), the number of tags (u16) and the tags. A tag is its name shifted left
//! once, with the low bit saying it has children (u16), its type (u8), its length (u32,
//! children included), the children (a u16 count and the tags) and its data.
//!
//! This client never asks for compression nor for the compact number encoding, so the
//! daemon never uses them in its answers.

use crate::codes::*;
use std::io::{self, Read, Write};

/// Every packet has this bit set in its flags; the rest are options this client never asks for.
const BASE_FLAGS: u32 = 0x20;
/// The biggest packet accepted: far more than a download queue ever takes.
const MAX_PACKET: u32 = 64 * 1024 * 1024;

#[derive(Debug)]
pub enum WireError {
    Io(io::Error),
    /// The other end sent something that is not a valid EC packet.
    Protocol(String),
}

impl std::fmt::Display for WireError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(why) => write!(f, "EC protocol error: {why}"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<io::Error> for WireError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn bad<T>(why: &str) -> Result<T, WireError> {
    Err(WireError::Protocol(why.into()))
}

/// One tag: a named value with, perhaps, tags inside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub name: u16,
    pub kind: u8,
    pub data: Vec<u8>,
    pub children: Vec<Tag>,
}

impl Tag {
    pub fn new(name: u16, kind: u8, data: Vec<u8>) -> Self {
        Self { name, kind, data, children: Vec::new() }
    }

    /// A tag without a value.
    pub fn empty(name: u16) -> Self {
        Self::new(name, TYPE_CUSTOM, Vec::new())
    }

    pub fn u8(name: u16, value: u8) -> Self {
        Self::new(name, TYPE_UINT8, vec![value])
    }

    pub fn u16(name: u16, value: u16) -> Self {
        Self::new(name, TYPE_UINT16, value.to_be_bytes().to_vec())
    }

    pub fn u32(name: u16, value: u32) -> Self {
        Self::new(name, TYPE_UINT32, value.to_be_bytes().to_vec())
    }

    pub fn u64(name: u16, value: u64) -> Self {
        Self::new(name, TYPE_UINT64, value.to_be_bytes().to_vec())
    }

    /// Text, with the NUL that ends it on the wire.
    pub fn string(name: u16, value: &str) -> Self {
        let mut data = value.as_bytes().to_vec();
        data.push(0);
        Self::new(name, TYPE_STRING, data)
    }

    /// An address and port, as aMule sends them: the four bytes in order, then the port.
    pub fn ipv4(name: u16, ip: [u8; 4], port: u16) -> Self {
        let mut data = ip.to_vec();
        data.extend(port.to_be_bytes());
        Self::new(name, TYPE_IPV4, data)
    }

    pub fn hash(name: u16, value: [u8; 16]) -> Self {
        Self::new(name, TYPE_HASH16, value.to_vec())
    }

    /// Puts a tag inside this one.
    pub fn with(mut self, child: Tag) -> Self {
        self.children.push(child);
        self
    }

    /// The first tag inside this one with that name.
    pub fn child(&self, name: u16) -> Option<&Tag> {
        self.children.iter().find(|t| t.name == name)
    }

    /// The value as a number, whatever size it was sent in.
    pub fn as_u64(&self) -> Option<u64> {
        match self.data.len() {
            1 => Some(u64::from(self.data[0])),
            2 => Some(u64::from(u16::from_be_bytes(self.data[..].try_into().ok()?))),
            4 => Some(u64::from(u32::from_be_bytes(self.data[..].try_into().ok()?))),
            8 => Some(u64::from_be_bytes(self.data[..].try_into().ok()?)),
            _ => None,
        }
    }

    /// The value as text.
    pub fn as_str(&self) -> Option<String> {
        if self.kind != TYPE_STRING {
            return None;
        }
        let end = self.data.iter().position(|b| *b == 0).unwrap_or(self.data.len());
        Some(String::from_utf8_lossy(&self.data[..end]).into_owned())
    }

    /// The value as a 16-byte hash.
    pub fn as_hash(&self) -> Option<[u8; 16]> {
        (self.kind == TYPE_HASH16).then(|| self.data[..].try_into().ok()).flatten()
    }

    /// Bytes this tag takes on the wire after its own header, children's count excluded.
    fn body_len(&self) -> usize {
        self.data.len() + self.children.iter().map(Tag::wire_len).sum::<usize>()
    }

    /// Bytes this tag takes on the wire, header and children included.
    fn wire_len(&self) -> usize {
        2 + 1 + 4 + if self.children.is_empty() { 0 } else { 2 } + self.body_len()
    }

    fn write(&self, out: &mut Vec<u8>) {
        let name = (self.name << 1) | u16::from(!self.children.is_empty());
        out.extend_from_slice(&name.to_be_bytes());
        out.push(self.kind);
        out.extend_from_slice(&(self.body_len() as u32).to_be_bytes());
        if !self.children.is_empty() {
            out.extend_from_slice(&(self.children.len() as u16).to_be_bytes());
            for child in &self.children {
                child.write(out);
            }
        }
        out.extend_from_slice(&self.data);
    }

    fn read(cursor: &mut Cursor<'_>) -> Result<Self, WireError> {
        let name = cursor.u16()?;
        let kind = cursor.u8()?;
        let len = cursor.u32()? as usize;
        let mut children = Vec::new();
        let mut inside = 0;
        if name & 1 == 1 {
            let count = cursor.u16()?;
            let start = cursor.pos;
            for _ in 0..count {
                children.push(Tag::read(cursor)?);
            }
            inside = cursor.pos - start;
        }
        let Some(data_len) = len.checked_sub(inside) else { return bad("a tag shorter than its children") };
        Ok(Self { name: name >> 1, kind, data: cursor.take(data_len)?.to_vec(), children })
    }
}

/// A request or an answer: an opcode and its tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub opcode: u8,
    pub tags: Vec<Tag>,
}

impl Packet {
    pub fn new(opcode: u8) -> Self {
        Self { opcode, tags: Vec::new() }
    }

    pub fn with(mut self, tag: Tag) -> Self {
        self.tags.push(tag);
        self
    }

    /// The first tag with that name.
    pub fn tag(&self, name: u16) -> Option<&Tag> {
        self.tags.iter().find(|t| t.name == name)
    }

    /// The packet as bytes, ready for the socket.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = vec![self.opcode];
        body.extend_from_slice(&(self.tags.len() as u16).to_be_bytes());
        for tag in &self.tags {
            tag.write(&mut body);
        }
        let mut out = Vec::with_capacity(body.len() + 8);
        out.extend_from_slice(&BASE_FLAGS.to_be_bytes());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    /// Reads the packet in `body` (what comes after the 8 bytes of header).
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut cursor = Cursor { bytes: body, pos: 0 };
        let opcode = cursor.u8()?;
        let count = cursor.u16()?;
        let mut tags = Vec::new();
        for _ in 0..count {
            tags.push(Tag::read(&mut cursor)?);
        }
        Ok(Self { opcode, tags })
    }

    pub fn send(&self, to: &mut impl Write) -> Result<(), WireError> {
        to.write_all(&self.encode())?;
        to.flush()?;
        Ok(())
    }

    pub fn receive(from: &mut impl Read) -> Result<Self, WireError> {
        let mut header = [0u8; 8];
        from.read_exact(&mut header)?;
        let flags = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let len = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        if flags & 0x60 != 0x20 {
            return bad("not an EC packet (is that the EC port?)");
        }
        if flags != BASE_FLAGS {
            return bad("the daemon used an option this client did not ask for");
        }
        if len > MAX_PACKET {
            return bad("a packet too big");
        }
        let mut body = vec![0u8; len as usize];
        from.read_exact(&mut body)?;
        Self::decode(&body)
    }
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        let end = self.pos.checked_add(n).filter(|end| *end <= self.bytes.len());
        let Some(end) = end else { return bad("a packet cut short") };
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap_or_default()))
    }

    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap_or_default()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_goes_through_the_wire_and_comes_back() {
        let packet = Packet::new(OP_ADD_LINK)
            .with(Tag::string(TAG_STRING, "ed2k://|file|a.avi|1|00|/"))
            .with(
                Tag::u32(TAG_PARTFILE, 7)
                    .with(Tag::string(TAG_PARTFILE_NAME, "a.avi"))
                    .with(Tag::u64(TAG_PARTFILE_SIZE_FULL, 1 << 40))
                    .with(Tag::empty(TAG_SEARCH_STATUS)),
            );
        let bytes = packet.encode();
        assert_eq!(&bytes[..4], &[0, 0, 0, 0x20]);
        assert_eq!(u32::from_be_bytes(bytes[4..8].try_into().unwrap()) as usize, bytes.len() - 8);
        assert_eq!(Packet::decode(&bytes[8..]).unwrap(), packet);
    }

    #[test]
    fn numbers_come_in_any_size_and_texts_lose_their_nul() {
        assert_eq!(Tag::u8(1, 200).as_u64(), Some(200));
        assert_eq!(Tag::u16(1, 60_000).as_u64(), Some(60_000));
        assert_eq!(Tag::u32(1, 4_000_000_000).as_u64(), Some(4_000_000_000));
        assert_eq!(Tag::u64(1, 1 << 50).as_u64(), Some(1 << 50));
        assert_eq!(Tag::string(1, "hola").as_str().as_deref(), Some("hola"));
        assert_eq!(Tag::hash(1, [7; 16]).as_hash(), Some([7; 16]));
    }

    #[test]
    fn the_length_of_a_tag_counts_its_children_but_not_their_own_count() {
        let tag = Tag::u8(5, 1).with(Tag::u8(6, 2));
        let mut out = Vec::new();
        tag.write(&mut out);
        // name, type, length, children count, child (name, type, length, data), data.
        assert_eq!(out.len(), 2 + 1 + 4 + 2 + (2 + 1 + 4 + 1) + 1);
        let len = u32::from_be_bytes(out[3..7].try_into().unwrap());
        assert_eq!(len, (2 + 1 + 4 + 1) + 1);
    }

    #[test]
    fn broken_packets_are_errors_not_panics() {
        assert!(Packet::decode(&[]).is_err());
        assert!(Packet::decode(&[1, 0, 1]).is_err(), "a tag announced and missing");
        // A tag whose length is shorter than its child.
        let mut bad = vec![1, 0, 1, 0, 3, 2, 0, 0, 0, 0, 0, 1, 0, 4, 2, 0, 0, 0, 1, 9];
        assert!(Packet::decode(&bad).is_err());
        bad.truncate(5);
        assert!(Packet::decode(&bad).is_err());
        let compressed = [0, 0, 0, 0x21, 0, 0, 0, 0];
        assert!(Packet::receive(&mut &compressed[..]).is_err());
    }
}
