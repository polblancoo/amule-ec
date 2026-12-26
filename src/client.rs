use crate::codes::*;
use crate::wire::{Packet, Tag, WireError};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// What can go wrong talking to the daemon.
#[derive(Debug)]
pub enum Error {
    /// The network failed, or the daemon is not there.
    Io(std::io::Error),
    /// The daemon said something that is not EC.
    Protocol(String),
    /// The password was not accepted (or the protocol versions differ).
    Auth(String),
    /// The daemon answered the request with a refusal.
    Refused(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(why) => write!(f, "EC protocol error: {why}"),
            Self::Auth(why) => write!(f, "aMule refused the login: {why}"),
            Self::Refused(why) => write!(f, "aMule refused: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<WireError> for Error {
    fn from(e: WireError) -> Self {
        match e {
            WireError::Io(e) => Self::Io(e),
            WireError::Protocol(why) => Self::Protocol(why),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// An ed2k hash as the 32 hex digits of the links.
pub fn ed2k_hash_hex(hash: &[u8; 16]) -> String {
    hex(hash).to_uppercase()
}

/// The hash the daemon expects for a login: `md5(md5(password) + md5(salt))`, the inner ones in hex.
fn login_hash(password_md5_hex: &str, salt: u64) -> [u8; 16] {
    let salt_hash = hex(&md5::compute(format!("{salt:X}")).0);
    md5::compute(format!("{}{salt_hash}", password_md5_hex.to_lowercase())).0
}

/// Where the daemon is with the networks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConnectionState {
    /// The eD2k server it is connected to (or trying), when it says.
    pub server: Option<Server>,
    pub ed2k_connected: bool,
    pub ed2k_connecting: bool,
    pub kad_connected: bool,
    /// Zero when there is no ed2k connection; a low id (under 16777216) means no incoming connections.
    pub client_id: u32,
}

/// The daemon's numbers right now.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub connection: ConnectionState,
    /// Bytes per second.
    pub download_speed: u64,
    pub upload_speed: u64,
    /// Limits in KiB/s; 0 is unlimited.
    pub download_limit: u64,
    pub upload_limit: u64,
    pub ed2k_users: u64,
    pub kad_users: u64,
}

/// How a download is doing, as aMule calls it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadStatus {
    Ready,
    Empty,
    WaitingForHash,
    Hashing,
    Error,
    Insufficient,
    Unknown,
    Paused,
    Completing,
    Complete,
}

impl DownloadStatus {
    fn from_code(code: u64) -> Self {
        match code {
            0 => Self::Ready,
            1 => Self::Empty,
            2 => Self::WaitingForHash,
            3 => Self::Hashing,
            4 => Self::Error,
            5 => Self::Insufficient,
            7 => Self::Paused,
            8 => Self::Completing,
            9 => Self::Complete,
            _ => Self::Unknown,
        }
    }
}

/// A file in the download queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    pub hash: Option<[u8; 16]>,
    pub name: String,
    /// Bytes the whole file has.
    pub size: u64,
    /// Bytes already downloaded and saved.
    pub done: u64,
    /// Bytes per second.
    pub speed: u64,
    pub status: DownloadStatus,
    /// Stopped by hand: a paused download.
    pub paused: bool,
    pub sources: u64,
    pub sources_transferring: u64,
    pub priority: u64,
    pub ed2k_link: Option<String>,
}

impl Download {
    /// How much is done, from 0 to 1.
    pub fn progress(&self) -> f64 {
        if self.size == 0 { 0.0 } else { (self.done as f64 / self.size as f64).clamp(0.0, 1.0) }
    }

    /// Seconds left at the current speed; `None` when it is not moving.
    pub fn eta(&self) -> Option<u64> {
        (self.speed > 0 && self.size > self.done).then(|| (self.size - self.done) / self.speed)
    }

    fn from_tag(tag: &Tag) -> Self {
        let number = |name| tag.child(name).and_then(Tag::as_u64).unwrap_or(0);
        let status = DownloadStatus::from_code(number(TAG_PARTFILE_STATUS));
        // A pause shows as a status, a stop as a flag.
        let paused = number(TAG_PARTFILE_STOPPED) != 0 || status == DownloadStatus::Paused;
        Self {
            hash: tag.child(TAG_PARTFILE_HASH).and_then(Tag::as_hash),
            name: tag.child(TAG_PARTFILE_NAME).and_then(Tag::as_str).unwrap_or_default(),
            size: number(TAG_PARTFILE_SIZE_FULL),
            done: number(TAG_PARTFILE_SIZE_DONE),
            speed: number(TAG_PARTFILE_SPEED),
            status: if paused && status == DownloadStatus::Ready { DownloadStatus::Paused } else { status },
            paused,
            sources: number(TAG_PARTFILE_SOURCE_COUNT),
            sources_transferring: number(TAG_PARTFILE_SOURCE_COUNT_XFER),
            priority: number(TAG_PARTFILE_PRIO),
            ed2k_link: tag.child(TAG_PARTFILE_ED2K_LINK).and_then(Tag::as_str),
        }
    }
}

/// Where a search goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchKind {
    /// The server the daemon is connected to.
    #[default]
    Local,
    /// All the servers.
    Global,
    /// The Kad network.
    Kad,
}

/// What to look for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchQuery {
    pub text: String,
    pub kind: SearchKind,
    /// `"Video"`, `"Audio"`, `"Image"`, `"Pro"` (programs), `"Doc"`, `"Arc"` (archives) or `"Iso"`; empty: anything.
    pub file_type: String,
    /// Without the dot: `"mkv"`.
    pub extension: String,
    /// Fewest sources a result must have.
    pub min_sources: u32,
    pub min_size: u64,
    pub max_size: u64,
}

impl SearchQuery {
    pub fn new(text: &str) -> Self {
        Self { text: text.into(), ..Self::default() }
    }
}

/// A file a search found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchResult {
    pub hash: [u8; 16],
    pub name: String,
    pub size: u64,
    pub sources: u64,
    pub complete_sources: u64,
    /// The daemon already has it, or is downloading it.
    pub known: bool,
}

impl SearchResult {
    fn from_tag(tag: &Tag) -> Option<Self> {
        let number = |name| tag.child(name).and_then(Tag::as_u64).unwrap_or(0);
        Some(Self {
            hash: tag.child(TAG_PARTFILE_HASH).and_then(Tag::as_hash)?,
            name: tag.child(TAG_PARTFILE_NAME).and_then(Tag::as_str).unwrap_or_default(),
            size: number(TAG_PARTFILE_SIZE_FULL),
            sources: number(TAG_PARTFILE_SOURCE_COUNT),
            complete_sources: number(TAG_PARTFILE_SOURCE_COUNT_XFER),
            known: number(TAG_PARTFILE_STATUS) != 0,
        })
    }
}

/// An eD2k server in the daemon's list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Server {
    /// The four bytes of its address, in order (`a.b.c.d`).
    pub ip: [u8; 4],
    pub port: u16,
    pub name: String,
    pub description: String,
    pub version: String,
    /// Milliseconds; 0 when it has not been measured.
    pub ping: u64,
    pub users: u64,
    pub max_users: u64,
    pub files: u64,
    /// How many times it did not answer.
    pub failed: u64,
    /// Kept in the list (it is not removed when it fails).
    pub is_static: bool,
}

impl Server {
    /// `ip:port`.
    pub fn address(&self) -> String {
        format!("{}.{}.{}.{}:{}", self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port)
    }

    fn from_tag(tag: &Tag) -> Self {
        let number = |name| tag.child(name).and_then(Tag::as_u64).unwrap_or(0);
        let text = |name| tag.child(name).and_then(Tag::as_str).unwrap_or_default();
        // The tag's own value is the address: the four bytes in order, then the port.
        let (ip, port) = match tag.data.as_slice() {
            [a, b, c, d, hi, lo, ..] if tag.kind == TYPE_IPV4 => ([*a, *b, *c, *d], u16::from_be_bytes([*hi, *lo])),
            _ => ((number(TAG_SERVER_IP) as u32).to_le_bytes(), number(TAG_SERVER_PORT) as u16),
        };
        Self {
            ip,
            port,
            name: text(TAG_SERVER_NAME),
            description: text(TAG_SERVER_DESC),
            version: text(TAG_SERVER_VERSION),
            ping: number(TAG_SERVER_PING),
            users: number(TAG_SERVER_USERS),
            max_users: number(TAG_SERVER_USERS_MAX),
            files: number(TAG_SERVER_FILES),
            failed: number(TAG_SERVER_FAILED),
            is_static: number(TAG_SERVER_STATIC) != 0,
        }
    }
}

/// The folders aMule works in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Directories {
    /// Where finished downloads go.
    pub incoming: String,
    /// Where the parts of unfinished downloads are kept.
    pub temp: String,
}

/// A login to the daemon's EC port.
pub struct Client {
    stream: TcpStream,
    /// What the daemon says it is, as `2.3.3`.
    pub server_version: Option<String>,
}

impl Client {
    /// Connects and logs in with the plain password.
    pub fn connect(addr: impl ToSocketAddrs, password: &str) -> Result<Self, Error> {
        Self::connect_with_hash(addr, &hex(&md5::compute(password).0))
    }

    /// Connects with the password already hashed: the 32 hex digits `ECPassword` holds in `amule.conf`.
    pub fn connect_with_hash(addr: impl ToSocketAddrs, password_md5_hex: &str) -> Result<Self, Error> {
        let address = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, "no address")))?;
        let stream = TcpStream::connect_timeout(&address, Duration::from_secs(8))?;
        stream.set_read_timeout(Some(Duration::from_secs(20)))?;
        stream.set_write_timeout(Some(Duration::from_secs(20)))?;
        stream.set_nodelay(true)?;
        let mut client = Self { stream, server_version: None };
        client.log_in(password_md5_hex)?;
        Ok(client)
    }

    fn log_in(&mut self, password_md5_hex: &str) -> Result<(), Error> {
        let hello = Packet::new(OP_AUTH_REQ)
            .with(Tag::string(TAG_CLIENT_NAME, "amule-ec"))
            .with(Tag::string(TAG_CLIENT_VERSION, env!("CARGO_PKG_VERSION")))
            .with(Tag::u16(TAG_PROTOCOL_VERSION, PROTOCOL_VERSION));
        hello.send(&mut self.stream)?;
        let reply = Packet::receive(&mut self.stream)?;
        let salt = match (reply.opcode, reply.tag(TAG_PASSWD_SALT).and_then(Tag::as_u64)) {
            (OP_AUTH_SALT, Some(salt)) => salt,
            (OP_AUTH_FAIL, _) => return Err(Error::Auth(failure_text(&reply))),
            _ => return Err(Error::Protocol("the daemon did not ask for the password".into())),
        };
        Packet::new(OP_AUTH_PASSWD).with(Tag::hash(TAG_PASSWD_HASH, login_hash(password_md5_hex, salt))).send(&mut self.stream)?;
        let reply = Packet::receive(&mut self.stream)?;
        match reply.opcode {
            OP_AUTH_OK => {
                self.server_version = reply.tag(TAG_SERVER_VERSION).and_then(Tag::as_str);
                Ok(())
            }
            OP_AUTH_FAIL => Err(Error::Auth(failure_text(&reply))),
            _ => Err(Error::Protocol("an answer that is not a login".into())),
        }
    }

    /// Sends a packet and reads the one answer. A refusal becomes an error.
    pub fn request(&mut self, packet: &Packet) -> Result<Packet, Error> {
        packet.send(&mut self.stream)?;
        let reply = Packet::receive(&mut self.stream)?;
        if reply.opcode == OP_FAILED {
            return Err(Error::Refused(failure_text(&reply)));
        }
        Ok(reply)
    }

    /// Speeds, limits and where the networks stand.
    pub fn status(&mut self) -> Result<Status, Error> {
        let reply = self.request(&Packet::new(OP_STAT_REQ).with(Tag::u8(TAG_DETAIL_LEVEL, DETAIL_FULL)))?;
        let number = |name| reply.tag(name).and_then(Tag::as_u64).unwrap_or(0);
        let connection = reply.tag(TAG_CONNSTATE).map(|tag| {
            let bits = tag.as_u64().unwrap_or(0);
            ConnectionState {
                ed2k_connected: bits & 0x01 != 0,
                ed2k_connecting: bits & 0x02 != 0,
                kad_connected: bits & 0x04 != 0,
                client_id: tag.child(TAG_CLIENT_ID).and_then(Tag::as_u64).unwrap_or(0) as u32,
                server: tag.child(TAG_SERVER).map(Server::from_tag),
            }
        });
        Ok(Status {
            connection: connection.unwrap_or_default(),
            download_speed: number(TAG_STATS_DL_SPEED),
            upload_speed: number(TAG_STATS_UL_SPEED),
            download_limit: number(TAG_STATS_DL_SPEED_LIMIT),
            upload_limit: number(TAG_STATS_UL_SPEED_LIMIT),
            ed2k_users: number(TAG_STATS_ED2K_USERS),
            kad_users: number(TAG_STATS_KAD_USERS),
        })
    }

    /// Connects the daemon to the ed2k servers and Kad.
    pub fn connect_networks(&mut self) -> Result<(), Error> {
        self.request(&Packet::new(OP_CONNECT)).map(drop)
    }

    /// Disconnects the daemon from the networks.
    pub fn disconnect_networks(&mut self) -> Result<(), Error> {
        self.request(&Packet::new(OP_DISCONNECT)).map(drop)
    }

    /// The download queue.
    pub fn downloads(&mut self) -> Result<Vec<Download>, Error> {
        let reply = self.request(&Packet::new(OP_GET_DLOAD_QUEUE).with(Tag::u8(TAG_DETAIL_LEVEL, DETAIL_FULL)))?;
        Ok(reply.tags.iter().filter(|t| t.name == TAG_PARTFILE).map(Download::from_tag).collect())
    }

    /// Adds an `ed2k://` (or magnet-style aMule) link to the queue; what the daemon says about it.
    pub fn add_link(&mut self, link: &str) -> Result<String, Error> {
        let reply = self.request(&Packet::new(OP_ADD_LINK).with(Tag::string(TAG_STRING, link.trim())))?;
        Ok(reply.tags.iter().filter_map(Tag::as_str).collect::<Vec<_>>().join("\n"))
    }

    fn on_file(&mut self, opcode: u8, hash: &[u8; 16]) -> Result<(), Error> {
        self.request(&Packet::new(opcode).with(Tag::hash(TAG_PARTFILE, *hash))).map(drop)
    }

    /// Pauses a download; what is downloaded stays.
    pub fn pause(&mut self, hash: &[u8; 16]) -> Result<(), Error> {
        self.on_file(OP_PARTFILE_PAUSE, hash)
    }

    /// Continues a paused download where it was.
    pub fn resume(&mut self, hash: &[u8; 16]) -> Result<(), Error> {
        self.on_file(OP_PARTFILE_RESUME, hash)
    }

    /// Stops a download (it stays in the queue, like a pause).
    pub fn stop(&mut self, hash: &[u8; 16]) -> Result<(), Error> {
        self.on_file(OP_PARTFILE_STOP, hash)
    }

    /// Takes a download out of the queue and deletes what it had downloaded.
    pub fn cancel(&mut self, hash: &[u8; 16]) -> Result<(), Error> {
        self.on_file(OP_PARTFILE_DELETE, hash)
    }

    /// Takes the finished downloads off the list.
    pub fn clear_completed(&mut self) -> Result<(), Error> {
        self.request(&Packet::new(OP_CLEAR_COMPLETED)).map(drop)
    }

    /// Starts a search. Poll `search_progress` and read `search_results` meanwhile.
    pub fn search(&mut self, query: &SearchQuery) -> Result<String, Error> {
        let kind = match query.kind {
            SearchKind::Local => 0,
            SearchKind::Global => 1,
            SearchKind::Kad => 2,
        };
        let mut tag = Tag::u8(TAG_SEARCH_TYPE, kind)
            .with(Tag::string(TAG_SEARCH_NAME, &query.text))
            .with(Tag::string(TAG_SEARCH_FILE_TYPE, &query.file_type));
        if !query.extension.is_empty() {
            tag = tag.with(Tag::string(TAG_SEARCH_EXTENSION, &query.extension));
        }
        if query.min_sources > 0 {
            tag = tag.with(Tag::u32(TAG_SEARCH_AVAILABILITY, query.min_sources));
        }
        if query.min_size > 0 {
            tag = tag.with(Tag::u64(TAG_SEARCH_MIN_SIZE, query.min_size));
        }
        if query.max_size > 0 {
            tag = tag.with(Tag::u64(TAG_SEARCH_MAX_SIZE, query.max_size));
        }
        let reply = self.request(&Packet::new(OP_SEARCH_START).with(tag))?;
        Ok(reply.tags.iter().filter_map(Tag::as_str).collect::<Vec<_>>().join("\n"))
    }

    /// How far the search is, from 0 to 100; Kad and global searches go on after the first results.
    pub fn search_progress(&mut self) -> Result<u32, Error> {
        let reply = self.request(&Packet::new(OP_SEARCH_PROGRESS))?;
        Ok(reply.tag(TAG_SEARCH_STATUS).and_then(Tag::as_u64).unwrap_or(0).min(100) as u32)
    }

    /// Stops the search that is running.
    pub fn stop_search(&mut self) -> Result<(), Error> {
        self.request(&Packet::new(OP_SEARCH_STOP)).map(drop)
    }

    /// What the search has found so far, the most shared first.
    pub fn search_results(&mut self) -> Result<Vec<SearchResult>, Error> {
        let reply = self.request(&Packet::new(OP_SEARCH_RESULTS).with(Tag::u8(TAG_DETAIL_LEVEL, DETAIL_FULL)))?;
        let mut found: Vec<SearchResult> =
            reply.tags.iter().filter(|t| t.name == TAG_SEARCHFILE).filter_map(SearchResult::from_tag).collect();
        found.sort_by_key(|f| std::cmp::Reverse(f.sources));
        Ok(found)
    }

    /// Downloads a search result.
    pub fn download_result(&mut self, hash: &[u8; 16]) -> Result<(), Error> {
        let tag = Tag::hash(TAG_PARTFILE, *hash).with(Tag::u8(TAG_PARTFILE_CAT, 0));
        self.request(&Packet::new(OP_DOWNLOAD_SEARCH_RESULT).with(tag)).map(drop)
    }

    /// The eD2k servers the daemon knows.
    pub fn servers(&mut self) -> Result<Vec<Server>, Error> {
        let reply = self.request(&Packet::new(OP_GET_SERVER_LIST).with(Tag::u8(TAG_DETAIL_LEVEL, DETAIL_FULL)))?;
        Ok(reply.tags.iter().filter(|t| t.name == TAG_SERVER).map(Server::from_tag).collect())
    }

    /// Connects the daemon to this server (and to no other).
    pub fn connect_server(&mut self, server: &Server) -> Result<(), Error> {
        self.request(&Packet::new(OP_SERVER_CONNECT).with(Tag::ipv4(TAG_SERVER, server.ip, server.port))).map(drop)
    }

    /// Takes the daemon off the server it is on.
    pub fn disconnect_server(&mut self) -> Result<(), Error> {
        self.request(&Packet::new(OP_SERVER_DISCONNECT)).map(drop)
    }

    /// Takes a server out of the list.
    pub fn remove_server(&mut self, server: &Server) -> Result<(), Error> {
        self.request(&Packet::new(OP_SERVER_REMOVE).with(Tag::ipv4(TAG_SERVER, server.ip, server.port))).map(drop)
    }

    /// Adds a server by its `ip:port`; `name` may be empty.
    pub fn add_server(&mut self, address: &str, name: &str) -> Result<(), Error> {
        let packet = Packet::new(OP_SERVER_ADD)
            .with(Tag::string(TAG_SERVER_ADDRESS, address))
            .with(Tag::string(TAG_SERVER_NAME, name));
        self.request(&packet).map(drop)
    }

    /// Downloads a `server.met` from `url` and adds its servers to the list (the daemon remembers the address).
    pub fn update_servers_from_url(&mut self, url: &str) -> Result<(), Error> {
        self.request(&Packet::new(OP_SERVER_UPDATE_FROM_URL).with(Tag::string(TAG_STRING, url))).map(drop)
    }

    /// The folders for finished and for unfinished downloads.
    pub fn directories(&mut self) -> Result<Directories, Error> {
        let reply = self.request(&Packet::new(OP_GET_PREFERENCES).with(Tag::u32(TAG_SELECT_PREFS, PREFS_DIRECTORIES)))?;
        let dirs = reply.tag(TAG_PREFS_DIRECTORIES).ok_or_else(|| Error::Protocol("no folders in the answer".into()))?;
        let text = |name| dirs.child(name).and_then(Tag::as_str).unwrap_or_default();
        Ok(Directories { incoming: text(TAG_DIRECTORIES_INCOMING), temp: text(TAG_DIRECTORIES_TEMP) })
    }

    /// Changes the folders (the daemon saves them). Downloads in progress keep their parts where they are.
    pub fn set_directories(&mut self, directories: &Directories) -> Result<(), Error> {
        let tag = Tag::empty(TAG_PREFS_DIRECTORIES)
            .with(Tag::string(TAG_DIRECTORIES_INCOMING, &directories.incoming))
            .with(Tag::string(TAG_DIRECTORIES_TEMP, &directories.temp));
        self.request(&Packet::new(OP_SET_PREFERENCES).with(tag)).map(drop)
    }
}

fn failure_text(packet: &Packet) -> String {
    let text = packet.tags.iter().filter_map(Tag::as_str).collect::<Vec<_>>().join(" ");
    if text.is_empty() { "no reason given".into() } else { text }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_login_hash_follows_the_daemons_recipe() {
        // md5("test") is the ECPassword of the daemon the tests run against.
        let password = hex(&md5::compute("test").0);
        assert_eq!(password, "098f6bcd4621d373cade4e832627b4f6");
        let hash = login_hash(&password, 0xABCDEF);
        let salt_hash = hex(&md5::compute("ABCDEF").0);
        assert_eq!(hash, md5::compute(format!("{password}{salt_hash}")).0);
        // The configured hash may come in capitals.
        assert_eq!(login_hash(&password.to_uppercase(), 0xABCDEF), hash);
    }

    #[test]
    fn a_search_result_is_read_from_its_tag_and_needs_a_hash() {
        let tag = Tag::u32(TAG_SEARCHFILE, 9)
            .with(Tag::u32(TAG_PARTFILE_SOURCE_COUNT, 40))
            .with(Tag::u32(TAG_PARTFILE_SOURCE_COUNT_XFER, 12))
            .with(Tag::u32(TAG_PARTFILE_STATUS, 0))
            .with(Tag::string(TAG_PARTFILE_NAME, "ubuntu.iso"))
            .with(Tag::u64(TAG_PARTFILE_SIZE_FULL, 5_000_000_000))
            .with(Tag::hash(TAG_PARTFILE_HASH, [2; 16]));
        let found = SearchResult::from_tag(&tag).unwrap();
        assert_eq!((found.name.as_str(), found.size, found.sources, found.complete_sources), ("ubuntu.iso", 5_000_000_000, 40, 12));
        assert!(!found.known);
        let mut headless = tag.clone();
        headless.children.retain(|c| c.name != TAG_PARTFILE_HASH);
        assert!(SearchResult::from_tag(&headless).is_none());
    }

    #[test]
    fn downloads_are_read_from_their_tags() {
        let tag = Tag::u32(TAG_PARTFILE, 3)
            .with(Tag::string(TAG_PARTFILE_NAME, "a.iso"))
            .with(Tag::hash(TAG_PARTFILE_HASH, [1; 16]))
            .with(Tag::u64(TAG_PARTFILE_SIZE_FULL, 1000))
            .with(Tag::u64(TAG_PARTFILE_SIZE_DONE, 250))
            .with(Tag::u32(TAG_PARTFILE_SPEED, 50))
            .with(Tag::u8(TAG_PARTFILE_STATUS, 0))
            .with(Tag::u8(TAG_PARTFILE_STOPPED, 1));
        let download = Download::from_tag(&tag);
        assert_eq!((download.name.as_str(), download.hash), ("a.iso", Some([1; 16])));
        assert_eq!(download.progress(), 0.25);
        assert_eq!(download.eta(), Some(15));
        assert!(download.paused && download.status == DownloadStatus::Paused);
    }
}
