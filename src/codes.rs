//! The numbers of the EC protocol that this crate uses (opcodes, tag names, tag types).
//!
//! They are the protocol's own: aMule's `ECCodes.abstract` lists them all.

/// The protocol version aMule 2.3 and later speak.
pub const PROTOCOL_VERSION: u16 = 0x0204;

// Opcodes.
pub const OP_AUTH_REQ: u8 = 0x02;
pub const OP_AUTH_FAIL: u8 = 0x03;
pub const OP_AUTH_OK: u8 = 0x04;
pub const OP_FAILED: u8 = 0x05;
pub const OP_STRINGS: u8 = 0x06;
pub const OP_ADD_LINK: u8 = 0x09;
pub const OP_STAT_REQ: u8 = 0x0A;
pub const OP_STATS: u8 = 0x0C;
pub const OP_GET_DLOAD_QUEUE: u8 = 0x0D;
pub const OP_PARTFILE_PAUSE: u8 = 0x19;
pub const OP_PARTFILE_RESUME: u8 = 0x1A;
pub const OP_PARTFILE_STOP: u8 = 0x1B;
pub const OP_PARTFILE_DELETE: u8 = 0x1D;
pub const OP_DLOAD_QUEUE: u8 = 0x1F;
pub const OP_SEARCH_START: u8 = 0x26;
pub const OP_SEARCH_STOP: u8 = 0x27;
pub const OP_SEARCH_RESULTS: u8 = 0x28;
pub const OP_SEARCH_PROGRESS: u8 = 0x29;
pub const OP_DOWNLOAD_SEARCH_RESULT: u8 = 0x2A;
pub const OP_GET_PREFERENCES: u8 = 0x3F;
pub const OP_SET_PREFERENCES: u8 = 0x40;
pub const OP_CONNECT: u8 = 0x4A;
pub const OP_DISCONNECT: u8 = 0x4B;
pub const OP_AUTH_SALT: u8 = 0x4F;
pub const OP_AUTH_PASSWD: u8 = 0x50;
pub const OP_CLEAR_COMPLETED: u8 = 0x53;

// Tag names.
pub const TAG_STRING: u16 = 0x0000;
pub const TAG_PASSWD_HASH: u16 = 0x0001;
pub const TAG_PROTOCOL_VERSION: u16 = 0x0002;
pub const TAG_DETAIL_LEVEL: u16 = 0x0004;
pub const TAG_CONNSTATE: u16 = 0x0005;
pub const TAG_PASSWD_SALT: u16 = 0x000B;
pub const TAG_SELECT_PREFS: u16 = 0x1000;
pub const TAG_CLIENT_NAME: u16 = 0x0100;
pub const TAG_CLIENT_VERSION: u16 = 0x0101;
pub const TAG_SERVER_VERSION: u16 = 0x050B;
pub const TAG_CLIENT_ID: u16 = 0x000A;
pub const TAG_STATS_UL_SPEED: u16 = 0x0200;
pub const TAG_STATS_DL_SPEED: u16 = 0x0201;
pub const TAG_STATS_UL_SPEED_LIMIT: u16 = 0x0202;
pub const TAG_STATS_DL_SPEED_LIMIT: u16 = 0x0203;
pub const TAG_STATS_ED2K_USERS: u16 = 0x0209;
pub const TAG_STATS_KAD_USERS: u16 = 0x020A;
pub const TAG_STATS_ED2K_FILES: u16 = 0x020B;
pub const TAG_STATS_KAD_FILES: u16 = 0x020C;
pub const TAG_PARTFILE: u16 = 0x0300;
pub const TAG_PARTFILE_NAME: u16 = 0x0301;
pub const TAG_PARTFILE_SIZE_FULL: u16 = 0x0303;
pub const TAG_PARTFILE_SIZE_XFER: u16 = 0x0304;
pub const TAG_PARTFILE_SIZE_DONE: u16 = 0x0306;
pub const TAG_PARTFILE_SPEED: u16 = 0x0307;
pub const TAG_PARTFILE_STATUS: u16 = 0x0308;
pub const TAG_PARTFILE_PRIO: u16 = 0x0309;
pub const TAG_PARTFILE_SOURCE_COUNT: u16 = 0x030A;
pub const TAG_PARTFILE_SOURCE_COUNT_XFER: u16 = 0x030D;
pub const TAG_PARTFILE_ED2K_LINK: u16 = 0x030E;
pub const TAG_PARTFILE_CAT: u16 = 0x030F;
pub const TAG_PARTFILE_STOPPED: u16 = 0x0317;
pub const TAG_PARTFILE_DOWNLOAD_ACTIVE: u16 = 0x0318;
pub const TAG_PARTFILE_HASH: u16 = 0x031E;
pub const TAG_SEARCHFILE: u16 = 0x0700;
pub const TAG_SEARCH_TYPE: u16 = 0x0701;
pub const TAG_SEARCH_NAME: u16 = 0x0702;
pub const TAG_SEARCH_MIN_SIZE: u16 = 0x0703;
pub const TAG_SEARCH_MAX_SIZE: u16 = 0x0704;
pub const TAG_SEARCH_FILE_TYPE: u16 = 0x0705;
pub const TAG_SEARCH_EXTENSION: u16 = 0x0706;
pub const TAG_SEARCH_AVAILABILITY: u16 = 0x0707;
pub const TAG_SEARCH_STATUS: u16 = 0x0708;
pub const TAG_PREFS_DIRECTORIES: u16 = 0x1A00;
pub const TAG_DIRECTORIES_INCOMING: u16 = 0x1A01;
pub const TAG_DIRECTORIES_TEMP: u16 = 0x1A02;
pub const TAG_DIRECTORIES_SHARED: u16 = 0x1A03;

/// `TAG_SELECT_PREFS` bit: the directories preferences.
pub const PREFS_DIRECTORIES: u32 = 0x0000_0200;

/// Detail levels of a request.
pub const DETAIL_FULL: u8 = 0x02;
pub const DETAIL_UPDATE: u8 = 0x03;

// Tag types.
pub const TYPE_CUSTOM: u8 = 1;
pub const TYPE_UINT8: u8 = 2;
pub const TYPE_UINT16: u8 = 3;
pub const TYPE_UINT32: u8 = 4;
pub const TYPE_UINT64: u8 = 5;
pub const TYPE_STRING: u8 = 6;
pub const TYPE_DOUBLE: u8 = 7;
pub const TYPE_IPV4: u8 = 8;
pub const TYPE_HASH16: u8 = 9;

// Servers (verified against aMule's ECCodes.abstract).
pub const OP_GET_SERVER_LIST: u8 = 0x2C;
pub const OP_SERVER_LIST: u8 = 0x2D;
pub const OP_SERVER_DISCONNECT: u8 = 0x2E;
pub const OP_SERVER_CONNECT: u8 = 0x2F;
pub const OP_SERVER_REMOVE: u8 = 0x30;
pub const OP_SERVER_ADD: u8 = 0x31;
pub const OP_SERVER_UPDATE_FROM_URL: u8 = 0x32;

pub const TAG_SERVER: u16 = 0x0500;
pub const TAG_SERVER_NAME: u16 = 0x0501;
pub const TAG_SERVER_DESC: u16 = 0x0502;
pub const TAG_SERVER_ADDRESS: u16 = 0x0503;
pub const TAG_SERVER_PING: u16 = 0x0504;
pub const TAG_SERVER_USERS: u16 = 0x0505;
pub const TAG_SERVER_USERS_MAX: u16 = 0x0506;
pub const TAG_SERVER_FILES: u16 = 0x0507;
pub const TAG_SERVER_PRIO: u16 = 0x0508;
pub const TAG_SERVER_FAILED: u16 = 0x0509;
pub const TAG_SERVER_STATIC: u16 = 0x050A;
pub const TAG_SERVER_IP: u16 = 0x050C;
pub const TAG_SERVER_PORT: u16 = 0x050D;
