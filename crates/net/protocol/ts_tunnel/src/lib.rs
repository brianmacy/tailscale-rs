#![doc = include_str!("../README.md")]

mod config;
mod early;
mod endpoint;
mod handshake;
mod health;
mod ids;
mod load;
mod macs;
mod messages;
mod queue;
mod replay;
mod session;
mod time;

pub use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};

pub use crate::{
    config::{POST_QUANTUM_ONLY, PeerConfig, PeerId, Psk},
    endpoint::{Endpoint, Event, EventResult, RecvResult, SendResult},
    handshake::HANDSHAKE_RETRY_TIMEOUT,
    health::{Health, PendingHandshake},
    load::Source,
    messages::{data_receiver, is_handshake_initiation, is_handshake_retry},
    session::{OpenJob, Opened, RecvKey, SealJob, Sender, Until},
};
