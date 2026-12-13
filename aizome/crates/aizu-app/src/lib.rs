//! Aizu 合図 — Native Signal client for Aizome and Sekka.

pub mod app;
pub mod demo;
pub mod format;
pub mod instance;
pub mod links;
pub mod media;
pub mod qr;
pub mod state;
pub mod ui;

pub use app::AizuApp;
pub use state::{LaunchOptions, Msg};
