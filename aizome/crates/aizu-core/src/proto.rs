#[allow(clippy::all, dead_code)]
pub mod signalservice {
    include!(concat!(env!("OUT_DIR"), "/signalservice.rs"));
}

#[allow(clippy::all, dead_code)]
pub mod ringrtc_v4 {
    include!(concat!(env!("OUT_DIR"), "/ringrtc_v4.rs"));
}

#[allow(clippy::all, dead_code)]
pub mod group_call {
    include!(concat!(env!("OUT_DIR"), "/group_call.rs"));
}
