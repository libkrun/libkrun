pub static INIT_BINARY: &[u8] = include_bytes!(env!("KRUN_INIT_BINARY_PATH"));

#[cfg(all(feature = "ffi", feature = "krun"))]
compile_error!(
    "`ffi` and `krun` are alternative backends: `ffi` reaches libkrun through the \
     generated client, `krun` uses its Rust types directly"
);

#[cfg(not(any(feature = "ffi", feature = "krun")))]
compile_error!("enable `ffi` or `krun` to choose how this crate reaches libkrun");

pub(crate) mod config;
#[cfg(unix)]
pub(crate) mod control;
pub(crate) mod oci_schema;
pub use config::{ApplyError, Builder, Config, ConfigError, INIT_PATH, KERNEL_INIT_ARG};
#[cfg(unix)]
pub use control::{ControlError, Controller, ExecRequest, GuestFailureDetails, Process};
pub use krun_init_common::init_schema::{Mount, Resource};

#[cfg(all(feature = "ffi", unix))]
ffier::library_definition!("krun_init",
    library_tag = 2,
    primitives_prefix = "krun",
    trait ffier::builtins::PushStr = 1,
    trait ffier::builtins::Error = 2,
    enum krun_init_common::init_schema::Resource,
    crate::config::ConfigError = 3,
    crate::config::Config = 4,
    crate::config::Builder = 5,
    crate::config::ApplyError = 6,
    crate::control::ControlError = 7,
    crate::control::Controller = 8,
    crate::control::ExecRequest = 9,
    crate::control::Process = 10,
    Error for crate::config::ConfigError,
    Error for crate::config::ApplyError,
    Error for crate::control::ControlError,
);

#[cfg(all(feature = "ffi", not(unix)))]
ffier::library_definition!("krun_init",
    library_tag = 2,
    primitives_prefix = "krun",
    trait ffier::builtins::PushStr = 1,
    trait ffier::builtins::Error = 2,
    enum krun_init_common::init_schema::Resource,
    crate::config::ConfigError = 3,
    crate::config::Config = 4,
    crate::config::Builder = 5,
    crate::config::ApplyError = 6,
    Error for crate::config::ConfigError,
    Error for crate::config::ApplyError,
);

#[cfg(feature = "ffi")]
ffier::generate_bridge!(
    local = __ffier_krun_init_metadata,
    schema_output = "../../target/ffier-krun_init.json"
);
