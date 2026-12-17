pub mod admin;
pub mod cp_client;
pub mod error;
pub mod generation;
pub mod node;
pub mod pipeline;
pub mod supervisor;

pub use admin::{build_admin_router, AdminState};
pub use cp_client::ControlPlaneProxyClient;
pub use error::ProxyError;
pub use generation::{prepare_generation, ActiveGeneration, GenerationManager, InFlightGuard};
pub use node::{ProxyNode, ProxyNodeConfig};
pub use pipeline::serve_request;
