use crate::error::ProxyError;
use std::collections::HashMap;
use std::net::TcpListener;
use std::time::Duration;

/// Represents a pre-bound listening socket inherited across `exec` during a zero-drop upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedFdSpec {
    pub bind_addr: String,
    pub fd: i32,
}

/// Parses `--inherited-fds` entries of the form `addr=fd` (e.g. `127.0.0.1:8080=4`).
pub fn parse_inherited_fd_specs(raw: &[String]) -> Result<Vec<InheritedFdSpec>, ProxyError> {
    let mut specs = Vec::with_capacity(raw.len());
    for item in raw {
        let (addr, fd_str) = item.split_once('=').ok_or_else(|| {
            ProxyError::InvalidConfig(format!(
                "invalid inherited-fd spec '{item}': expected '<addr>=<fd>'"
            ))
        })?;
        let fd = fd_str.trim().parse::<i32>().map_err(|e| {
            ProxyError::InvalidConfig(format!("invalid fd in inherited-fd spec '{item}': {e}"))
        })?;
        if fd < 3 {
            return Err(ProxyError::InvalidConfig(format!(
                "inherited fd {fd} must be >= 3 (cannot be stdin/stdout/stderr)"
            )));
        }
        specs.push(InheritedFdSpec {
            bind_addr: addr.trim().to_string(),
            fd,
        });
    }
    Ok(specs)
}

/// Reconstructs `std::net::TcpListener` instances from inherited file descriptors on Unix.
#[cfg(unix)]
pub fn adopt_inherited_listeners(
    specs: &[InheritedFdSpec],
) -> Result<HashMap<String, TcpListener>, ProxyError> {
    use std::os::unix::io::FromRawFd;

    let mut map = HashMap::with_capacity(specs.len());
    for spec in specs {
        // SAFETY: The caller (supervisor process) passed valid, open, non-stdio TCP listener FDs
        // across exec, and each FD is adopted exactly once here.
        let listener = unsafe { TcpListener::from_raw_fd(spec.fd) };
        listener
            .set_nonblocking(true)
            .map_err(|e| ProxyError::ListenerBind {
                addr: spec.bind_addr.clone(),
                source: e,
            })?;
        map.insert(spec.bind_addr.clone(), listener);
    }
    Ok(map)
}

#[cfg(not(unix))]
pub fn adopt_inherited_listeners(
    specs: &[InheritedFdSpec],
) -> Result<HashMap<String, TcpListener>, ProxyError> {
    if !specs.is_empty() {
        return Err(ProxyError::InvalidConfig(
            "inherited FDs are only supported on Unix platforms".to_string(),
        ));
    }
    Ok(HashMap::new())
}

/// Single-threaded pre-exec socket owner for zero-drop binary upgrades on Unix.
#[cfg(unix)]
pub struct SocketSupervisor {
    listeners: Vec<(String, TcpListener)>,
    drain_deadline: Duration,
}

#[cfg(unix)]
impl SocketSupervisor {
    pub fn new(drain_deadline: Duration) -> Self {
        Self {
            listeners: Vec::new(),
            drain_deadline,
        }
    }

    /// Binds a listening socket in the supervisor before spawning/execing the worker.
    pub fn bind(&mut self, addr: &str) -> Result<(), ProxyError> {
        let listener = TcpListener::bind(addr).map_err(|e| ProxyError::ListenerBind {
            addr: addr.to_string(),
            source: e,
        })?;
        listener
            .set_nonblocking(true)
            .map_err(|e| ProxyError::ListenerBind {
                addr: addr.to_string(),
                source: e,
            })?;
        self.listeners.push((addr.to_string(), listener));
        Ok(())
    }

    /// Returns `--inherited-fds` CLI arguments (`<addr>=<fd>`) for the bound sockets.
    pub fn inherited_fd_args(&self) -> Vec<String> {
        use std::os::unix::io::AsRawFd;
        self.listeners
            .iter()
            .map(|(addr, l)| format!("{addr}={}", l.as_raw_fd()))
            .collect()
    }

    pub fn drain_deadline(&self) -> Duration {
        self.drain_deadline
    }
}
