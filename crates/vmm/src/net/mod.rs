// SPDX-License-Identifier: Apache-2.0
//! The network of a VM: the virtio-net device and what it is plugged into.

pub mod relay;
pub mod stream;
#[cfg(unix)]
mod unix;
#[cfg(target_os = "linux")]
pub use unix::open_switch;
mod user;

use crate::config::{Limits, NetBackend, NetSpec};
use spark_core::virtio::net::Net;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::thread::JoinHandle;
#[cfg(any(unix, test))]
use std::time::Duration;
use stream::Link;

/// MTU the device reports when the network has not said otherwise.
const DEFAULT_MTU: u16 = 1500;

/// Tells a backend thread to stop, and wakes it from its waits.
#[derive(Default)]
pub struct Stop {
    stopped: AtomicBool,
    lock: Mutex<()>,
    wake: Condvar,
    /// Ends whatever connection the backend is blocked on.
    hangup: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl Stop {
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Sleeps for `time`, or less when asked to stop. Returns true when
    /// stopping. Only the Unix socket backend waits to reconnect.
    #[cfg(any(unix, test))]
    pub fn sleep(&self, time: Duration) -> bool {
        let guard = self.lock.lock().unwrap();
        let _ = self
            .wake
            .wait_timeout_while(guard, time, |()| !self.stopped())
            .unwrap();
        self.stopped()
    }

    /// Registers how to end the connection now being served. Returns false,
    /// without registering, when the backend is already stopping.
    pub fn set_hangup(&self, hangup: Option<Box<dyn Fn() + Send + Sync>>) -> bool {
        let mut slot = self.hangup.lock().unwrap();
        if self.stopped() && hangup.is_some() {
            return false;
        }
        *slot = hangup;
        true
    }

    pub fn hangup(&self) {
        if let Some(hangup) = &*self.hangup.lock().unwrap() {
            hangup();
        }
    }

    fn stop(&self) {
        {
            let _guard = self.lock.lock().unwrap();
            self.stopped.store(true, Ordering::SeqCst);
            self.wake.notify_all();
        }
        self.hangup();
    }
}

pub use user::Helper;

/// Starts the helper process of a user-mode network before the VMM is
/// confined, for hosts where the confinement would otherwise extend to
/// it. Starts no thread. `None` when `spec` has no such network. `run_as`
/// is the identity a monitor started as root gives it.
pub fn launch_helper(
    spec: Option<&NetSpec>,
    run_as: Option<(u32, u32)>,
) -> Result<Option<Helper>, String> {
    match spec.map(|s| &s.backend) {
        Some(NetBackend::User { config }) => user::launch(config, run_as)
            .map(Some)
            .map_err(|e| format!("network: {e}")),
        _ => Ok(None),
    }
}

/// A VM's network device with its backend running.
pub struct Network {
    net: Arc<Net>,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Network {
    /// Creates the device and starts connecting it to its network. The VM
    /// starts whether or not the network is reachable yet, except that a
    /// user-mode network must have started (opened its published ports).
    pub fn start(spec: &NetSpec, limits: &Limits, helper: Option<Helper>) -> Result<Self, String> {
        let net = Arc::new(Net::new(
            spec.mac,
            DEFAULT_MTU,
            limits.network_bytes_per_second,
            limits.network_packets_per_second,
        ));
        let link = Link::new(net.clone());
        let stop = Arc::new(Stop::default());
        let thread = match &spec.backend {
            #[cfg(unix)]
            NetBackend::UnixStream { path } => {
                unix::spawn(path.clone(), link.clone(), stop.clone()).map_err(|e| e.to_string())
            }
            // A confined monitor opens no socket here: a relay process
            // its broker started is the switch's client (`relay.rs`).
            #[cfg(not(unix))]
            NetBackend::UnixStream { path } => match helper {
                Some(helper) => user::serve(helper, link.clone(), stop.clone()),
                None => user::launch_relay(path)
                    .and_then(|helper| user::serve(helper, link.clone(), stop.clone())),
            }
            .map_err(|e| e.to_string()),
            // A helper launched early has started already; one launched
            // here is waited for, so either way the guest never runs on a
            // network that did not start.
            NetBackend::User { config } => match helper {
                Some(helper) => {
                    user::serve(helper, link.clone(), stop.clone()).map_err(|e| e.to_string())
                }
                None => user::spawn(config, link.clone(), stop.clone()),
            },
        }
        .map_err(|e| format!("network: {e}"))?;
        Ok(Self {
            net,
            stop,
            thread: Some(thread),
        })
    }

    pub fn device(&self) -> Arc<Net> {
        self.net.clone()
    }

    /// Stops the backend and the device. Idempotent.
    pub fn shutdown(&mut self) {
        self.stop.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        self.net.shutdown();
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Parses `aa:bb:cc:dd:ee:ff`. The address must be unicast and not zero.
pub fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let mut mac = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut mac {
        let part = parts.next().ok_or("a MAC address has six bytes")?;
        if part.len() != 2 {
            return Err(format!("invalid MAC address byte {part:?}"));
        }
        *byte = u8::from_str_radix(part, 16)
            .map_err(|_| format!("invalid MAC address byte {part:?}"))?;
    }
    if parts.next().is_some() {
        return Err("a MAC address has six bytes".into());
    }
    if mac == [0; 6] || mac[0] & 1 != 0 {
        return Err("the MAC address must be unicast and not zero".into());
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_addresses_parse_strictly() {
        assert_eq!(
            parse_mac("02:aB:00:01:ff:10"),
            Ok([2, 0xab, 0, 1, 0xff, 0x10])
        );
        for bad in [
            "",
            "02:00:00:00:00",
            "02:00:00:00:00:01:02",
            "2:0:0:0:0:1",
            "02:00:00:00:00:zz",
            "00:00:00:00:00:00",
            "01:00:5e:00:00:01",
            "02-00-00-00-00-01",
        ] {
            assert!(parse_mac(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn stop_wakes_sleepers_and_hangs_up() {
        let stop = Arc::new(Stop::default());
        let hung = Arc::new(AtomicBool::new(false));
        let flag = hung.clone();
        assert!(stop.set_hangup(Some(Box::new(move || flag.store(true, Ordering::SeqCst)))));
        let sleeper = {
            let stop = stop.clone();
            std::thread::spawn(move || stop.sleep(Duration::from_secs(60)))
        };
        std::thread::sleep(Duration::from_millis(10));
        stop.stop();
        assert!(sleeper.join().unwrap());
        assert!(hung.load(Ordering::SeqCst));
        assert!(
            !stop.set_hangup(Some(Box::new(|| {}))),
            "too late to connect"
        );
    }
}
