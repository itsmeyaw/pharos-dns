#![forbid(unsafe_code)]
#![recursion_limit = "512"]

use stats_alloc::{INSTRUMENTED_SYSTEM, StatsAlloc};
use std::{
    alloc::System,
    sync::{Mutex, MutexGuard},
};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;
static SERIAL: Mutex<()> = Mutex::new(());

#[cfg(feature = "plugin-etcd")]
#[path = "allocations"]
mod etcd {
    #[path = "etcd_allocations.rs"]
    mod etcd_allocations;
}

#[cfg(feature = "plugin-k8s-external")]
#[path = "allocations"]
mod k8s_external {
    #[path = "k8s_external_headless_allocations.rs"]
    mod headless;
    #[path = "k8s_external_allocations.rs"]
    mod k8s_external_allocations;
}

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

// The libtest main thread still allocates after spawning the test thread (running-test map, timeout queue, blocking receive). Wait until it is parked so that cannot land inside a measured Region.
fn wait_for_harness_idle() {
    let path = format!("/proc/self/task/{}/stat", std::process::id());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    // proc_pid_stat(5): the state is the first field after the last ")" that ends the command name.
    while let Ok(stat) = std::fs::read_to_string(&path) {
        if stat
            .rsplit(") ")
            .next()
            .is_some_and(|rest| rest.starts_with('S'))
            || std::time::Instant::now() > deadline
        {
            return;
        }
        std::thread::yield_now();
    }
}

fn run_isolated(name: &str) -> bool {
    if std::env::var_os("PHAROS_ALLOCATION_CHILD").is_some() {
        wait_for_harness_idle();
        return false;
    }
    // ADR-0007: serialize isolated measurements, excluding harness allocations.
    let _serial = serial();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env("PHAROS_ALLOCATION_CHILD", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
    true
}

#[cfg(all(
    feature = "plugin-dynupdate",
    feature = "plugin-file",
    feature = "plugin-cache"
))]
#[path = "allocations/dynupdate_allocations.rs"]
mod dynupdate_allocations;

#[cfg(feature = "plugin-file")]
#[path = "allocations/file_allocations.rs"]
mod file_allocations;

#[cfg(feature = "plugin-auto")]
#[path = "allocations/auto_allocations.rs"]
mod auto_allocations;

#[cfg(feature = "plugin-azure")]
#[path = "allocations/azure_allocations.rs"]
mod azure_allocations;

#[cfg(feature = "plugin-secondary")]
#[path = "allocations/secondary_allocations.rs"]
mod secondary_allocations;

#[cfg(all(feature = "plugin-sign", feature = "plugin-whoami"))]
#[path = "allocations/sign_allocations.rs"]
mod sign_allocations;

#[path = "allocations"]
mod template {
    #[path = "template_allocations.rs"]
    mod cases;
}

#[cfg(feature = "plugin-kubernetes")]
#[path = "../../pharos/tests/support/mod.rs"]
mod support;

#[path = "allocations"]
mod acl {
    #[path = "acl_allocations.rs"]
    mod acl_allocations;
}

#[path = "allocations"]
mod whoami {
    #[path = "whoami_allocations.rs"]
    mod allocations;
}

#[path = "allocations"]
mod view {
    #[path = "view_acl_metrics_allocations.rs"]
    mod acl_metrics;
    #[path = "view_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod any {
    #[path = "any_allocations.rs"]
    mod any_allocations;
}

#[path = "allocations"]
mod erratic {
    #[path = "erratic_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod transfer {
    #[path = "transfer_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod tsig {
    #[path = "tsig_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod autopath {
    #[path = "autopath_allocations.rs"]
    mod autopath_allocations;
}

#[path = "allocations"]
mod bufsize {
    #[path = "bufsize_allocations.rs"]
    mod bufsize_allocations;
}

#[path = "allocations"]
mod cache {
    #[path = "cache_allocations.rs"]
    mod cache_allocations;
}

#[path = "allocations"]
mod cancel {
    #[path = "cancel_allocations.rs"]
    mod cancel_allocations;
}

#[path = "allocations"]
mod chaos {
    #[path = "chaos_allocations.rs"]
    mod chaos_allocations;
}

#[path = "allocations"]
mod dns64 {
    #[path = "dns64_allocations.rs"]
    mod dns64_allocations;
}

#[path = "allocations"]
mod dnssec {
    #[path = "dnssec_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod dnstap {
    #[path = "dnstap_allocations.rs"]
    mod dnstap_allocations;
}

#[path = "allocations"]
mod forward {
    #[path = "forward_allocations.rs"]
    mod forward_allocations;
}

#[path = "allocations"]
mod grpc {
    #[path = "grpc_allocations.rs"]
    mod grpc_allocations;
}

#[path = "allocations"]
mod nomad {
    #[path = "nomad_allocations.rs"]
    mod nomad_allocations;
}

#[path = "allocations"]
mod header {
    #[path = "header_allocations.rs"]
    mod header_allocations;
}

#[path = "allocations"]
mod hosts {
    #[path = "hosts_allocations.rs"]
    mod hosts_allocations;
}

#[path = "allocations"]
mod kubernetes {
    #[path = "kubernetes_allocations.rs"]
    mod kubernetes_allocations;
    #[path = "kubernetes_large_allocations.rs"]
    mod kubernetes_large_allocations;
    #[path = "kubernetes_services.rs"]
    mod kubernetes_services;
}

#[path = "allocations"]
mod loadbalance {
    #[path = "loadbalance_allocations.rs"]
    mod loadbalance_allocations;
    #[path = "loadbalance_cname_allocations.rs"]
    mod loadbalance_cname_allocations;
}

#[path = "allocations"]
mod local {
    #[path = "local_allocations.rs"]
    mod local_allocations;
}

#[path = "allocations"]
mod log {
    #[path = "log_format.rs"]
    mod log_format;
}

#[path = "allocations"]
mod gotemplate {
    #[path = "gotemplate_allocations.rs"]
    mod gotemplate_allocations;
}

#[path = "allocations"]
mod expression {
    #[path = "expression_allocations.rs"]
    mod expression_allocations;
}

#[path = "allocations"]
mod minimal {
    #[path = "minimal_allocations.rs"]
    mod minimal_allocations;
}

#[cfg(all(
    feature = "plugin-geoip",
    feature = "plugin-metadata",
    feature = "plugin-whoami"
))]
#[path = "allocations"]
mod geoip {
    #[path = "geoip_allocations.rs"]
    mod cases;
}

#[path = "allocations"]
mod nsid {
    #[path = "nsid_allocations.rs"]
    mod nsid_allocations;
}

#[path = "allocations"]
mod trace {
    #[path = "trace_allocations.rs"]
    mod trace_allocations;
}

#[path = "allocations"]
mod proxy {
    #[path = "proxy_allocations.rs"]
    mod proxy_allocations;
    #[path = "proxy_https_allocations.rs"]
    mod proxy_https_allocations;
    #[path = "proxy_tcp_allocations.rs"]
    mod proxy_tcp_allocations;
}

#[path = "allocations"]
mod rewrite {
    #[path = "rewrite_allocations.rs"]
    mod rewrite_allocations;
    #[path = "rewrite_regex_allocations.rs"]
    mod rewrite_regex_allocations;
}

#[path = "allocations"]
mod server {
    #[path = "server_allocations.rs"]
    mod server_allocations;
}

#[path = "allocations"]
mod siit {
    #[path = "siit_allocations.rs"]
    mod siit_allocations;
}
