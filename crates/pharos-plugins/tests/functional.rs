#![forbid(unsafe_code)]
#![recursion_limit = "512"]

#[cfg(feature = "plugin-dynupdate")]
#[path = "functional/dynupdate.rs"]
mod dynupdate;

#[cfg(feature = "plugin-on")]
#[path = "functional/on_setup.rs"]
mod on_setup;

#[cfg(feature = "plugin-sign")]
#[path = "functional/sign.rs"]
mod sign;

#[cfg(all(feature = "plugin-sign", feature = "plugin-dnssec"))]
#[path = "functional/canonical_types.rs"]
mod canonical_types;

#[cfg(feature = "plugin-auto")]
#[path = "functional/auto.rs"]
mod auto;

#[cfg(feature = "plugin-clouddns")]
#[path = "functional/clouddns.rs"]
mod clouddns;

#[cfg(feature = "plugin-etcd")]
#[path = "functional/etcd.rs"]
mod etcd;

#[cfg(feature = "plugin-file")]
#[path = "functional/file.rs"]
mod file;

#[cfg(feature = "plugin-route53")]
#[path = "functional/route53.rs"]
mod route53;

#[cfg(feature = "plugin-file")]
#[path = "functional/file_coredns.rs"]
mod file_coredns;

#[cfg(feature = "plugin-k8s-external")]
#[path = "functional/k8s_external_setup.rs"]
mod k8s_external_setup;

#[cfg(feature = "plugin-k8s-external")]
#[path = "functional/k8s_external_coredns.rs"]
mod k8s_external_coredns;

#[path = "functional/erratic.rs"]
mod erratic;

#[cfg(feature = "plugin-nomad")]
#[path = "functional/nomad.rs"]
mod nomad;

#[cfg(feature = "plugin-template")]
#[path = "functional/template.rs"]
mod template;

#[cfg(feature = "plugin-template")]
#[path = "functional/template_behavior.rs"]
mod template_behavior;

#[cfg(feature = "plugin-template")]
#[path = "functional/template_coredns.rs"]
mod template_coredns;

#[cfg(feature = "plugin-template")]
#[path = "functional/template_cname.rs"]
mod template_cname;

#[cfg(feature = "plugin-template")]
#[path = "functional/template_metrics.rs"]
mod template_metrics;

#[cfg(feature = "plugin-kubernetes")]
#[path = "../../pharos/tests/support/mod.rs"]
mod support;

#[path = "functional"]
mod acl {
    #[path = "acl_metrics.rs"]
    mod acl_metrics;
    #[path = "acl_setup.rs"]
    mod acl_setup;
    #[path = "acl.rs"]
    mod cases;
}

#[path = "functional"]
mod any {
    #[path = "any.rs"]
    mod cases;
}

#[path = "functional"]
mod transfer {
    #[path = "transfer.rs"]
    mod cases;
    #[path = "transfer_setup.rs"]
    mod setup;
}

#[path = "functional"]
mod view {
    #[path = "view.rs"]
    mod cases;
    #[path = "view_filter.rs"]
    mod filter;
    #[path = "view_plugin_metrics.rs"]
    mod plugin_metrics;
    #[path = "view_routing.rs"]
    mod routing;
}

#[path = "functional"]
mod tsig {
    #[path = "tsig.rs"]
    mod cases;
}

#[path = "functional"]
mod autopath {
    #[path = "autopath_setup.rs"]
    mod autopath_setup;
    #[path = "autopath.rs"]
    mod cases;
}

#[path = "functional"]
mod bind {
    #[path = "bind_listener.rs"]
    mod bind_listener;
    #[path = "bind_setup.rs"]
    mod bind_setup;
}

#[path = "functional"]
mod bufsize {
    #[path = "bufsize.rs"]
    mod cases;
}

#[path = "functional"]
mod cache {
    #[path = "cache_metrics.rs"]
    mod cache_metrics;
    #[path = "cache_setup.rs"]
    mod cache_setup;
    #[path = "cache_stale.rs"]
    mod cache_stale;
    #[path = "cache.rs"]
    mod cases;
}

#[path = "functional"]
mod cancel {
    #[path = "cancel_outcomes.rs"]
    mod cancel_outcomes;
    #[path = "cancel_setup.rs"]
    mod cancel_setup;
}

#[path = "functional"]
mod chaos {
    #[path = "chaos.rs"]
    mod cases;
}

#[path = "functional"]
mod debug {
    #[path = "debug_setup.rs"]
    mod debug_setup;
}

#[path = "functional"]
mod dns64 {
    #[path = "dns64.rs"]
    mod cases;
    #[path = "dns64_setup.rs"]
    mod dns64_setup;
}

#[path = "functional"]
mod dnssec {
    #[path = "dnssec.rs"]
    mod cases;
    #[path = "dnssec_extra.rs"]
    mod extra;
    #[path = "dnssec_metrics.rs"]
    mod metrics;
    #[path = "dnssec_more.rs"]
    mod more;
    #[path = "dnssec_setup.rs"]
    mod setup;
}

#[path = "functional"]
mod errors {
    #[path = "errors_outcomes.rs"]
    mod errors_outcomes;
    #[path = "errors_setup.rs"]
    mod errors_setup;
}

#[cfg(any(feature = "plugin-forward", feature = "plugin-grpc"))]
#[path = "support/signed_relay.rs"]
mod signed_relay;

#[path = "functional"]
mod forward {
    #[path = "forward.rs"]
    mod cases;
    #[path = "forward_debug.rs"]
    mod forward_debug;
    #[path = "forward_ported.rs"]
    mod forward_ported;
    #[path = "forward_quic.rs"]
    mod forward_quic;
    #[path = "forward_tls.rs"]
    mod forward_tls;
}

#[path = "functional"]
mod header {
    #[path = "header.rs"]
    mod cases;
}

#[path = "functional"]
mod health {
    #[path = "health.rs"]
    mod cases;
    #[path = "health_setup.rs"]
    mod health_setup;
}

#[path = "functional"]
mod hosts {
    #[path = "hosts.rs"]
    mod cases;
    #[path = "hosts_ported.rs"]
    mod hosts_ported;
    #[path = "hosts_reload.rs"]
    mod hosts_reload;
    #[path = "hosts_setup.rs"]
    mod hosts_setup;
}

#[path = "functional"]
mod kubernetes {
    #[path = "kubernetes_conformance.rs"]
    mod kubernetes_conformance;
    #[path = "kubernetes_coredns_handler.rs"]
    mod kubernetes_coredns_handler;
    #[path = "kubernetes_coredns_ns_reverse.rs"]
    mod kubernetes_coredns_ns_reverse;
    #[path = "kubernetes_coredns_records.rs"]
    mod kubernetes_coredns_records;
    #[path = "kubernetes_lifecycle.rs"]
    mod kubernetes_lifecycle;
    #[path = "kubernetes_setup.rs"]
    mod kubernetes_setup;
    #[path = "kubernetes_visibility.rs"]
    mod kubernetes_visibility;
}

#[path = "functional"]
mod loadbalance {
    #[path = "loadbalance.rs"]
    mod cases;
    #[path = "loadbalance_prefer.rs"]
    mod loadbalance_prefer;
    #[path = "loadbalance_relocation.rs"]
    mod loadbalance_relocation;
    #[path = "loadbalance_setup.rs"]
    mod loadbalance_setup;
    #[path = "loadbalance_weighted.rs"]
    mod loadbalance_weighted;
}

#[path = "functional"]
mod local {
    #[path = "local.rs"]
    mod cases;
    #[path = "local_debug.rs"]
    mod local_debug;
}

#[cfg(feature = "plugin-geoip")]
#[path = "functional"]
mod geoip {
    #[path = "geoip.rs"]
    mod cases;
}

#[path = "functional"]
mod log {
    #[path = "log_outcomes.rs"]
    mod log_outcomes;
    #[path = "log_setup.rs"]
    mod log_setup;
}

#[path = "functional"]
mod r#loop {
    #[path = "loop_setup.rs"]
    mod loop_setup;
}

#[path = "functional"]
mod metadata {
    #[path = "metadata_collection.rs"]
    mod metadata_collection;
    #[path = "metadata_setup.rs"]
    mod metadata_setup;
}

#[path = "functional"]
mod minimal {
    #[path = "minimal.rs"]
    mod cases;
}

#[path = "functional"]
mod multisocket {
    #[path = "multisocket_setup.rs"]
    mod multisocket_setup;
}

#[path = "functional"]
mod nsid {
    #[path = "nsid.rs"]
    mod cases;
}

#[path = "functional"]
mod trace {
    #[path = "trace.rs"]
    mod cases;
}

#[path = "functional"]
mod pprof {
    #[path = "pprof_setup.rs"]
    mod pprof_setup;
}

#[path = "functional"]
mod prometheus {
    #[path = "prometheus.rs"]
    mod cases;
    #[path = "prometheus_setup.rs"]
    mod prometheus_setup;
    #[path = "prometheus_tls.rs"]
    mod prometheus_tls;
}

#[path = "functional"]
mod proxy {
    #[path = "proxy.rs"]
    mod cases;
    #[path = "proxy_https.rs"]
    mod proxy_https;
    #[path = "proxy_quic.rs"]
    mod proxy_quic;
    #[path = "proxy_throughput.rs"]
    mod proxy_throughput;
    #[path = "proxy_tls.rs"]
    mod proxy_tls;
}

#[path = "functional"]
mod ready {
    #[path = "ready.rs"]
    mod cases;
    #[path = "ready_setup.rs"]
    mod ready_setup;
}

#[path = "functional"]
mod registry {
    #[path = "registry.rs"]
    mod cases;
}

#[path = "functional"]
mod reload {
    #[path = "reload_setup.rs"]
    mod reload_setup;
}

#[path = "functional"]
mod rewrite {
    #[path = "rewrite.rs"]
    mod cases;
    #[path = "rewrite_cname_port.rs"]
    mod rewrite_cname_port;
    #[path = "rewrite_edns_port.rs"]
    mod rewrite_edns_port;
    #[path = "rewrite_setup.rs"]
    mod rewrite_setup;
}

#[path = "functional"]
mod root {
    #[path = "root_setup.rs"]
    mod root_setup;
}

#[path = "functional"]
mod server {
    #[path = "server.rs"]
    mod cases;
}

#[cfg(all(feature = "plugin-dnstap", feature = "plugin-whoami"))]
#[path = "functional/dnstap.rs"]
mod dnstap;

#[path = "functional"]
mod grpc {
    #[path = "grpc.rs"]
    mod cases;
}

#[path = "functional"]
mod grpc_server {
    #[path = "grpc_server_setup.rs"]
    mod grpc_server_setup;
}

#[path = "functional"]
mod quic {
    #[path = "quic_setup.rs"]
    mod quic_setup;
}

#[path = "functional"]
mod shed {
    #[path = "shed_setup.rs"]
    mod shed_setup;
    #[path = "shed_udp.rs"]
    mod shed_udp;
}

#[path = "functional"]
mod siit {
    #[path = "siit.rs"]
    mod cases;
    #[path = "siit_setup.rs"]
    mod siit_setup;
}

#[path = "functional"]
mod https {
    #[path = "https_setup.rs"]
    mod https_setup;
}

#[path = "functional"]
mod https3 {
    #[path = "https3_setup.rs"]
    mod https3_setup;
}

#[path = "functional"]
mod proxyproto {
    #[path = "proxyproto_setup.rs"]
    mod proxyproto_setup;
}

#[path = "functional"]
mod tls {
    #[path = "tls_setup.rs"]
    mod tls_setup;
}

#[path = "functional"]
mod timeouts {
    #[path = "timeouts_setup.rs"]
    mod timeouts_setup;
    #[path = "timeouts_tcp.rs"]
    mod timeouts_tcp;
}

#[path = "functional"]
mod whoami {
    #[path = "whoami.rs"]
    mod cases;
}

#[cfg(all(
    feature = "plugin-file",
    feature = "plugin-tls",
    feature = "plugin-transfer"
))]
#[path = "functional/xot.rs"]
mod xot;
