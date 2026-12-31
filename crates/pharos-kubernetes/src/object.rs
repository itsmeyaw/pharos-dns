//! Compact Kubernetes objects retained by the DNS store.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

use k8s_openapi::api::{core::v1, discovery::v1::EndpointSlice};

// RFC 5952 §4: keep the one text form of an IPv6 address, which reverse names also decode to.
fn canonical_ip(ip: String) -> String {
    match ip.parse::<Ipv6Addr>() {
        Ok(address) => address.to_string(),
        Err(_) => ip,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub name: String,
    pub protocol: String,
    pub port: i32,
}

impl Port {
    // Kubernetes DNS spec 1.1.0 §2.3.2 and KEP-752: only named, non-nil ports create SRV records.
    // KEP-1645 MCS DNS spec §§2.3.2, 2.4.2: Unnamed ports do not generate SRV records.
    pub fn has_srv(&self) -> bool {
        !self.name.is_empty() && self.port >= 0
    }

    // Kubernetes DNS spec 1.1.0 §2.4.2: a slice port without a number takes the named Service port's.
    pub fn or_service_port<'a>(&'a self, service: &'a [Port]) -> &'a Port {
        if self.port >= 0 {
            return self;
        }
        service
            .iter()
            .find(|port| port.name == self.name && port.protocol == self.protocol)
            .unwrap_or(self)
    }

    fn sentinel() -> Self {
        Self {
            name: String::new(),
            protocol: String::new(),
            port: -1,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub version: String,
    pub name: Arc<str>,
    pub namespace: Arc<str>,
    pub cluster_ips: Vec<String>,
    // Box<str> frees one word for the readiness policy without growing Service.
    pub service_type: Box<str>,
    pub external_name: String,
    pub ports: Vec<Port>,
    pub external_ips: Vec<String>,
    pub tolerate_unready_endpoints: bool,
}

impl Service {
    // Kubernetes DNS spec 1.1.0 §2.4: A headless Service has no ClusterIP.
    pub fn headless(&self) -> bool {
        self.cluster_ips.first().is_some_and(|ip| ip == "None")
    }
}

// Kubernetes DNS spec 1.1.0 §2.3-2.5: Service IPs, ports, and ExternalName supply DNS data.
impl From<v1::Service> for Service {
    fn from(input: v1::Service) -> Self {
        let spec = input.spec.unwrap_or_default();
        // Kubernetes DNS spec 1.1.0 §2.1: honor the unready-endpoint Service annotation.
        let tolerate_unready_endpoints = input
            .metadata
            .annotations
            .as_ref()
            .and_then(|annotations| {
                annotations.get("service.alpha.kubernetes.io/tolerate-unready-endpoints")
            })
            .is_some_and(|value| value == "true");
        let mut external_ips = spec.external_ips.unwrap_or_default();
        if let Some(ingress) = input
            .status
            .and_then(|s| s.load_balancer)
            .and_then(|lb| lb.ingress)
        {
            external_ips.extend(ingress.into_iter().map(|entry| {
                entry
                    .ip
                    .filter(|ip| !ip.is_empty())
                    .or(entry.hostname)
                    .unwrap_or_default()
            }));
        }
        // RFC 5952 §4: one text form per address, so PTR finds it and it is answered once.
        // RFC 4291 §2.5.5.2: an IPv4-mapped address stands for that IPv4 address.
        let mut seen = HashSet::new();
        external_ips.retain_mut(|entry| {
            // A load-balancer hostname stays as it is.
            let Ok(ip) = entry.parse::<IpAddr>() else {
                return true;
            };
            let ip = ip.to_canonical();
            *entry = ip.to_string();
            seen.insert(ip)
        });
        // KEP-563 §Proposal > CoreDNS Operation: Retain every Service IP for A and AAAA.
        // Kubernetes DNS spec 1.1.0 §2.3.3: PTR lookup finds a ClusterIP however it is spelled.
        let cluster_ips = spec
            .cluster_ips
            .filter(|ips| !ips.is_empty())
            .unwrap_or_else(|| vec![spec.cluster_ip.unwrap_or_default()])
            .into_iter()
            .map(canonical_ip)
            .collect();
        let mut ports: Vec<_> = spec
            .ports
            .unwrap_or_default()
            .into_iter()
            .map(|port| Port {
                name: port.name.unwrap_or_default(),
                protocol: port.protocol.unwrap_or_default(),
                port: port.port,
            })
            .collect();
        if ports.is_empty() {
            ports.push(Port::sentinel());
        }
        Self {
            version: input.metadata.resource_version.unwrap_or_default(),
            name: input.metadata.name.unwrap_or_default().into(),
            namespace: input.metadata.namespace.unwrap_or_default().into(),
            cluster_ips,
            service_type: spec.type_.unwrap_or_default().into_boxed_str(),
            external_name: spec.external_name.unwrap_or_default(),
            ports,
            external_ips,
            tolerate_unready_endpoints,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceImport {
    pub version: String,
    pub name: Arc<str>,
    pub namespace: Arc<str>,
    pub cluster_ips: Vec<String>,
    pub service_type: String,
    pub ports: Vec<Port>,
}

impl ServiceImport {
    // KEP-1645 §Design Details > Service Types: Type Headless is a headless Service.
    pub fn headless(&self) -> bool {
        self.service_type == "Headless"
    }
}

// KEP-1645 §Design Details > Importing Services: Import IPs, type, and ports.
impl From<kube::core::DynamicObject> for ServiceImport {
    fn from(input: kube::core::DynamicObject) -> Self {
        let spec = &input.data["spec"];
        let text = |value: &_| -> String {
            serde_json::Value::as_str(value)
                .unwrap_or_default()
                .to_owned()
        };
        Self {
            version: input.metadata.resource_version.unwrap_or_default(),
            name: input.metadata.name.unwrap_or_default().into(),
            namespace: input.metadata.namespace.unwrap_or_default().into(),
            cluster_ips: spec["ips"]
                .as_array()
                .into_iter()
                .flatten()
                .map(text)
                .collect(),
            service_type: text(&spec["type"]),
            ports: spec["ports"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|port| Port {
                    name: text(&port["name"]),
                    protocol: text(&port["protocol"]),
                    port: port["port"]
                        .as_i64()
                        .and_then(|p| i32::try_from(p).ok())
                        .unwrap_or_default(),
                })
                .collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointAddress {
    pub ip: String,
    pub hostname: String,
    pub target_ref_name: Box<str>,
    pub ready: bool,
}

impl EndpointAddress {
    // Kubernetes DNS spec 1.1.0 §2.1: Service policy can make an unready endpoint DNS-visible.
    // KEP-1672 §Design Details: Terminating endpoints are ready=false; DNS excludes them.
    pub fn dns_eligible(&self, tolerate_unready: bool) -> bool {
        self.ready || tolerate_unready
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoints {
    pub version: String,
    pub name: Arc<str>,
    pub namespace: Arc<str>,
    pub service_name: Arc<str>,
    pub addresses: Vec<EndpointAddress>,
    pub ports: Vec<Port>,
    /// Address-to-zone mappings, allocated only when zonal is enabled and a zone is present.
    pub zones: Option<Box<HashMap<String, String>>>,
}

// KEP-752 §Proposal > EndpointSlice API: Convert address type, endpoints, and ports.
impl From<EndpointSlice> for Endpoints {
    fn from(input: EndpointSlice) -> Self {
        Self::from_slice(input, false)
    }
}

impl Endpoints {
    pub fn from_slice_with_zones(input: EndpointSlice) -> Self {
        Self::from_slice(input, true)
    }

    // KEP-1672 §Scalability > object size: New condition fields arrive in the same slice.
    fn from_slice(input: EndpointSlice, with_zones: bool) -> Self {
        // KEP-752 §Proposal > EndpointSlice API: Associate the slice with its Service by label.
        let service_name = input
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get("kubernetes.io/service-name"))
            .map_or("", String::as_str)
            .into();
        // KEP-752 §Proposal > Endpoint Port: Slice ports apply to every endpoint.
        let mut ports: Vec<_> = input
            .ports
            .unwrap_or_default()
            .into_iter()
            .map(|port| Port {
                name: port.name.unwrap_or_default(),
                protocol: port.protocol.unwrap_or_default(),
                port: port.port.unwrap_or(-1),
            })
            .collect();
        if ports.is_empty() {
            ports.push(Port::sentinel());
        }
        let mut addresses = Vec::new();
        let mut zones: Option<Box<HashMap<String, String>>> = None;
        for endpoint in input.endpoints.unwrap_or_default() {
            // KEP-563 §Proposal: Accept IPv4 and IPv6 EndpointSlices.
            // KEP-752 §Proposal > EndpointSlice API: Accept only address types supported by DNS.
            if input.address_type != "IPv4" && input.address_type != "IPv6" {
                continue;
            }
            // KEP-1672 §Design Details: Treat unknown endpoint readiness as ready.
            // KEP-752 §Proposal > EndpointSlice API: Treat unknown endpoint readiness as ready.
            let ready = endpoint.conditions.and_then(|condition| condition.ready) != Some(false);
            // Kubernetes DNS spec 1.1.0 §2.1: Preserve an explicit slice hostname as identity.
            let hostname = endpoint.hostname.unwrap_or_default();
            let target_ref_name = endpoint
                .target_ref
                .and_then(|target| target.name)
                .filter(|name| name.len() < 64)
                .unwrap_or_default()
                .into_boxed_str();
            // KEP-563 §Proposal: Retain every address of a dual-stack backend endpoint.
            // KEP-752 §Proposal > EndpointSlice API: Retain every address of each endpoint.
            // Kubernetes DNS spec 1.1.0 §2.4.3: PTR lookup finds an address however it is spelled.
            for ip in endpoint.addresses.into_iter().map(canonical_ip) {
                // KEP-752 §Proposal > Zone (Per Endpoint): Retain endpoint zones.
                if let Some(zone) = endpoint.zone.as_ref().filter(|_| with_zones) {
                    zones
                        .get_or_insert_with(Default::default)
                        .insert(ip.clone(), zone.to_lowercase());
                }
                addresses.push(EndpointAddress {
                    ip,
                    hostname: hostname.clone(),
                    target_ref_name: target_ref_name.clone(),
                    ready,
                });
            }
        }
        Self {
            version: input.metadata.resource_version.unwrap_or_default(),
            name: input.metadata.name.unwrap_or_default().into(),
            namespace: input.metadata.namespace.unwrap_or_default().into(),
            service_name,
            addresses,
            ports,
            zones,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiClusterEndpoints {
    pub endpoints: Endpoints,
    pub import_name: Arc<str>,
    pub cluster_id: String,
}

impl From<EndpointSlice> for MultiClusterEndpoints {
    fn from(input: EndpointSlice) -> Self {
        let label = |key| {
            input
                .metadata
                .labels
                .as_ref()
                .and_then(|labels| labels.get(key))
                .cloned()
                .unwrap_or_default()
        };
        // KEP-1645 §Design Details > Tracking Endpoints: Read service and cluster labels.
        let import_name = label("multicluster.kubernetes.io/service-name").into();
        // KEP-1645 MCS DNS spec §2.4.1: endpoint names include their source cluster ID.
        // KEP-1645 §Design Details > Tracking Endpoints: Read source cluster from the label.
        let cluster_id = label("multicluster.kubernetes.io/source-cluster");
        Self {
            endpoints: Endpoints::from(input),
            import_name,
            cluster_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pod {
    pub version: String,
    pub name: Arc<str>,
    pub namespace: Arc<str>,
    pub labels: std::collections::BTreeMap<String, String>,
    pub ips: Vec<String>,
    pub deleting: bool,
}

// KEP-563 §Proposal > Awareness of Multiple IPs per Pod: Pod status tracks multiple IPs.
impl From<v1::Pod> for Pod {
    fn from(input: v1::Pod) -> Self {
        Self {
            version: input.metadata.resource_version.unwrap_or_default(),
            name: input.metadata.name.unwrap_or_default().into(),
            namespace: input.metadata.namespace.unwrap_or_default().into(),
            labels: input.metadata.labels.unwrap_or_default(),
            // KEP-563 §Proposal > Awareness of Multiple IPs per Pod: Retain all Pod IPs.
            ips: input
                .status
                .and_then(|status| status.pod_ips)
                .unwrap_or_default()
                .into_iter()
                .map(|ip| ip.ip)
                .collect(),
            deleting: input.metadata.deletion_timestamp.is_some(),
        }
    }
}

impl pharos_server::MetadataSource for Pod {
    fn get(&self, label: &str) -> Option<&str> {
        match label {
            "kubernetes/client-namespace" => Some(&self.namespace),
            "kubernetes/client-pod-name" => Some(&self.name),
            _ => self
                .labels
                .get(label.strip_prefix("kubernetes/client-label/")?)
                .map(String::as_str),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Namespace {
    pub version: String,
    pub name: Arc<str>,
}

impl From<v1::Namespace> for Namespace {
    fn from(input: v1::Namespace) -> Self {
        Self {
            version: input.metadata.resource_version.unwrap_or_default(),
            name: input.metadata.name.unwrap_or_default().into(),
        }
    }
}

#[cfg(test)]
mod tests;
