//! Small Kubernetes API used by the differential scenarios.

#![forbid(unsafe_code)]

#[path = "support/api.rs"]
mod api;
#[cfg(test)]
#[path = "../../pharos/tests/support/mod.rs"]
mod test_support;

use std::{collections::HashMap, convert::Infallible, io::Write as _, path::Path};

use api::{Body, full};
use bytes::Bytes;
use futures::StreamExt;
use http_body_util::{BodyExt, StreamBody};
use hyper::{Response, body::Frame};
use serde_json::{Value, json};
use tokio::net::TcpListener;

fn resources(name: &str) -> Option<(&'static str, &'static str, Vec<Value>)> {
    let result = match name {
        "services" => (
            "v1",
            "Service",
            vec![
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"web","namespace":"default","resourceVersion":"1","uid":"web","labels":{"app":"web"}},"spec":{"type":"ClusterIP","clusterIP":"10.96.0.10","clusterIPs":["10.96.0.10"],"externalIPs":["192.168.200.123"],"ports":[{"name":"http","protocol":"TCP","port":80}]}}),
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"test","namespace":"default","resourceVersion":"1","uid":"test","labels":{"app":"web"}},"spec":{"type":"ClusterIP","clusterIP":"None","externalIPs":["192.168.200.123"]}}),
                // KEP-563 §Proposal > Services: Dual-stack Services list both IP families.
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"dual","namespace":"default","resourceVersion":"1","uid":"dual","labels":{"app":"db"}},"spec":{"type":"ClusterIP","clusterIP":"10.96.0.11","clusterIPs":["10.96.0.11","fd00::11"],"ipFamilies":["IPv4","IPv6"],"ports":[{"name":"http","protocol":"TCP","port":80}]}}),
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"headless","namespace":"default","resourceVersion":"1","uid":"headless"},"spec":{"type":"ClusterIP","clusterIP":"None","clusterIPs":["None"],"ports":[{"name":"http","protocol":"TCP","port":8080}]}}),
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"alias","namespace":"default","resourceVersion":"1","uid":"alias"},"spec":{"type":"ExternalName","externalName":"target.example.test","ports":[{"name":"http","protocol":"TCP","port":80}]},"status":{"loadBalancer":{"ingress":[{"hostname":"destination.test"}]}}}),
                json!({"apiVersion":"v1","kind":"Service","metadata":{"name":"hidden","namespace":"other","resourceVersion":"1","uid":"hidden","labels":{"app":"web","tier":"hidden"}},"spec":{"type":"ClusterIP","clusterIP":"10.96.0.12","clusterIPs":["10.96.0.12"]}}),
            ],
        ),
        // KEP-1645 §Design Details > Importing Services: ServiceImport has type, IPs, ports.
        "serviceimports" => (
            "multicluster.x-k8s.io/v1alpha1",
            "ServiceImport",
            vec![
                json!({"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"web","namespace":"default","resourceVersion":"1","uid":"mc-web"},"spec":{"type":"ClusterSetIP","ips":["10.96.1.10","fd00::110"],"ports":[{"name":"http","protocol":"TCP","port":80}]}}),
                json!({"apiVersion":"multicluster.x-k8s.io/v1alpha1","kind":"ServiceImport","metadata":{"name":"headless","namespace":"default","resourceVersion":"1","uid":"mc-headless"},"spec":{"type":"Headless","ports":[{"name":"http","protocol":"TCP","port":8080}]}}),
            ],
        ),
        "pods" => (
            "v1",
            "Pod",
            vec![
                // KEP-563 §Proposal > Default Pod IP Selection: PodIPs[0] equals PodIP.
                json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"web-pod","namespace":"default","resourceVersion":"1","uid":"web-pod","labels":{"app":"web"}},"spec":{"containers":[]},"status":{"phase":"Running","podIP":"10.2.0.5","podIPs":[{"ip":"10.2.0.5"}]}}),
                json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"loopback-pod","namespace":"default","resourceVersion":"1","uid":"loopback-pod"},"spec":{"containers":[]},"status":{"phase":"Running","podIP":"127.0.0.1","podIPs":[{"ip":"127.0.0.1"}]}}),
                json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"other-pod","namespace":"other","resourceVersion":"1","uid":"other-pod","labels":{"app":"web"}},"spec":{"containers":[]},"status":{"phase":"Running","podIP":"10.2.0.6","podIPs":[{"ip":"10.2.0.6"}]}}),
                json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":"finished","namespace":"default","resourceVersion":"1","uid":"finished","labels":{"app":"web"}},"spec":{"containers":[]},"status":{"phase":"Succeeded","podIP":"10.2.0.7","podIPs":[{"ip":"10.2.0.7"}]}}),
            ],
        ),
        "namespaces" => (
            "v1",
            "Namespace",
            vec![
                json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"default","resourceVersion":"1","uid":"default","labels":{"team":"dns"}}}),
                json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"other","resourceVersion":"1","uid":"other","labels":{"team":"other"}}}),
            ],
        ),
        // KEP-752 §Proposal > EndpointSlice API: Each slice declares its address type.
        "endpointslices" => (
            "discovery.k8s.io/v1",
            "EndpointSlice",
            vec![
                json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"headless-1","namespace":"default","resourceVersion":"1","uid":"headless-1","labels":{"kubernetes.io/service-name":"headless"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[
                    {"addresses":["10.2.0.5"],"hostname":"named","zone":"us-west-2a","conditions":{"ready":true},"targetRef":{"kind":"Pod","name":"web-pod","namespace":"default"}},
                    {"addresses":["10.2.0.8"],"zone":"corp.example.com","conditions":{"ready":true},"targetRef":{"kind":"Pod","name":"backend-pod","namespace":"default"}},
                    {"addresses":["10.2.0.9"],"conditions":{"ready":true}}
                ]}),
                json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"web-1","namespace":"default","resourceVersion":"1","uid":"web-1","labels":{"kubernetes.io/service-name":"web","app":"web"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.2.0.10"],"conditions":{"ready":true}}]}),
                // KEP-1645 §Design Details > Tracking Endpoints: Slices name import, cluster.
                json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"mc-web","namespace":"default","resourceVersion":"1","uid":"mc-web","labels":{"multicluster.kubernetes.io/service-name":"web","multicluster.kubernetes.io/source-cluster":"east"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":80}],"endpoints":[{"addresses":["10.3.0.10"],"hostname":"web-0","conditions":{"ready":true}}]}),
                json!({"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSlice","metadata":{"name":"mc-headless","namespace":"default","resourceVersion":"1","uid":"mc-headless","labels":{"multicluster.kubernetes.io/service-name":"headless","multicluster.kubernetes.io/source-cluster":"east"}},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.3.0.11"],"hostname":"db-0","conditions":{"ready":true}}]}),
            ],
        ),
        _ => return None,
    };
    Some(result)
}

#[derive(Debug)]
enum Operator {
    In(Vec<String>),
    NotIn(Vec<String>),
    Exists,
    Missing,
}

#[derive(Debug)]
struct Requirement {
    key: String,
    op: Operator,
}

fn parse_selector(input: &str, fields: bool) -> Result<Vec<Requirement>, ()> {
    let mut parts = Vec::new();
    let (mut start, mut depth) = (0, 0usize);
    for (index, byte) in input.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1).ok_or(())?,
            b',' if depth == 0 => {
                parts.push(input[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(());
    }
    if !input.is_empty() {
        parts.push(input[start..].trim());
    }
    parts
        .into_iter()
        .map(|part| {
            let set = part
                .split_once(" notin ")
                .map(|(key, value)| (key, value, true))
                .or_else(|| {
                    part.split_once(" in ")
                        .map(|(key, value)| (key, value, false))
                });
            let (key, op) = if let Some((key, values, negate)) = set {
                if fields {
                    return Err(());
                }
                let values = values
                    .trim()
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    .ok_or(())?;
                let values: Vec<String> = values
                    .split(',')
                    .map(|value| value.trim().to_owned())
                    .collect();
                if values.iter().any(String::is_empty) {
                    return Err(());
                }
                (
                    key.trim(),
                    if negate {
                        Operator::NotIn(values)
                    } else {
                        Operator::In(values)
                    },
                )
            } else if let Some((key, value)) = part.split_once("!=") {
                (key.trim(), Operator::NotIn(vec![value.trim().to_owned()]))
            } else if let Some((key, value)) =
                part.split_once("==").or_else(|| part.split_once('='))
            {
                (key.trim(), Operator::In(vec![value.trim().to_owned()]))
            } else if !fields {
                if let Some(key) = part.strip_prefix('!') {
                    (key, Operator::Missing)
                } else {
                    (part, Operator::Exists)
                }
            } else {
                return Err(());
            };
            if key.is_empty()
                || key
                    .chars()
                    .any(|c| c.is_whitespace() || "!(),=".contains(c))
            {
                return Err(());
            }
            if fields
                && !matches!(
                    key,
                    "metadata.name"
                        | "metadata.namespace"
                        | "status.phase"
                        | "status.podIP"
                        | "spec.nodeName"
                )
            {
                return Err(());
            }
            Ok(Requirement {
                key: key.to_owned(),
                op,
            })
        })
        .collect()
}

fn matches_selector(item: &Value, requirements: &[Requirement], fields: bool) -> bool {
    requirements.iter().all(|requirement| {
        let value = if fields {
            requirement
                .key
                .split('.')
                .fold(item, |value, part| &value[part])
                .as_str()
        } else {
            item["metadata"]["labels"][requirement.key.as_str()].as_str()
        };
        match &requirement.op {
            Operator::In(values) => value.is_some_and(|value| values.iter().any(|v| v == value)),
            Operator::NotIn(values) => value.is_none_or(|value| values.iter().all(|v| v != value)),
            Operator::Exists => value.is_some(),
            Operator::Missing => value.is_none(),
        }
    })
}

fn decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            // RFC 3986 §2.1: A percent triplet represents one encoded data octet.
            b'%' => {
                let hex = bytes.get(index + 1..index + 3).ok_or(())?;
                result.push(
                    u8::from_str_radix(std::str::from_utf8(hex).map_err(|_| ())?, 16)
                        .map_err(|_| ())?,
                );
                index += 3;
            }
            b'+' => {
                result.push(b' ');
                index += 1;
            }
            byte => {
                result.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(result).map_err(|_| ())
}

fn query_params(query: &str) -> Result<HashMap<String, String>, ()> {
    query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            Ok((decode(key)?, decode(value)?))
        })
        .collect()
}

fn resource_path(path: &str) -> Option<(&str, Option<&str>)> {
    let (group, resource) = if let Some(path) = path.strip_prefix("/api/v1/") {
        (0, path)
    } else if let Some(path) = path.strip_prefix("/apis/discovery.k8s.io/v1/") {
        (1, path)
    } else {
        (
            2,
            path.strip_prefix("/apis/multicluster.x-k8s.io/v1alpha1/")?,
        )
    };
    let parts: Vec<_> = resource.split('/').collect();
    let (name, namespace) = match parts.as_slice() {
        [name] => (*name, None),
        ["namespaces", namespace, name] if *name != "namespaces" => (*name, Some(*namespace)),
        _ => return None,
    };
    if (group == 1 && name == "endpointslices")
        || (group == 2 && name == "serviceimports")
        || (group == 0 && matches!(name, "services" | "pods" | "namespaces"))
    {
        Some((name, namespace))
    } else {
        None
    }
}

fn discovery(path: &str) -> Option<Value> {
    let group = json!({"name":"discovery.k8s.io","versions":[{"groupVersion":"discovery.k8s.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"discovery.k8s.io/v1","version":"v1"}});
    let mcs = json!({"name":"multicluster.x-k8s.io","versions":[{"groupVersion":"multicluster.x-k8s.io/v1alpha1","version":"v1alpha1"}],"preferredVersion":{"groupVersion":"multicluster.x-k8s.io/v1alpha1","version":"v1alpha1"}});
    Some(match path {
        "/version" => json!({"major":"1","minor":"37","gitVersion":"v1.37.0"}),
        "/api" => json!({"kind":"APIVersions","apiVersion":"v1","versions":["v1"]}),
        "/apis" => json!({"kind":"APIGroupList","apiVersion":"v1","groups":[group,mcs]}),
        "/apis/multicluster.x-k8s.io" => {
            json!({"kind":"APIGroup","apiVersion":"v1","name":mcs["name"],"versions":mcs["versions"],"preferredVersion":mcs["preferredVersion"]})
        }
        "/apis/discovery.k8s.io" => {
            json!({"kind":"APIGroup","apiVersion":"v1","name":group["name"],"versions":group["versions"],"preferredVersion":group["preferredVersion"]})
        }
        "/api/v1" | "/apis/discovery.k8s.io/v1" | "/apis/multicluster.x-k8s.io/v1alpha1" => {
            let names: &[&str] = if path == "/api/v1" {
                &["services", "pods", "namespaces"]
            } else if path == "/apis/discovery.k8s.io/v1" {
                &["endpointslices"]
            } else {
                &["serviceimports"]
            };
            let entries: Vec<_> = names.iter().map(|name| json!({"name":name,"namespaced":*name != "namespaces","kind":resources(name).unwrap().1,"verbs":["get","list","watch"]})).collect();
            json!({"kind":"APIResourceList","apiVersion":"v1","groupVersion":if path == "/api/v1" {"v1"} else if path == "/apis/discovery.k8s.io/v1" {"discovery.k8s.io/v1"} else {"multicluster.x-k8s.io/v1alpha1"},"resources":entries})
        }
        _ => return None,
    })
}

fn api_path_exists(path: &str) -> bool {
    // RFC 9110 §15.5.5: Resolve fixture target existence before applying method policy.
    resource_path(path).is_some()
        || matches!(
            path,
            "/version"
                | "/api"
                | "/apis"
                | "/apis/multicluster.x-k8s.io"
                | "/apis/discovery.k8s.io"
                | "/api/v1"
                | "/apis/discovery.k8s.io/v1"
                | "/apis/multicluster.x-k8s.io/v1alpha1"
        )
}

fn response(status: u16, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(body)
        .unwrap()
}

fn api_response(path: &str, query: Option<&str>) -> Response<Body> {
    let Some((name, namespace)) = resource_path(path) else {
        return match discovery(path) {
            Some(body) => response(200, full(body.to_string())),
            // RFC 9110 §15.5.5: A 404 response indicates no current representation.
            None => response(
                404,
                full(
                    json!({"apiVersion":"v1","kind":"Status","reason":"NotFound","code":404})
                        .to_string(),
                ),
            ),
        };
    };
    let parsed = (|| {
        let query = query_params(query.unwrap_or_default())?;
        let labels = parse_selector(query.get("labelSelector").map_or("", String::as_str), false)?;
        let fields = parse_selector(query.get("fieldSelector").map_or("", String::as_str), true)?;
        Ok::<_, ()>((query, labels, fields))
    })();
    let Ok((query, labels, fields)) = parsed else {
        // RFC 9110 §15.5.1: A 400 response reports a request that cannot be processed.
        return response(
            400,
            full(
                json!({"apiVersion":"v1","kind":"Status","reason":"BadRequest","code":400})
                    .to_string(),
            ),
        );
    };
    let (api, kind, objects) = resources(name).unwrap();
    let objects: Vec<_> = objects
        .into_iter()
        .filter(|item| {
            namespace.is_none_or(|ns| item["metadata"]["namespace"].as_str() == Some(ns))
                && matches_selector(item, &labels, false)
                && matches_selector(item, &fields, true)
        })
        .collect();
    if query.get("watch").is_none_or(|watch| watch != "true") {
        return response(200, full(json!({"apiVersion":api,"kind":format!("{kind}List"),"metadata":{"resourceVersion":"1"},"items":objects}).to_string()));
    }
    let initial = query
        .get("sendInitialEvents")
        .is_some_and(|initial| initial == "true");
    let mut events = String::new();
    if initial {
        for object in objects {
            events.push_str(&format!("{}\n", json!({"type":"ADDED","object":object})));
        }
        events.push_str(&format!("{}\n", json!({"type":"BOOKMARK","object":{"apiVersion":api,"kind":kind,"metadata":{"resourceVersion":"1","annotations":{"k8s.io/initial-events-end":"true"}}}})));
    }
    // shortcut: fixtures never mutate; watches stay open until the API process exits.
    let first = futures::stream::iter(
        initial.then(|| Ok::<_, Infallible>(Frame::data(Bytes::from(events)))),
    );
    response(
        200,
        BodyExt::boxed(StreamBody::new(first.chain(futures::stream::pending()))),
    )
}

async fn bind_api(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port)).await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .ok_or("usage: differential <kubeconfig> <port>")?;
    let port = args.next().ok_or("missing port")?.parse::<u16>()?;
    if port == 0 || args.next().is_some() {
        return Err("invalid port or unexpected argument".into());
    }
    let listener = bind_api(port).await?;
    let url = format!("http://{}", listener.local_addr()?);
    let config = json!({"apiVersion":"v1","kind":"Config","clusters":[{"name":"fixture","cluster":{"server":url}}],"contexts":[{"name":"fixture","context":{"cluster":"fixture","user":"fixture"}}],"current-context":"fixture","users":[{"name":"fixture","user":{}}]});
    let path = Path::new(&path);
    let temporary = path.with_extension("tmp");
    let mut file = std::fs::File::create(&temporary)?;
    serde_json::to_writer(&mut file, &config)?;
    file.flush()?;
    std::fs::rename(temporary, path)?;
    api::serve(listener, api_path_exists, api_response).await
}

#[cfg(test)]
mod tests;
