#[cfg(test)]
mod tests {
    use super::{Store, clock, next_serial};
    use crate::object::{Endpoints, Namespace, Pod, Service};
    use k8s_openapi::api::{core::v1, discovery::v1::EndpointSlice};
    use serde_json::json;

    #[test]
    fn external_serial_tracks_service_updates_without_changing_internal_serial() {
        let store = Store::default();
        let mut item = service("10.0.0.1");
        item.version = "1".into();
        store.apply_service(item.clone());
        store.0.write().unwrap().serial = 1;
        store.0.write().unwrap().external_serial = 1;
        item.version = "2".into();
        item.external_ips = vec!["192.0.2.2".into()];
        store.apply_service(item);
        store.with_read(|index| {
            assert_ne!(index.external_serial(), 1);
            assert_eq!(index.serial(), 1);
        });
    }

    #[test]
    fn external_serial_tracks_service_updates_after_relist() {
        let store = Store::default();
        let mut item = service("10.0.0.1");
        item.version = "1".into();
        store.replace_services(vec![item.clone()]);
        item.version = "2".into();
        item.external_ips = vec!["192.0.2.2".into()];
        store.replace_services(vec![item]);
        assert_ne!(store.with_read(|index| index.external_serial()), 0);
    }

    #[test]
    fn change_signals_do_not_depend_on_serial_advancing() {
        let store = Store::default();
        let mut changes = store.subscribe_changes();
        let mut old = service("10.0.0.1");
        old.version = "1".into();
        store.apply_service(old.clone());
        let mut same_second = false;
        for version in 2..10 {
            let first = *changes.borrow_and_update();
            let serial = store.with_read(|index| index.serial());
            old.version = version.to_string();
            old.external_name = format!("changed{version}.example");
            store.apply_service(old.clone());
            assert!(changes.has_changed().unwrap());
            assert_ne!(changes.borrow_and_update().internal, first.internal);
            if store.with_read(|index| index.serial()) == serial {
                same_second = true;
                break;
            }
        }
        assert!(same_second);
        old.version = "metadata-only".into();
        store.apply_service(old);
        assert!(!changes.has_changed().unwrap());
    }

    #[test]
    fn multicluster_change_has_separate_signal() {
        let store = Store::default();
        let mut changes = store.subscribe_changes();
        let mut import = crate::object::ServiceImport {
            version: "1".into(),
            name: "web".into(),
            namespace: "prod".into(),
            cluster_ips: vec![],
            service_type: "Headless".into(),
            ports: vec![],
        };
        store.apply_service_import(import.clone());
        let first = *changes.borrow_and_update();
        import.version = "2".into();
        import.service_type = "ClusterSetIP".into();
        store.apply_service_import(import);
        let second = *changes.borrow_and_update();
        assert_eq!(first.internal, second.internal);
        assert_ne!(first.multicluster, second.multicluster);
    }

    // RFC 1034 §4.3.5: data that changes after a Zone Transfer gets a greater serial.
    #[test]
    fn a_transferred_serial_is_never_reused_for_changed_data() {
        let store = Store::default();
        let mut item = service("10.0.0.1");
        // Ahead of the clock, as after a transfer and a change within one second.
        let ahead = clock() + 1000;
        store.0.write().unwrap().serial = ahead;
        let mut change = |version: &str| {
            item.version = version.into();
            item.external_name = format!("{version}.example");
            store.apply_service(item.clone());
            store.with_read(|index| index.serial())
        };
        assert_eq!(change("1"), ahead, "no Secondary Server holds it yet");
        assert_eq!(store.with_read(|index| index.transfer_serial()), ahead);
        assert_eq!(change("2"), ahead + 1);
        assert_eq!(change("3"), ahead + 1);
    }

    // RFC 1982 §3.2: serial order, not integer order, also across u32::MAX.
    #[test]
    fn serial_order_holds_across_the_u32_wrap() {
        // The clock has wrapped, so it is the newer value.
        assert_eq!(next_serial(u32::MAX, false, 5), 5);
        assert_eq!(next_serial(u32::MAX, true, 5), 5);
        // A serial ahead of the clock steps across u32::MAX and stays ahead.
        assert_eq!(next_serial(u32::MAX, false, u32::MAX - 100), u32::MAX);
        assert_eq!(next_serial(u32::MAX, true, u32::MAX - 100), 1);
        assert_eq!(next_serial(1, true, u32::MAX - 100), 2);
        // A new store takes the clock, also one above 2^31.
        assert_eq!(next_serial(0, false, (1 << 31) + 5), (1 << 31) + 5);
    }

    #[test]
    fn dns_changes_ignored_by_coredns_serial_advance_it() {
        let store = Store::default();
        let mut changes = store.subscribe_changes();
        let mut item = service("10.0.0.1");
        item.version = "1".into();
        store.apply_service(item.clone());
        store.0.write().unwrap().serial = 1;
        changes.borrow_and_update();
        item.version = "2".into();
        item.cluster_ips = vec!["10.0.0.2".into()];
        store.apply_service(item);
        assert!(changes.has_changed().unwrap());
        assert_ne!(store.with_read(|i| i.serial()), 1);
        changes.borrow_and_update();
        store.0.write().unwrap().serial = 1;
        store.apply_namespace(Namespace {
            name: "prod".into(),
            version: "1".into(),
        });
        assert!(changes.has_changed().unwrap());
        assert_ne!(store.with_read(|i| i.serial()), 1);
    }

    #[test]
    fn namespace_membership_changes_advance_required_namespace_serial() {
        let store = Store::new(&[], true);
        let namespace = Namespace {
            name: "prod".into(),
            version: "1".into(),
        };
        store.apply_namespace(namespace.clone());
        assert_ne!(store.with_read(|index| index.serial()), 0);
        store.0.write().unwrap().serial = 1;
        store.delete_namespace("prod");
        assert_ne!(store.with_read(|index| index.serial()), 1);

        store.0.write().unwrap().serial = 1;
        store.replace_namespaces(vec![namespace]);
        assert_ne!(store.with_read(|index| index.serial()), 1);
    }

    #[test]
    fn endpoint_readiness_and_service_annotation_changes_are_dns_changes() {
        let store = Store::default();
        let mut service_obj = service("None");
        service_obj.version = "1".into();
        store.apply_service(service_obj.clone());
        store.0.write().unwrap().serial = 1;
        service_obj.version = "2".into();
        service_obj.tolerate_unready_endpoints = true;
        store.apply_service(service_obj);
        assert_ne!(store.with_read(|index| index.serial()), 1);

        let external = Store::default();
        let mut service_obj = service("None");
        service_obj.version = "1".into();
        external.apply_service(service_obj.clone());
        external.0.write().unwrap().external_serial = 1;
        service_obj.version = "2".into();
        service_obj.tolerate_unready_endpoints = true;
        external.apply_service(service_obj);
        assert_ne!(external.with_read(|index| index.external_serial()), 1);

        let mut endpoints = slice("slice", "192.0.2.1");
        store.apply_endpoints(endpoints.clone());
        store.0.write().unwrap().serial = 1;
        endpoints.version = "2".into();
        endpoints.addresses[0].ready = false;
        store.apply_endpoints(endpoints);
        assert_ne!(store.with_read(|index| index.serial()), 1);
    }

    #[test]
    fn multicluster_ips_and_endpoint_pod_names_advance_the_serial() {
        let store = Store::default();
        let mut changes = store.subscribe_changes();
        let mut import = crate::object::ServiceImport {
            version: "1".into(),
            name: "web".into(),
            namespace: "prod".into(),
            cluster_ips: vec!["10.0.0.1".into()],
            service_type: "ClusterSetIP".into(),
            ports: vec![],
        };
        store.apply_service_import(import.clone());
        store.0.write().unwrap().multicluster_serial = 1;
        changes.borrow_and_update();
        import.version = "2".into();
        import.cluster_ips[0] = "10.0.0.2".into();
        store.apply_service_import(import);
        assert!(changes.has_changed().unwrap());
        assert_ne!(store.with_read(|i| i.multicluster_serial()), 1);

        let mut endpoints = slice("one", "10.0.1.1");
        endpoints.version = "1".into();
        store.apply_endpoints(endpoints.clone());
        store.0.write().unwrap().serial = 1;
        changes.borrow_and_update();
        endpoints.version = "2".into();
        endpoints.addresses[0].target_ref_name = "renamed-pod".into();
        store.apply_endpoints(endpoints);
        assert!(changes.has_changed().unwrap());
        assert_ne!(store.with_read(|i| i.serial()), 1);
    }

    #[test]
    fn transfer_lists_only_visible_services_and_imports() {
        let store = Store::new(&["prod".into()], false);
        store.apply_service(service("10.0.0.1"));
        let mut hidden = service("10.0.0.2");
        hidden.namespace = "hidden".into();
        store.apply_service(hidden);
        let import = |namespace: &str| crate::object::ServiceImport {
            version: "1".into(),
            name: "web".into(),
            namespace: namespace.into(),
            cluster_ips: vec![],
            service_type: "Headless".into(),
            ports: vec![],
        };
        store.apply_service_import(import("prod"));
        store.apply_service_import(import("hidden"));
        store.with_read(|index| {
            assert_eq!(index.services().len(), 1);
            assert_eq!(index.service_imports().len(), 1);
        });
    }

    #[test]
    fn external_transfer_visits_services_and_endpoints_in_hidden_namespaces() {
        let store = Store::new(&["prod".into()], false);
        let mut hidden = service("10.0.0.2");
        hidden.namespace = "hidden".into();
        store.apply_service(hidden);
        let mut ep = slice("one", "10.0.1.2");
        ep.namespace = "hidden".into();
        store.apply_endpoints(ep);
        store.with_read(|index| {
            assert_eq!(index.services_unfiltered().count(), 1);
            assert_eq!(index.endpoints_unfiltered("hidden", "web").count(), 1);
            assert!(index.services().is_empty());
            assert_eq!(index.endpoints("hidden", "web").count(), 0);
        });
    }

    #[test]
    fn namespace_exposure_requires_presence_and_configuration() {
        let store = Store::new(&["prod".into()], false);
        for name in ["prod", "hidden"] {
            store.apply_namespace(Namespace {
                name: name.into(),
                version: "1".into(),
            });
        }
        store.with_read(|index| {
            assert!(index.namespace_exposed("prod"));
            assert!(!index.namespace_exposed("hidden"));
            assert!(!index.namespace_exposed("absent"));
        });
    }

    #[test]
    fn service_snapshot_retains_ordered_data_and_requires_exposed_namespace() {
        let store = Store::new(&["prod".into()], false);
        let mut old = service("10.0.0.1");
        old.external_ips = vec!["192.0.2.1".into(), "old.example".into(), "192.0.2.2".into()];
        store.apply_service(old.clone());
        assert!(
            store
                .with_read(|index| index.service_snapshot("prod", "web"))
                .is_none()
        );
        store.apply_namespace(Namespace {
            name: "prod".into(),
            version: "1".into(),
        });
        store.apply_namespace(Namespace {
            name: "hidden".into(),
            version: "1".into(),
        });
        let mut hidden = old.clone();
        hidden.namespace = "hidden".into();
        store.apply_service(hidden);
        let snapshot = store.with_read(|index| {
            assert!(index.service_snapshot("hidden", "web").is_none());
            assert!(index.service_snapshot("prod", "missing").is_none());
            let first = index.service_snapshot("prod", "web").unwrap();
            let second = index.service_snapshot("prod", "web").unwrap();
            assert!(std::sync::Arc::ptr_eq(&first, &second));
            first
        });
        old.external_ips = vec!["new.example".into()];
        store.apply_service(old);
        assert_eq!(
            snapshot.external_ips,
            ["192.0.2.1", "old.example", "192.0.2.2"]
        );
        assert_eq!(
            store.with_read(|index| index
                .service_snapshot("prod", "web")
                .unwrap()
                .external_ips
                .clone()),
            ["new.example"]
        );
    }

    #[test]
    fn external_reverse_index_can_read_hidden_services() {
        let store = Store::new(&["prod".into()], false);
        let mut hidden = service("10.0.0.1");
        hidden.namespace = "hidden".into();
        store.apply_service(hidden);
        store.with_read(|index| {
            assert_eq!(index.services_by_external_ip("192.0.2.1").count(), 0);
            assert_eq!(
                index
                    .services_by_external_ip_unfiltered("192.0.2.1")
                    .count(),
                1
            );
        });
    }

    #[test]
    fn transfer_lists_services_in_name_order() {
        let store = Store::default();
        for name in ["web", "api", "db"] {
            let mut item = service("10.0.0.1");
            item.name = name.into();
            store.apply_service(item);
        }
        store.with_read(|index| {
            let names: Vec<_> = index
                .services()
                .iter()
                .map(|s| s.name.to_string())
                .collect();
            assert_eq!(names, ["api", "db", "web"]);
        });
    }

    #[test]
    fn multicluster_indices_track_updates_deletes_and_relists() {
        let store = Store::default();
        let import = |version: &str, ip: &str| {
            crate::object::ServiceImport::from(
                serde_json::from_value::<kube::core::DynamicObject>(json!({
                    "apiVersion":"multicluster.x-k8s.io/v1alpha1", "kind":"ServiceImport",
                    "metadata":{"name":"web", "namespace":"prod", "resourceVersion":version},
                    "spec":{"type":"ClusterSetIP", "ips":[ip]}
                }))
                .unwrap(),
            )
        };
        let slice = |name: &str, service: &str, cluster: &str| {
            crate::object::MultiClusterEndpoints::from(
                serde_json::from_value::<EndpointSlice>(json!({
                    "metadata":{"name":name,"namespace":"prod","labels":{
                        "multicluster.kubernetes.io/service-name":service,
                        "multicluster.kubernetes.io/source-cluster":cluster}},
                    "addressType":"IPv4","endpoints":[{"addresses":["10.0.1.1"]}]
                }))
                .unwrap(),
            )
        };
        store.apply_service_import(import("1", "10.0.0.1"));
        store.apply_multicluster_endpoints(slice("one", "web", "east"));
        store.apply_multicluster_endpoints(slice("two", "web", "west"));
        store.with_read(|index| {
            assert_eq!(
                index.service_import("prod", "web").unwrap().cluster_ips,
                ["10.0.0.1"]
            );
            assert_eq!(index.multicluster_endpoints("prod", "web").count(), 2);
        });
        store.apply_service_import(import("2", "10.0.0.2"));
        store.apply_multicluster_endpoints(slice("one", "other", "east"));
        store.with_read(|index| {
            assert_eq!(
                index.service_import("prod", "web").unwrap().cluster_ips,
                ["10.0.0.2"]
            );
            assert_eq!(index.multicluster_endpoints("prod", "web").count(), 1);
            assert_eq!(
                index
                    .multicluster_endpoints("prod", "other")
                    .next()
                    .unwrap()
                    .cluster_id,
                "east"
            );
        });
        store.delete_multicluster_endpoints("prod", "two");
        store.replace_multicluster_endpoints(Vec::new());
        store.replace_service_imports(Vec::new());
        store.with_read(|index| {
            assert!(index.service_import("prod", "web").is_none());
            assert_eq!(index.multicluster_endpoints("prod", "web").count(), 0);
            assert_eq!(index.multicluster_endpoints("prod", "other").count(), 0);
        });
    }

    #[test]
    fn multicluster_serial_changes_on_dns_relevant_updates_only() {
        let store = Store::default();
        let mut import = crate::object::ServiceImport::from(serde_json::from_value::<kube::core::DynamicObject>(json!({
            "apiVersion":"multicluster.x-k8s.io/v1alpha1", "kind":"ServiceImport",
            "metadata":{"name":"web", "namespace":"prod", "resourceVersion":"1"},
            "spec":{"type":"ClusterSetIP", "ips":["10.0.0.1"], "ports":[{"name":"http","protocol":"TCP","port":80}]}
        })).unwrap());
        store.apply_service_import(import.clone());
        store.0.write().unwrap().multicluster_serial = 1;
        import.version = "2".into();
        import.cluster_ips = vec!["10.0.0.2".into()];
        store.apply_service_import(import.clone());
        assert_ne!(store.with_read(|i| i.multicluster_serial()), 1);
        store.0.write().unwrap().multicluster_serial = 1;
        import.version = "3".into();
        import.ports[0].port = 81;
        store.apply_service_import(import);
        assert_ne!(store.with_read(|i| i.multicluster_serial()), 1);
    }

    fn service(ip: &str) -> Service {
        Service::from(
            serde_json::from_value::<v1::Service>(json!({
                "metadata":{"name":"web", "namespace":"prod"},
                "spec":{"clusterIPs":[ip], "externalIPs":["192.0.2.1"]}
            }))
            .unwrap(),
        )
    }

    #[test]
    fn service_reverse_index_skips_non_ip_cluster_ips() {
        let store = Store::default();
        store.with_read(|index| {
            assert_eq!(index.services_by_ip("None").count(), 0);
            assert_eq!(index.services_by_ip("").count(), 0);
        });

        let mut headless = service("None");
        headless.external_ips.clear();
        let mut services: Vec<_> = (0..20_000)
            .map(|i| {
                let mut item = headless.clone();
                item.name = format!("headless-{i}").into();
                item
            })
            .collect();
        let mut alias = service("");
        alias.name = "alias".into();
        alias.service_type = "ExternalName".into();
        alias.external_ips = vec!["None".into(), "".into()];
        services.push(alias.clone());
        services.push(service("10.0.0.1"));
        store.replace_services(services);
        store.with_read(|index| {
            assert_eq!(index.service_ips.len(), 1);
            assert_eq!(index.services_by_ip("None").count(), 0);
            assert_eq!(index.services_by_ip("").count(), 0);
            assert_eq!(index.services_by_ip("10.0.0.1").count(), 1);
            assert_eq!(index.services_by_external_ip("None").count(), 1);
            assert_eq!(index.services_by_external_ip("").count(), 1);
            assert!(index.service("prod", "headless-0").unwrap().headless());
        });

        alias.cluster_ips = vec!["10.0.0.2".into()];
        store.apply_service(alias.clone());
        store.with_read(|index| assert_eq!(index.services_by_ip("10.0.0.2").count(), 1));
        alias.cluster_ips = vec!["".into()];
        store.apply_service(alias);
        store.delete_service("prod", "headless-0");
        store.with_read(|index| {
            assert_eq!(index.service_ips.len(), 1);
            assert_eq!(index.services_by_ip("10.0.0.2").count(), 0);
            assert_eq!(index.services_by_ip("None").count(), 0);
            assert_eq!(index.services_by_ip("").count(), 0);
        });
    }

    #[test]
    fn external_name_index_tracks_updates_and_relists() {
        let store = Store::default();
        let mut alias = service("None");
        alias.service_type = "ExternalName".into();
        alias.external_name = "first.example".into();
        store.apply_service(alias.clone());
        store.with_read(|i| {
            assert_eq!(
                i.external_name("prod", "web").unwrap().to_string(),
                "first.example."
            )
        });
        alias.external_name = "second.example.".into();
        store.apply_service(alias);
        store.with_read(|i| {
            assert_eq!(
                i.external_name("prod", "web").unwrap().to_string(),
                "second.example."
            )
        });
        store.replace_services(Vec::new());
        store.with_read(|i| assert!(i.external_name("prod", "web").is_none()));
    }

    fn slice(name: &str, ip: &str) -> Endpoints {
        Endpoints::from(serde_json::from_value::<EndpointSlice>(json!({
            "metadata":{"name":name, "namespace":"prod", "labels":{"kubernetes.io/service-name":"web"}},
            "addressType":"IPv4", "endpoints":[{"addresses":[ip]}]
        })).unwrap())
    }

    #[test]
    fn updates_remove_old_indices_and_keep_multiple_slices() {
        let store = Store::default();
        store.apply_service(service("10.0.0.1"));
        store.apply_endpoints(slice("one", "10.0.1.1"));
        store.apply_endpoints(slice("two", "10.0.1.2"));
        store.with_read(|index| assert_eq!(index.counts(), (1, 2, 2, 0, 0)));
        store.apply_service(service("10.0.0.2"));
        store.apply_endpoints(slice("one", "10.0.1.3"));
        store.with_read(|index| {
            assert_eq!(index.services_by_ip("10.0.0.1").count(), 0);
            assert_eq!(index.services_by_ip("10.0.0.2").count(), 1);
            assert_eq!(index.services_by_external_ip("192.0.2.1").count(), 1);
            assert_eq!(index.endpoints("prod", "web").count(), 2);
            assert_eq!(index.endpoints_by_ip("10.0.1.1").count(), 0);
            assert_eq!(index.endpoints_by_ip("10.0.1.3").count(), 1);
        });
        store.delete_endpoints("prod", "two");
        store.with_read(|index| assert_eq!(index.endpoints("prod", "web").count(), 1));
    }

    #[test]
    fn endpoint_group_snapshot_survives_update_delete_relist_and_reassignment() {
        let store = Store::new(&["prod".into()], false);
        store.apply_namespace(Namespace {
            name: "prod".into(),
            version: "1".into(),
        });
        store.apply_namespace(Namespace {
            name: "hidden".into(),
            version: "1".into(),
        });
        store.apply_endpoints(slice("one", "10.0.1.1"));
        store.apply_endpoints(slice("two", "10.0.1.2"));
        let mut hidden = slice("hidden", "10.0.1.9");
        hidden.namespace = "hidden".into();
        store.apply_endpoints(hidden);
        let snapshot = store.with_read(|index| {
            let first = index.endpoints_snapshot("prod", "web").unwrap();
            let second = index.endpoints_snapshot("prod", "web").unwrap();
            assert!(std::sync::Arc::ptr_eq(&first, &second));
            assert!(index.endpoints_snapshot("hidden", "web").is_none());
            assert_eq!(index.endpoints_unfiltered("hidden", "web").count(), 1);
            first
        });
        store.apply_endpoints(slice("one", "10.0.1.3"));
        store.with_read(|index| {
            assert_eq!(
                index
                    .endpoints("prod", "web")
                    .map(|ep| ep.name.as_ref())
                    .collect::<Vec<_>>(),
                ["two", "one"]
            )
        });
        let mut reassigned = slice("two", "10.0.1.4");
        reassigned.service_name = "other".into();
        store.apply_endpoints(reassigned);
        store.with_read(|index| {
            assert_eq!(
                index
                    .endpoints("prod", "web")
                    .map(|ep| ep.name.as_ref())
                    .collect::<Vec<_>>(),
                ["one"]
            );
            assert_eq!(
                index
                    .endpoints("prod", "other")
                    .map(|ep| ep.name.as_ref())
                    .collect::<Vec<_>>(),
                ["two"]
            );
        });
        store.delete_endpoints("prod", "one");
        store.replace_endpoints(vec![slice("three", "10.0.1.5")], |_| ());
        assert_eq!(
            snapshot
                .iter()
                .map(|ep| (ep.name.as_ref(), ep.addresses[0].ip.as_str()))
                .collect::<Vec<_>>(),
            [("one", "10.0.1.1"), ("two", "10.0.1.2")]
        );
        store.with_read(|index| {
            assert_eq!(
                index
                    .endpoints("prod", "web")
                    .map(|ep| ep.name.as_ref())
                    .collect::<Vec<_>>(),
                ["three"]
            )
        });
    }

    #[test]
    fn endpoint_group_updates_in_place_without_retained_snapshot() {
        let store = Store::default();
        store.apply_endpoints(slice("one", "10.0.1.1"));
        store.apply_endpoints(slice("two", "10.0.1.2"));
        let before = store
            .with_read(|index| std::sync::Arc::as_ptr(&index.endpoints["prod"]["web"]) as usize);
        store.apply_endpoints(slice("one", "10.0.1.3"));
        let after = store
            .with_read(|index| std::sync::Arc::as_ptr(&index.endpoints["prod"]["web"]) as usize);
        assert_eq!(before, after);
    }

    #[test]
    fn relist_removes_objects_absent_from_new_snapshot() {
        let store = Store::default();
        store.apply_service(service("10.0.0.1"));
        store.replace_services(Vec::new());
        store.with_read(|index| {
            assert!(index.service("prod", "web").is_none());
            assert_eq!(index.services_by_ip("10.0.0.1").count(), 0);
        });
    }

    #[test]
    fn pod_and_namespace_indices_follow_changes() {
        let store = Store::default();
        let pod: v1::Pod = serde_json::from_value(json!({
            "metadata":{"name":"pod", "namespace":"prod"},
            "status":{"podIPs":[{"ip":"10.0.0.1"}]}
        }))
        .unwrap();
        let namespace: v1::Namespace =
            serde_json::from_value(json!({"metadata":{"name":"prod"}})).unwrap();
        store.apply_pod(Pod::from(pod));
        store.apply_namespace(Namespace::from(namespace));
        store.with_read(|index| {
            assert_eq!(index.pods_by_ip("10.0.0.1").count(), 1);
            assert!(index.namespace("prod").is_some());
        });
        store.replace_pods(Vec::new());
        store.delete_namespace("prod");
        store.with_read(|index| {
            assert_eq!(index.pods_by_ip("10.0.0.1").count(), 0);
            assert!(index.namespace("prod").is_none());
        });
    }

    #[test]
    fn reverse_index_deduplicates_addresses_within_a_slice() {
        let store = Store::default();
        let mut slice = slice("one", "10.0.1.1");
        slice.addresses.push(slice.addresses[0].clone());
        store.apply_endpoints(slice);
        store.with_read(|index| assert_eq!(index.endpoints_by_ip("10.0.1.1").count(), 1));
    }

    #[test]
    fn serial_tracks_dns_changes_but_not_metadata_updates() {
        let store = Store::default();
        assert_eq!(store.with_read(|index| index.serial()), 0);
        store.apply_service(service("10.0.0.1"));
        assert_ne!(store.with_read(|index| index.serial()), 0);
        store.0.write().unwrap().serial = 1;
        let mut unchanged = service("10.0.0.1");
        unchanged.version = "updated".into();
        store.apply_service(unchanged);
        assert_eq!(store.with_read(|index| index.serial()), 1);
        let mut same_version = service("10.0.0.1");
        same_version.version = "updated".into();
        same_version.external_name = "ignored.example".into();
        store.apply_service(same_version);
        assert_eq!(store.with_read(|index| index.serial()), 1);
        let mut external_only = service("10.0.0.1");
        external_only.version = "external".into();
        external_only.external_name = "ignored.example".into();
        external_only.external_ips.push("192.0.2.2".into());
        store.apply_service(external_only);
        assert_eq!(store.with_read(|index| index.serial()), 1);
        let mut changed = service("10.0.0.1");
        changed.version = "different".into();
        changed.external_name = "other.example".into();
        store.apply_service(changed);
        assert_ne!(store.with_read(|index| index.serial()), 1);
        store.0.write().unwrap().serial = 1;
        store.replace_services(Vec::new());
        assert_ne!(store.with_read(|index| index.serial()), 1);
    }

    #[test]
    fn serial_tracks_endpoint_and_pod_changes_across_relists() {
        let store = Store::default();
        let mut endpoint = slice("one", "10.0.1.1");
        endpoint.version = "1".into();
        store.apply_endpoints(endpoint.clone());
        store.0.write().unwrap().serial = 1;
        endpoint.version = "2".into();
        endpoint.addresses[0].target_ref_name = "renamed".into();
        store.apply_endpoints(endpoint.clone());
        assert_ne!(store.with_read(|index| index.serial()), 1);
        store.0.write().unwrap().serial = 1;
        store.replace_endpoints(vec![endpoint.clone()], |_| ());
        assert_eq!(store.with_read(|index| index.serial()), 1);
        endpoint.version = "3".into();
        endpoint.addresses[0].hostname = "node".into();
        store.apply_endpoints(endpoint);
        assert_ne!(store.with_read(|index| index.serial()), 1);

        let mut pod = Pod {
            version: "1".into(),
            name: "pod".into(),
            namespace: "prod".into(),
            labels: Default::default(),
            ips: vec!["10.0.0.1".into()],
            deleting: false,
        };
        store.apply_pod(pod.clone());
        store.0.write().unwrap().serial = 1;
        pod.version = "2".into();
        store.apply_pod(pod.clone());
        store.replace_pods(vec![pod.clone()]);
        assert_eq!(store.with_read(|index| index.serial()), 1);
        pod.version = "3".into();
        pod.ips.push("10.0.0.2".into());
        store.apply_pod(pod);
        assert_ne!(store.with_read(|index| index.serial()), 1);
        store.0.write().unwrap().serial = 1;
        store.replace_pods(Vec::new());
        assert_ne!(store.with_read(|index| index.serial()), 1);
    }

    #[test]
    fn serial_tracks_zone_only_endpoint_changes() {
        let store = Store::default();
        let mut endpoint = slice("one", "10.0.1.1");
        endpoint.version = "1".into();
        endpoint.zones = Some(Box::new(
            [(String::from("10.0.1.1"), String::from("zone-a"))].into(),
        ));
        store.apply_endpoints(endpoint.clone());
        store.0.write().unwrap().serial = 1;
        endpoint.version = "2".into();
        endpoint
            .zones
            .as_mut()
            .unwrap()
            .insert("10.0.1.1".into(), "zone-b".into());
        store.apply_endpoints(endpoint.clone());
        assert_ne!(store.with_read(|index| index.serial()), 1);
        store.0.write().unwrap().serial = 1;
        endpoint.version = "3".into();
        endpoint
            .zones
            .as_mut()
            .unwrap()
            .insert("10.0.1.1".into(), "zone-c".into());
        store.replace_endpoints(vec![endpoint], |_| ());
        assert_ne!(store.with_read(|index| index.serial()), 1);
    }

    #[test]
    fn terminating_pod_relist_keeps_previous_record_until_delete() {
        let store = Store::default();
        let pod = Pod {
            version: "1".into(),
            name: "pod".into(),
            namespace: "prod".into(),
            labels: Default::default(),
            ips: vec!["10.0.0.1".into()],
            deleting: false,
        };
        store.apply_pod(pod.clone());
        store.0.write().unwrap().serial = 1;
        let mut terminating = pod;
        terminating.version = "2".into();
        terminating.deleting = true;
        store.replace_pods(vec![terminating]);
        store.with_read(|index| {
            assert_eq!(index.pods_by_ip("10.0.0.1").count(), 1);
            assert_eq!(index.serial(), 1);
        });
        store.replace_pods(Vec::new());
        store.with_read(|index| {
            assert_eq!(index.pods_by_ip("10.0.0.1").count(), 0);
            assert_ne!(index.serial(), 1);
        });
    }

    // CoreDNS controller_test.go TestServiceModified; external-zone flags belong to k8s_external.
    #[test]
    fn coredns_service_modified_internal_rows() {
        let mut base = service("10.0.0.1");
        base.version = "1".into();
        let mut same = base.clone();
        same.version = "2".into();
        let mut external_ip = same.clone();
        external_ip.external_ips = vec!["192.0.2.2".into()];
        let mut external_name = same.clone();
        external_name.external_name = "target.example".into();
        let mut port_name = same.clone();
        port_name.ports[0].name = "other".into();
        let mut extra_port = port_name.clone();
        extra_port.ports.push(port_name.ports[0].clone());
        for (name, old, new, expected) in [
            ("add", None, &same, true),
            ("add with external IP", None, &external_ip, true),
            ("same", Some(&base), &same, false),
            ("external IP", Some(&base), &external_ip, false),
            ("external name", Some(&base), &external_name, true),
            ("port name", Some(&base), &port_name, true),
            ("port count", Some(&base), &extra_port, true),
        ] {
            assert_eq!(super::service_changed(old, new), expected, "{name}");
        }
    }

    // CoreDNS controller_test.go TestPodModified.
    #[test]
    fn coredns_pod_modified_rows() {
        for (old, new, changed) in [
            (&["10.240.0.1"][..], &["10.240.0.1"][..], false),
            (&[][..], &["10.240.0.1"][..], true),
            (&["10.240.0.1"][..], &["10.240.0.2"][..], true),
            (
                &["10.240.0.1", "fd00::1"][..],
                &["10.240.0.1", "fd00::1"][..],
                false,
            ),
        ] {
            let pod = |version: &str, ips: &[&str]| Pod {
                version: version.into(),
                name: "dns-test".into(),
                namespace: "testns".into(),
                labels: Default::default(),
                ips: ips.iter().map(|ip| (*ip).to_owned()).collect(),
                deleting: false,
            };
            assert_eq!(
                super::pod_changed(Some(&pod("1", old)), &pod("2", new)),
                changed
            );
        }
    }
}
// Incremental indices shared by watchers and DNS readers.

use crate::object::{Endpoints, MultiClusterEndpoints, Namespace, Pod, Service, ServiceImport};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

type Names<T> = HashMap<Arc<str>, HashMap<Arc<str>, Arc<T>>>;
type Reverse<T> = HashMap<Arc<str>, Vec<Arc<T>>>;
type Grouped<T> = HashMap<Arc<str>, Reverse<T>>;

/// Change counters independent of the second-resolution SOA serials.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub internal: u64,
    pub multicluster: u64,
}

#[derive(Default)]
pub struct Index {
    serial: u32,
    external_serial: u32,
    multicluster_serial: u32,
    // Whether a Zone Transfer has sent the current value of each serial.
    serial_sent: AtomicBool,
    external_serial_sent: AtomicBool,
    multicluster_serial_sent: AtomicBool,
    changes: tokio::sync::watch::Sender<Changes>,
    allowed_namespaces: HashSet<Arc<str>>,
    require_namespace: bool,
    services: Names<Service>,
    external_names: Names<pharos_proto::Name>,
    service_imports: Names<ServiceImport>,
    multicluster_slices: Names<MultiClusterEndpoints>,
    multicluster_endpoints: Grouped<MultiClusterEndpoints>,
    service_ips: Reverse<Service>,
    service_external_ips: Reverse<Service>,
    slices: Names<Endpoints>,
    endpoints: Names<Vec<Arc<Endpoints>>>,
    endpoint_ips: Reverse<Endpoints>,
    pods: Names<Pod>,
    pod_ips: Reverse<Pod>,
    namespaces: HashMap<Arc<str>, Namespace>,
}

fn by_name<'a, T>(map: &'a Names<T>, namespace: &str, name: &str) -> Option<&'a Arc<T>> {
    map.get(namespace)?.get(name)
}

fn put<T>(map: &mut Names<T>, namespace: Arc<str>, name: Arc<str>, object: Arc<T>) {
    map.entry(namespace).or_default().insert(name, object);
}

fn remove<T>(map: &mut Names<T>, namespace: &str, name: &str) -> Option<Arc<T>> {
    let objects = map.get_mut(namespace)?;
    let object = objects.remove(name);
    if objects.is_empty() {
        map.remove(namespace);
    }
    object
}

fn insert_reverse<T>(map: &mut Reverse<T>, key: &str, object: &Arc<T>) {
    let objects = map.entry(Arc::from(key)).or_default();
    if !objects.iter().any(|item| Arc::ptr_eq(item, object)) {
        objects.push(Arc::clone(object));
    }
}

fn remove_reverse<T>(map: &mut Reverse<T>, key: &str, object: &Arc<T>) {
    if let Some(objects) = map.get_mut(key) {
        objects.retain(|item| !Arc::ptr_eq(item, object));
        if objects.is_empty() {
            map.remove(key);
        }
    }
}

fn lookup_reverse<'a, T>(map: &'a Reverse<T>, key: &str) -> impl Iterator<Item = &'a T> {
    map.get(key).into_iter().flatten().map(Arc::as_ref)
}

fn clock() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32
}

// RFC 1034 §4.3.5: changed data gets a greater serial than the one a Secondary Server copied.
fn advance(serial: &mut u32, sent: &mut AtomicBool) {
    *serial = next_serial(*serial, std::mem::take(sent.get_mut()), clock());
}

fn next_serial(serial: u32, sent: bool, now: u32) -> u32 {
    // Unsent values are reused, so churn within a second does not push the serial past the clock.
    let mut floor = serial.wrapping_add(u32::from(sent));
    // RFC 1982 §7: zero is an ordinary serial, but here it marks a new store, so skip it.
    if sent && floor == 0 {
        floor = 1;
    }
    // RFC 1982 §3.2: the clock replaces the floor only if it is not behind it in serial order.
    if serial == 0 || now.wrapping_sub(floor) < (1 << 31) {
        now
    } else {
        floor
    }
}

impl Index {
    /// Unix timestamp of the latest change visible to Kubernetes DNS.
    pub fn serial(&self) -> u32 {
        self.serial
    }

    pub fn multicluster_serial(&self) -> u32 {
        self.multicluster_serial
    }

    pub fn external_serial(&self) -> u32 {
        self.external_serial
    }

    /// [`Index::serial`] for a Zone Transfer: later changes get a greater one.
    pub fn transfer_serial(&self) -> u32 {
        self.serial_sent.store(true, Ordering::Relaxed);
        self.serial
    }

    /// [`Index::multicluster_serial`] for a Zone Transfer.
    pub fn transfer_multicluster_serial(&self) -> u32 {
        self.multicluster_serial_sent.store(true, Ordering::Relaxed);
        self.multicluster_serial
    }

    /// [`Index::external_serial`] for a Zone Transfer.
    pub fn transfer_external_serial(&self) -> u32 {
        self.external_serial_sent.store(true, Ordering::Relaxed);
        self.external_serial
    }

    fn mark_multicluster_modified(&mut self) {
        self.changes.send_modify(|changes| {
            changes.multicluster = changes.multicluster.wrapping_add(1);
        });
        advance(
            &mut self.multicluster_serial,
            &mut self.multicluster_serial_sent,
        );
    }

    fn mark_external_modified(&mut self) {
        advance(&mut self.external_serial, &mut self.external_serial_sent);
    }

    // RFC 1034 §4.3.5: the multicluster and external Zones also hold internal data, such as NS glue.
    fn mark_modified(&mut self) {
        self.changes.send_modify(|changes| {
            changes.internal = changes.internal.wrapping_add(1);
        });
        advance(&mut self.serial, &mut self.serial_sent);
        advance(
            &mut self.multicluster_serial,
            &mut self.multicluster_serial_sent,
        );
        self.mark_external_modified();
    }

    fn namespace_allowed(&self, name: &str) -> bool {
        (self.allowed_namespaces.is_empty() || self.allowed_namespaces.contains(name))
            && (!self.require_namespace || self.namespaces.contains_key(name))
    }
    /// Whether a Namespace exists and is exposed to DNS lookups.
    pub fn namespace_exposed(&self, name: &str) -> bool {
        self.namespace_allowed(name) && self.namespaces.contains_key(name)
    }
    /// Service, EndpointSlice, endpoint-address, Pod and Namespace counts.
    pub fn counts(&self) -> (usize, usize, usize, usize, usize) {
        let services = self.services.values().map(HashMap::len).sum();
        let slices = self.slices.values().map(HashMap::len).sum();
        let addresses = self
            .slices
            .values()
            .flat_map(HashMap::values)
            .map(|slice| slice.addresses.len())
            .sum();
        let pods = self.pods.values().map(HashMap::len).sum();
        (services, slices, addresses, pods, self.namespaces.len())
    }
    pub fn service(&self, namespace: &str, name: &str) -> Option<&Service> {
        if self.namespace_allowed(namespace) {
            self.service_unfiltered(namespace, name)
        } else {
            None
        }
    }
    /// Retain an exposed Service after releasing the index lock.
    pub fn service_snapshot(&self, namespace: &str, name: &str) -> Option<Arc<Service>> {
        if self.namespace_exposed(namespace) {
            by_name(&self.services, namespace, name).cloned()
        } else {
            None
        }
    }
    /// Services visible to DNS readers, in CoreDNS Zone Transfer order (by name).
    pub fn services(&self) -> Vec<&Service> {
        let mut services: Vec<_> = self
            .services
            .iter()
            .filter(|(ns, _)| self.namespace_allowed(ns))
            .flat_map(|(_, services)| services.values().map(Arc::as_ref))
            .collect();
        services.sort_by(|a, b| (&a.name, &a.namespace).cmp(&(&b.name, &b.namespace)));
        services
    }

    /// Visit all Services without namespace filtering, as external transfers do.
    pub fn services_unfiltered(&self) -> impl Iterator<Item = &Service> {
        self.services
            .values()
            .flat_map(|services| services.values().map(Arc::as_ref))
    }

    /// ServiceImports visible to DNS readers, in CoreDNS Zone Transfer order (by name).
    pub fn service_imports(&self) -> Vec<&ServiceImport> {
        let mut imports: Vec<_> = self
            .service_imports
            .iter()
            .filter(|(ns, _)| self.namespace_allowed(ns))
            .flat_map(|(_, services)| services.values().map(Arc::as_ref))
            .collect();
        imports.sort_by(|a, b| (&a.name, &a.namespace).cmp(&(&b.name, &b.namespace)));
        imports
    }
    pub fn external_name(&self, namespace: &str, name: &str) -> Option<Arc<pharos_proto::Name>> {
        by_name(&self.external_names, namespace, name).cloned()
    }
    pub fn service_import(&self, namespace: &str, name: &str) -> Option<&ServiceImport> {
        self.namespace_allowed(namespace)
            .then(|| by_name(&self.service_imports, namespace, name))
            .flatten()
            .map(Arc::as_ref)
    }
    pub fn multicluster_endpoints(
        &self,
        namespace: &str,
        service: &str,
    ) -> impl Iterator<Item = &MultiClusterEndpoints> {
        self.multicluster_endpoints
            .get(namespace)
            .and_then(|services| services.get(service))
            .into_iter()
            .flatten()
            .map(Arc::as_ref)
            .filter(|_| self.namespace_allowed(namespace))
    }
    /// Look up a Service without applying namespace visibility restrictions.
    pub fn service_unfiltered(&self, namespace: &str, name: &str) -> Option<&Service> {
        by_name(&self.services, namespace, name).map(Arc::as_ref)
    }
    pub fn services_by_ip(&self, ip: &str) -> impl Iterator<Item = &Service> {
        self.services_by_ip_unfiltered(ip)
            .filter(|service| self.namespace_allowed(&service.namespace))
    }
    /// Look up Services by cluster IP without namespace visibility restrictions.
    pub fn services_by_ip_unfiltered(&self, ip: &str) -> impl Iterator<Item = &Service> {
        lookup_reverse(&self.service_ips, ip)
    }
    pub fn services_by_external_ip(&self, ip: &str) -> impl Iterator<Item = &Service> {
        self.services_by_external_ip_unfiltered(ip)
            .filter(|service| self.namespace_allowed(&service.namespace))
    }
    /// Look up external addresses without applying Namespace visibility.
    pub fn services_by_external_ip_unfiltered(&self, ip: &str) -> impl Iterator<Item = &Service> {
        lookup_reverse(&self.service_external_ips, ip)
    }
    pub fn endpoints(&self, namespace: &str, service: &str) -> impl Iterator<Item = &Endpoints> {
        self.endpoints_unfiltered(namespace, service)
            .filter(|slice| self.namespace_allowed(&slice.namespace))
    }
    /// Retain an exposed Service's ordered EndpointSlices after releasing the index lock.
    pub fn endpoints_snapshot(
        &self,
        namespace: &str,
        service: &str,
    ) -> Option<Arc<Vec<Arc<Endpoints>>>> {
        if self.namespace_exposed(namespace) {
            by_name(&self.endpoints, namespace, service).cloned()
        } else {
            None
        }
    }
    /// Visit EndpointSlices without namespace filtering, as external transfers do.
    pub fn endpoints_unfiltered(
        &self,
        namespace: &str,
        service: &str,
    ) -> impl Iterator<Item = &Endpoints> {
        self.endpoints
            .get(namespace)
            .and_then(|services| services.get(service))
            .into_iter()
            .flat_map(|slices| slices.iter())
            .map(Arc::as_ref)
    }
    pub fn endpoints_by_ip(&self, ip: &str) -> impl Iterator<Item = &Endpoints> {
        self.endpoints_by_ip_unfiltered(ip)
            .filter(|slice| self.namespace_allowed(&slice.namespace))
    }
    /// Look up EndpointSlices by address without namespace visibility restrictions.
    pub fn endpoints_by_ip_unfiltered(&self, ip: &str) -> impl Iterator<Item = &Endpoints> {
        lookup_reverse(&self.endpoint_ips, ip)
    }
    pub fn pods_by_ip(&self, ip: &str) -> impl Iterator<Item = &Pod> {
        lookup_reverse(&self.pod_ips, ip).filter(|pod| self.namespace_allowed(&pod.namespace))
    }
    /// Retain a Pod snapshot for Metadata after the index lock is released.
    pub fn pod_snapshot_by_ip(&self, ip: &str) -> Option<Arc<Pod>> {
        self.pod_ips
            .get(ip)?
            .iter()
            .find(|pod| self.namespace_allowed(&pod.namespace))
            .cloned()
    }
    pub fn namespace(&self, name: &str) -> Option<&Namespace> {
        if self.namespace_allowed(name) {
            self.namespaces.get(name)
        } else {
            None
        }
    }

    fn delete_service(&mut self, namespace: &str, name: &str) {
        remove(&mut self.external_names, namespace, name);
        if let Some(service) = remove(&mut self.services, namespace, name) {
            // Kubernetes DNS spec 1.1.0 §2.3.3, §2.4.3: "None" and "" are not reverse-record IPs.
            for ip in service
                .cluster_ips
                .iter()
                .filter(|ip| !ip.is_empty() && *ip != "None")
            {
                remove_reverse(&mut self.service_ips, ip, &service);
            }
            for ip in &service.external_ips {
                remove_reverse(&mut self.service_external_ips, ip, &service);
            }
        }
    }
    fn delete_multicluster_endpoints(&mut self, namespace: &str, name: &str) {
        if let Some(slice) = remove(&mut self.multicluster_slices, namespace, name)
            && let Some(imports) = self.multicluster_endpoints.get_mut(namespace)
        {
            if let Some(slices) = imports.get_mut(slice.import_name.as_ref()) {
                slices.retain(|item| !Arc::ptr_eq(item, &slice));
                if slices.is_empty() {
                    imports.remove(slice.import_name.as_ref());
                }
            }
            if imports.is_empty() {
                self.multicluster_endpoints.remove(namespace);
            }
        }
    }
    fn apply_multicluster_endpoints(&mut self, slice: MultiClusterEndpoints) {
        self.delete_multicluster_endpoints(&slice.endpoints.namespace, &slice.endpoints.name);
        let slice = Arc::new(slice);
        // KEP-1645 §Proposal: Group slices from exporting clusters under one ServiceImport.
        self.multicluster_endpoints
            .entry(slice.endpoints.namespace.clone())
            .or_default()
            .entry(slice.import_name.clone())
            .or_default()
            .push(slice.clone());
        put(
            &mut self.multicluster_slices,
            slice.endpoints.namespace.clone(),
            slice.endpoints.name.clone(),
            slice,
        );
    }
    fn apply_service(&mut self, service: Service) {
        self.delete_service(&service.namespace, &service.name);
        // RFC 1034 §3.1: store ExternalName targets as absolute domain names.
        // Kubernetes DNS spec 1.1.0 §2.5: Store ExternalName targets for CNAME answers.
        if service.service_type.as_ref() == "ExternalName" {
            let fqdn = if service.external_name.ends_with('.') {
                service.external_name.clone()
            } else {
                format!("{}.", service.external_name)
            };
            if let Ok(name) = fqdn.parse::<pharos_proto::Name>() {
                put(
                    &mut self.external_names,
                    service.namespace.clone(),
                    service.name.clone(),
                    Arc::new(name),
                );
            }
        }
        let service = Arc::new(service);
        // KEP-563 §Proposal > CoreDNS Operation: Index ClusterIPs of either IP family.
        // Kubernetes DNS spec 1.1.0 §2.3.3, §2.4.3: "None" and "" are not reverse-record IPs.
        for ip in service
            .cluster_ips
            .iter()
            .filter(|ip| !ip.is_empty() && *ip != "None")
        {
            insert_reverse(&mut self.service_ips, ip, &service);
        }
        for ip in &service.external_ips {
            insert_reverse(&mut self.service_external_ips, ip, &service);
        }
        put(
            &mut self.services,
            service.namespace.clone(),
            service.name.clone(),
            service,
        );
    }
    fn delete_endpoints(&mut self, namespace: &str, name: &str) {
        if let Some(slice) = remove(&mut self.slices, namespace, name) {
            for address in &slice.addresses {
                remove_reverse(&mut self.endpoint_ips, &address.ip, &slice);
            }
            if let Some(services) = self.endpoints.get_mut(namespace) {
                if let Some(slices) = services.get_mut(slice.service_name.as_ref()) {
                    Arc::make_mut(slices).retain(|item| !Arc::ptr_eq(item, &slice));
                    if slices.is_empty() {
                        services.remove(slice.service_name.as_ref());
                    }
                }
                if services.is_empty() {
                    self.endpoints.remove(namespace);
                }
            }
        }
    }
    // KEP-752 §Proposal > Mapping: Keep multiple EndpointSlices grouped by Service.
    fn apply_endpoints(&mut self, slice: Endpoints) {
        self.delete_endpoints(&slice.namespace, &slice.name);
        let slice = Arc::new(slice);
        // KEP-563 §Proposal > CoreDNS Operation: Index addresses of either IP family.
        // Kubernetes DNS spec 1.1.0 §2.4.3: Index endpoint IPs for PTR; readers filter.
        for address in &slice.addresses {
            insert_reverse(&mut self.endpoint_ips, &address.ip, &slice);
        }
        // KEP-752 §Proposal > Mapping: Group EndpointSlices by Service name.
        let slices = self
            .endpoints
            .entry(slice.namespace.clone())
            .or_default()
            .entry(slice.service_name.clone())
            .or_default();
        Arc::make_mut(slices).push(slice.clone());
        put(
            &mut self.slices,
            slice.namespace.clone(),
            slice.name.clone(),
            slice,
        );
    }
    fn delete_pod(&mut self, namespace: &str, name: &str) {
        if let Some(pod) = remove(&mut self.pods, namespace, name) {
            for ip in &pod.ips {
                remove_reverse(&mut self.pod_ips, ip, &pod);
            }
        }
    }
    fn apply_pod(&mut self, pod: Pod) {
        // CoreDNS keeps the previous Pod until its Delete event arrives.
        if pod.deleting {
            return;
        }
        self.delete_pod(&pod.namespace, &pod.name);
        let pod = Arc::new(pod);
        // KEP-563 §Proposal > Awareness of Multiple IPs per Pod: Index every Pod IP.
        for ip in &pod.ips {
            insert_reverse(&mut self.pod_ips, ip, &pod);
        }
        put(&mut self.pods, pod.namespace.clone(), pod.name.clone(), pod);
    }
}

/// A read-only shared view. The closure keeps references inside the read lock.
#[derive(Clone, Default)]
pub struct Store(Arc<RwLock<Index>>);

impl Store {
    /// Subscribe before starting a watcher to avoid missing later changes.
    pub fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<Changes> {
        self.0.read().unwrap().changes.subscribe()
    }
    pub(crate) fn new(namespaces: &[String], require_namespace: bool) -> Self {
        let index = Index {
            allowed_namespaces: namespaces
                .iter()
                .map(|name| Arc::from(name.as_str()))
                .collect(),
            require_namespace,
            ..Default::default()
        };
        Self(Arc::new(RwLock::new(index)))
    }
    pub fn with_read<R>(&self, read: impl FnOnce(&Index) -> R) -> R {
        read(&self.0.read().unwrap())
    }
    // KEP-1645 §Design Details > Importing Services: Index imports by namespace and name.
    pub(crate) fn apply_service_import(&self, object: ServiceImport) {
        let mut index = self.0.write().unwrap();
        match by_name(&index.service_imports, &object.namespace, &object.name) {
            None => index.mark_modified(),
            Some(old) if service_import_changed(old, &object) => index.mark_multicluster_modified(),
            _ => {}
        }
        put(
            &mut index.service_imports,
            object.namespace.clone(),
            object.name.clone(),
            Arc::new(object),
        );
    }
    pub(crate) fn delete_service_import(&self, namespace: &str, name: &str) {
        let mut index = self.0.write().unwrap();
        remove(&mut index.service_imports, namespace, name);
        index.mark_modified();
    }
    pub(crate) fn replace_service_imports(&self, objects: Vec<ServiceImport>) {
        let mut index = self.0.write().unwrap();
        if index
            .service_imports
            .values()
            .map(HashMap::len)
            .sum::<usize>()
            != objects.len()
            || objects
                .iter()
                .any(|o| by_name(&index.service_imports, &o.namespace, &o.name).is_none())
        {
            index.mark_modified();
        }
        if objects.iter().any(|o| {
            by_name(&index.service_imports, &o.namespace, &o.name)
                .is_some_and(|old| service_import_changed(old, o))
        }) {
            index.mark_multicluster_modified();
        }
        index.service_imports.clear();
        for object in objects {
            put(
                &mut index.service_imports,
                object.namespace.clone(),
                object.name.clone(),
                Arc::new(object),
            );
        }
    }
    pub(crate) fn apply_multicluster_endpoints(&self, object: MultiClusterEndpoints) {
        let mut index = self.0.write().unwrap();
        match by_name(
            &index.multicluster_slices,
            &object.endpoints.namespace,
            &object.endpoints.name,
        ) {
            None => index.mark_modified(),
            Some(old) if multicluster_endpoints_changed(old, &object) => {
                index.mark_multicluster_modified()
            }
            _ => {}
        }
        index.apply_multicluster_endpoints(object);
    }
    pub(crate) fn delete_multicluster_endpoints(&self, namespace: &str, name: &str) {
        let mut index = self.0.write().unwrap();
        index.delete_multicluster_endpoints(namespace, name);
        index.mark_modified();
    }
    pub(crate) fn replace_multicluster_endpoints(&self, objects: Vec<MultiClusterEndpoints>) {
        let mut index = self.0.write().unwrap();
        if index
            .multicluster_slices
            .values()
            .map(HashMap::len)
            .sum::<usize>()
            != objects.len()
            || objects.iter().any(|o| {
                by_name(
                    &index.multicluster_slices,
                    &o.endpoints.namespace,
                    &o.endpoints.name,
                )
                .is_none()
            })
        {
            index.mark_modified();
        }
        if objects.iter().any(|o| {
            by_name(
                &index.multicluster_slices,
                &o.endpoints.namespace,
                &o.endpoints.name,
            )
            .is_some_and(|old| multicluster_endpoints_changed(old, o))
        }) {
            index.mark_multicluster_modified();
        }
        index.multicluster_slices.clear();
        index.multicluster_endpoints.clear();
        for object in objects {
            index.apply_multicluster_endpoints(object);
        }
    }
    pub(crate) fn apply_service(&self, object: Service) {
        let mut index = self.0.write().unwrap();
        if index
            .service_unfiltered(&object.namespace, &object.name)
            .is_some_and(|old| service_external_changed(old, &object))
        {
            index.mark_external_modified();
        }
        if service_changed(
            index.service_unfiltered(&object.namespace, &object.name),
            &object,
        ) {
            index.mark_modified();
        }
        index.apply_service(object);
    }
    pub(crate) fn delete_service(&self, namespace: &str, name: &str) {
        let mut index = self.0.write().unwrap();
        index.mark_modified();
        index.delete_service(namespace, name);
    }
    pub(crate) fn replace_services(&self, objects: Vec<Service>) {
        let mut index = self.0.write().unwrap();
        if objects.iter().any(|object| {
            index
                .service_unfiltered(&object.namespace, &object.name)
                .is_some_and(|old| service_external_changed(old, object))
        }) {
            index.mark_external_modified();
        }
        if index.services.values().map(HashMap::len).sum::<usize>() != objects.len()
            || objects.iter().any(|object| {
                service_changed(
                    index.service_unfiltered(&object.namespace, &object.name),
                    object,
                )
            })
        {
            index.mark_modified();
        }
        index.services.clear();
        index.external_names.clear();
        index.service_ips.clear();
        index.service_external_ips.clear();
        for object in objects {
            index.apply_service(object);
        }
    }
    pub(crate) fn apply_endpoints(&self, object: Endpoints) {
        let mut index = self.0.write().unwrap();
        if endpoints_changed(
            by_name(&index.slices, &object.namespace, &object.name).map(Arc::as_ref),
            &object,
        ) {
            index.mark_modified();
        }
        index.apply_endpoints(object);
    }
    pub(crate) fn delete_endpoints(&self, namespace: &str, name: &str) {
        let mut index = self.0.write().unwrap();
        index.mark_modified();
        index.delete_endpoints(namespace, name);
    }
    pub(crate) fn replace_endpoints<R>(
        &self,
        objects: Vec<Endpoints>,
        read: impl FnOnce(&Index) -> R,
    ) -> R {
        let mut index = self.0.write().unwrap();
        // KEP-752 §Implementation > Requirements: Mark changed endpoints as modified.
        if index.slices.values().map(HashMap::len).sum::<usize>() != objects.len()
            || objects.iter().any(|object| {
                endpoints_changed(
                    by_name(&index.slices, &object.namespace, &object.name).map(Arc::as_ref),
                    object,
                )
            })
        {
            index.mark_modified();
        }
        index.slices.clear();
        index.endpoints.clear();
        index.endpoint_ips.clear();
        for object in objects {
            index.apply_endpoints(object);
        }
        read(&index)
    }
    pub(crate) fn apply_pod(&self, object: Pod) {
        let mut index = self.0.write().unwrap();
        if !object.deleting
            && pod_changed(
                by_name(&index.pods, &object.namespace, &object.name).map(Arc::as_ref),
                &object,
            )
        {
            index.mark_modified();
        }
        index.apply_pod(object);
    }
    pub(crate) fn delete_pod(&self, namespace: &str, name: &str) {
        let mut index = self.0.write().unwrap();
        index.mark_modified();
        index.delete_pod(namespace, name);
    }
    pub(crate) fn replace_pods(&self, objects: Vec<Pod>) {
        let mut index = self.0.write().unwrap();
        let objects: Vec<_> = objects
            .into_iter()
            .filter_map(|object| {
                if object.deleting {
                    by_name(&index.pods, &object.namespace, &object.name)
                        .map(|previous| previous.as_ref().clone())
                } else {
                    Some(object)
                }
            })
            .collect();
        if index.pods.values().map(HashMap::len).sum::<usize>() != objects.len()
            || objects.iter().any(|object| {
                pod_changed(
                    by_name(&index.pods, &object.namespace, &object.name).map(Arc::as_ref),
                    object,
                )
            })
        {
            index.mark_modified();
        }
        index.pods.clear();
        index.pod_ips.clear();
        for object in objects {
            index.apply_pod(object);
        }
    }
    pub(crate) fn apply_namespace(&self, object: Namespace) {
        let mut index = self.0.write().unwrap();
        if !index.namespaces.contains_key(&object.name) {
            // RFC 1034 §4.3.5: exposed Namespace changes alter the zone and its SOA serial.
            index.mark_modified();
        }
        index.namespaces.insert(object.name.clone(), object);
    }
    pub(crate) fn delete_namespace(&self, name: &str) {
        let mut index = self.0.write().unwrap();
        if index.namespaces.remove(name).is_some() {
            index.mark_modified();
        }
    }
    pub(crate) fn replace_namespaces(&self, objects: Vec<Namespace>) {
        let mut index = self.0.write().unwrap();
        if index.namespaces.len() != objects.len()
            || objects
                .iter()
                .any(|object| !index.namespaces.contains_key(&object.name))
        {
            index.mark_modified();
        }
        index.namespaces = objects
            .into_iter()
            .map(|object| (object.name.clone(), object))
            .collect();
    }
}

fn service_changed(old: Option<&Service>, new: &Service) -> bool {
    old.is_none_or(|old| {
        old.version != new.version
            && (old.external_name != new.external_name
                || old.ports != new.ports
                || old.cluster_ips != new.cluster_ips
                || old.service_type != new.service_type
                // Kubernetes DNS spec 1.1.0 §2.1: readiness tolerance changes DNS answers.
                || old.tolerate_unready_endpoints != new.tolerate_unready_endpoints)
    })
}

fn service_external_changed(old: &Service, new: &Service) -> bool {
    old.version != new.version
        && (old.external_ips != new.external_ips
            || old.ports != new.ports
            // Kubernetes DNS spec 1.1.0 §2.1: readiness tolerance changes exported endpoints.
            || old.tolerate_unready_endpoints != new.tolerate_unready_endpoints)
}

fn service_import_changed(old: &ServiceImport, new: &ServiceImport) -> bool {
    old.version != new.version
        && (old.service_type != new.service_type
            || old.cluster_ips != new.cluster_ips
            || old.ports != new.ports)
}

fn multicluster_endpoints_changed(
    old: &MultiClusterEndpoints,
    new: &MultiClusterEndpoints,
) -> bool {
    old.endpoints.version != new.endpoints.version
        && (old.cluster_id != new.cluster_id
            || endpoints_changed(Some(&old.endpoints), &new.endpoints))
}

fn endpoints_changed(old: Option<&Endpoints>, new: &Endpoints) -> bool {
    old.is_none_or(|old| {
        old.version != new.version
            && (old.ports != new.ports
                // KEP-752 §Proposal > Zone (Per Endpoint): Track zone changes for DNS selection.
                || old.zones != new.zones
                || old.addresses.len() != new.addresses.len()
                // Every address field is DNS-visible: the Pod name labels an endpoint too.
                || old.addresses != new.addresses)
    })
}

fn pod_changed(old: Option<&Pod>, new: &Pod) -> bool {
    old.is_none_or(|old| old.version != new.version && old.ips != new.ips)
}
