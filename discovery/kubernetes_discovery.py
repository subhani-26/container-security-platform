"""
Kubernetes Environment Discovery Module

Discovers and inventories Kubernetes resources including pods, deployments,
services, namespaces, RBAC configurations, and network policies.
"""

import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

try:
    from kubernetes import client, config
    from kubernetes.client.rest import ApiException
    KUBERNETES_AVAILABLE = True
except ImportError:
    KUBERNETES_AVAILABLE = False
    ApiException = Exception  # fallback so references don't break


class KubernetesDiscovery:
    """Discovers and inventories Kubernetes cluster resources."""

    def __init__(self, kubeconfig_path: Optional[str] = None):
        """
        Initialize Kubernetes client.

        Args:
            kubeconfig_path: Optional path to kubeconfig file.
                             If None, tries default kubeconfig then in-cluster config.
        """
        self.connected = False
        self.core_api = None
        self.apps_api = None
        self.rbac_api = None
        self.networking_api = None

        if not KUBERNETES_AVAILABLE:
            logger.error("kubernetes Python package is not installed. "
                         "Install it with: pip install kubernetes")
            return

        try:
            if kubeconfig_path:
                config.load_kube_config(config_file=kubeconfig_path)
                logger.info("Loaded kubeconfig from %s", kubeconfig_path)
            else:
                try:
                    config.load_kube_config()
                    logger.info("Loaded default kubeconfig")
                except config.config_exception.ConfigException:
                    config.load_incluster_config()
                    logger.info("Loaded in-cluster config")

            self.core_api = client.CoreV1Api()
            self.apps_api = client.AppsV1Api()
            self.rbac_api = client.RbacAuthorizationV1Api()
            self.networking_api = client.NetworkingV1Api()
            self.connected = True

        except config.config_exception.ConfigException as e:
            logger.error("Failed to load Kubernetes config: %s", e)
        except Exception as e:
            logger.error("Failed to initialize Kubernetes client: %s", e)

    # ------------------------------------------------------------------
    # Connectivity
    # ------------------------------------------------------------------

    def is_connected(self) -> bool:
        """Test API server connectivity."""
        if not self.connected or self.core_api is None:
            return False
        try:
            self.core_api.get_api_versions()
            return True
        except ApiException as e:
            logger.error("Kubernetes API connectivity check failed: %s", e)
            return False
        except Exception as e:
            logger.error("Kubernetes connectivity error: %s", e)
            return False

    # ------------------------------------------------------------------
    # Pod helpers
    # ------------------------------------------------------------------

    def get_pod_security_context(self, pod) -> dict:
        """
        Extract security context details from a pod object.

        Args:
            pod: A Kubernetes V1Pod object or a dict with pod spec.

        Returns:
            dict with pod-level and per-container security contexts.
        """
        result = {
            "pod_security_context": None,
            "container_security_contexts": [],
        }

        try:
            # Handle both V1Pod objects and plain dicts
            if isinstance(pod, dict):
                spec = pod.get("spec", {})
                pod_sc = spec.get("security_context") or spec.get("securityContext")
                containers = spec.get("containers", [])
            else:
                spec = pod.spec
                pod_sc = spec.security_context
                containers = spec.containers or []

            # Pod-level security context
            if pod_sc:
                if isinstance(pod_sc, dict):
                    result["pod_security_context"] = pod_sc
                else:
                    result["pod_security_context"] = {
                        "run_as_user": pod_sc.run_as_user,
                        "run_as_group": pod_sc.run_as_group,
                        "run_as_non_root": pod_sc.run_as_non_root,
                        "fs_group": pod_sc.fs_group,
                        "supplemental_groups": pod_sc.supplemental_groups,
                        "seccomp_profile": (
                            pod_sc.seccomp_profile.type
                            if pod_sc.seccomp_profile else None
                        ),
                    }

            # Per-container security contexts
            for ctr in containers:
                if isinstance(ctr, dict):
                    name = ctr.get("name", "unknown")
                    sc = ctr.get("security_context") or ctr.get("securityContext")
                    ctx_dict = sc if isinstance(sc, dict) else None
                else:
                    name = ctr.name
                    sc = ctr.security_context
                    ctx_dict = None
                    if sc:
                        ctx_dict = {
                            "privileged": sc.privileged,
                            "run_as_user": sc.run_as_user,
                            "run_as_non_root": sc.run_as_non_root,
                            "read_only_root_filesystem": sc.read_only_root_filesystem,
                            "allow_privilege_escalation": sc.allow_privilege_escalation,
                            "capabilities": None,
                        }
                        if sc.capabilities:
                            ctx_dict["capabilities"] = {
                                "add": sc.capabilities.add,
                                "drop": sc.capabilities.drop,
                            }

                result["container_security_contexts"].append({
                    "container_name": name,
                    "security_context": ctx_dict,
                })

        except Exception as e:
            logger.error("Error extracting pod security context: %s", e)

        return result

    # ------------------------------------------------------------------
    # Resource listing
    # ------------------------------------------------------------------

    def get_pods(self, namespace: str = "default") -> list:
        """
        List pods in a namespace.

        Returns:
            List of dicts with pod details including security contexts and volumes.
        """
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        pods = []
        try:
            pod_list = self.core_api.list_namespaced_pod(namespace=namespace)
            for pod in pod_list.items:
                containers = []
                for ctr in (pod.spec.containers or []):
                    containers.append({
                        "name": ctr.name,
                        "image": ctr.image,
                        "ports": [
                            {"container_port": p.container_port, "protocol": p.protocol}
                            for p in (ctr.ports or [])
                        ],
                        "security_context": self._serialize_security_context(ctr.security_context),
                    })

                volumes = []
                for vol in (pod.spec.volumes or []):
                    vol_info = {"name": vol.name, "type": "unknown"}
                    if vol.host_path:
                        vol_info["type"] = "hostPath"
                        vol_info["path"] = vol.host_path.path
                    elif vol.empty_dir is not None:
                        vol_info["type"] = "emptyDir"
                    elif vol.config_map:
                        vol_info["type"] = "configMap"
                        vol_info["config_map_name"] = vol.config_map.name
                    elif vol.secret:
                        vol_info["type"] = "secret"
                        vol_info["secret_name"] = vol.secret.secret_name
                    elif vol.persistent_volume_claim:
                        vol_info["type"] = "persistentVolumeClaim"
                        vol_info["claim_name"] = vol.persistent_volume_claim.claim_name
                    volumes.append(vol_info)

                security_context = self.get_pod_security_context(pod)

                pods.append({
                    "name": pod.metadata.name,
                    "namespace": pod.metadata.namespace,
                    "status": pod.status.phase,
                    "containers": containers,
                    "security_context": security_context,
                    "volumes": volumes,
                    "host_network": pod.spec.host_network or False,
                    "host_pid": pod.spec.host_pid or False,
                    "host_ipc": pod.spec.host_ipc or False,
                    "service_account": pod.spec.service_account_name,
                    "labels": dict(pod.metadata.labels or {}),
                    "annotations": dict(pod.metadata.annotations or {}),
                    "node_name": pod.spec.node_name,
                    "created_at": (
                        pod.metadata.creation_timestamp.isoformat()
                        if pod.metadata.creation_timestamp else None
                    ),
                })

        except ApiException as e:
            logger.error("API error listing pods in namespace '%s': %s", namespace, e)
        except Exception as e:
            logger.error("Error listing pods: %s", e)

        return pods

    def get_all_pods(self) -> list:
        """List pods across all namespaces."""
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        pods = []
        try:
            namespaces = self.get_namespaces()
            for ns in namespaces:
                ns_pods = self.get_pods(namespace=ns["name"])
                pods.extend(ns_pods)
        except Exception as e:
            logger.error("Error listing all pods: %s", e)

        return pods

    def get_deployments(self, namespace: str = "default") -> list:
        """List deployments in a namespace."""
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        deployments = []
        try:
            dep_list = self.apps_api.list_namespaced_deployment(namespace=namespace)
            for dep in dep_list.items:
                deployments.append({
                    "name": dep.metadata.name,
                    "namespace": dep.metadata.namespace,
                    "replicas": dep.spec.replicas,
                    "ready_replicas": (
                        dep.status.ready_replicas if dep.status else None
                    ),
                    "available_replicas": (
                        dep.status.available_replicas if dep.status else None
                    ),
                    "labels": dict(dep.metadata.labels or {}),
                    "selector": (
                        dict(dep.spec.selector.match_labels or {})
                        if dep.spec.selector else {}
                    ),
                    "strategy": (
                        dep.spec.strategy.type if dep.spec.strategy else None
                    ),
                    "created_at": (
                        dep.metadata.creation_timestamp.isoformat()
                        if dep.metadata.creation_timestamp else None
                    ),
                })

        except ApiException as e:
            logger.error("API error listing deployments in '%s': %s", namespace, e)
        except Exception as e:
            logger.error("Error listing deployments: %s", e)

        return deployments

    def get_services(self, namespace: str = "default") -> list:
        """List services in a namespace."""
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        services = []
        try:
            svc_list = self.core_api.list_namespaced_service(namespace=namespace)
            for svc in svc_list.items:
                ports = []
                for p in (svc.spec.ports or []):
                    ports.append({
                        "name": p.name,
                        "port": p.port,
                        "target_port": str(p.target_port),
                        "protocol": p.protocol,
                        "node_port": p.node_port,
                    })

                services.append({
                    "name": svc.metadata.name,
                    "namespace": svc.metadata.namespace,
                    "type": svc.spec.type,
                    "cluster_ip": svc.spec.cluster_ip,
                    "external_ips": svc.spec.external_i_ps,
                    "ports": ports,
                    "selector": dict(svc.spec.selector or {}),
                    "labels": dict(svc.metadata.labels or {}),
                    "created_at": (
                        svc.metadata.creation_timestamp.isoformat()
                        if svc.metadata.creation_timestamp else None
                    ),
                })

        except ApiException as e:
            logger.error("API error listing services in '%s': %s", namespace, e)
        except Exception as e:
            logger.error("Error listing services: %s", e)

        return services

    def get_namespaces(self) -> list:
        """List all namespaces."""
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        namespaces = []
        try:
            ns_list = self.core_api.list_namespace()
            for ns in ns_list.items:
                namespaces.append({
                    "name": ns.metadata.name,
                    "status": ns.status.phase,
                    "labels": dict(ns.metadata.labels or {}),
                    "annotations": dict(ns.metadata.annotations or {}),
                    "created_at": (
                        ns.metadata.creation_timestamp.isoformat()
                        if ns.metadata.creation_timestamp else None
                    ),
                })

        except ApiException as e:
            logger.error("API error listing namespaces: %s", e)
        except Exception as e:
            logger.error("Error listing namespaces: %s", e)

        return namespaces

    def get_roles_and_bindings(self, namespace: str = "default") -> dict:
        """
        Get RBAC Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings.

        Returns:
            Dict with keys: roles, cluster_roles, role_bindings, cluster_role_bindings.
        """
        result = {
            "roles": [],
            "cluster_roles": [],
            "role_bindings": [],
            "cluster_role_bindings": [],
        }

        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return result

        try:
            # Namespace-scoped roles
            roles = self.rbac_api.list_namespaced_role(namespace=namespace)
            for role in roles.items:
                rules = []
                for rule in (role.rules or []):
                    rules.append({
                        "api_groups": rule.api_groups,
                        "resources": rule.resources,
                        "verbs": rule.verbs,
                        "resource_names": rule.resource_names,
                    })
                result["roles"].append({
                    "name": role.metadata.name,
                    "namespace": role.metadata.namespace,
                    "rules": rules,
                    "labels": dict(role.metadata.labels or {}),
                })
        except ApiException as e:
            logger.error("API error listing roles: %s", e)

        try:
            # Cluster-scoped roles
            cluster_roles = self.rbac_api.list_cluster_role()
            for cr in cluster_roles.items:
                rules = []
                for rule in (cr.rules or []):
                    rules.append({
                        "api_groups": rule.api_groups,
                        "resources": rule.resources,
                        "verbs": rule.verbs,
                        "resource_names": rule.resource_names,
                    })
                result["cluster_roles"].append({
                    "name": cr.metadata.name,
                    "rules": rules,
                    "labels": dict(cr.metadata.labels or {}),
                })
        except ApiException as e:
            logger.error("API error listing cluster roles: %s", e)

        try:
            # Namespace-scoped role bindings
            bindings = self.rbac_api.list_namespaced_role_binding(namespace=namespace)
            for rb in bindings.items:
                subjects = []
                for subj in (rb.subjects or []):
                    subjects.append({
                        "kind": subj.kind,
                        "name": subj.name,
                        "namespace": subj.namespace,
                        "api_group": subj.api_group,
                    })
                result["role_bindings"].append({
                    "name": rb.metadata.name,
                    "namespace": rb.metadata.namespace,
                    "role_ref": {
                        "kind": rb.role_ref.kind,
                        "name": rb.role_ref.name,
                        "api_group": rb.role_ref.api_group,
                    },
                    "subjects": subjects,
                })
        except ApiException as e:
            logger.error("API error listing role bindings: %s", e)

        try:
            # Cluster-scoped role bindings
            crb_list = self.rbac_api.list_cluster_role_binding()
            for crb in crb_list.items:
                subjects = []
                for subj in (crb.subjects or []):
                    subjects.append({
                        "kind": subj.kind,
                        "name": subj.name,
                        "namespace": subj.namespace,
                        "api_group": subj.api_group,
                    })
                result["cluster_role_bindings"].append({
                    "name": crb.metadata.name,
                    "role_ref": {
                        "kind": crb.role_ref.kind,
                        "name": crb.role_ref.name,
                        "api_group": crb.role_ref.api_group,
                    },
                    "subjects": subjects,
                })
        except ApiException as e:
            logger.error("API error listing cluster role bindings: %s", e)

        return result

    def get_network_policies(self, namespace: str = "default") -> list:
        """Get network policies in a namespace."""
        if not self.connected:
            logger.warning("Not connected to Kubernetes cluster")
            return []

        policies = []
        try:
            np_list = self.networking_api.list_namespaced_network_policy(
                namespace=namespace
            )
            for np in np_list.items:
                policy_types = np.spec.policy_types or []

                ingress_rules = []
                for rule in (np.spec.ingress or []):
                    ingress_rules.append({
                        "ports": [
                            {"port": p.port, "protocol": p.protocol}
                            for p in (rule.ports or [])
                        ],
                        "from": [
                            self._serialize_network_policy_peer(peer)
                            for peer in (getattr(rule, "from_", None)
                                         or getattr(rule, "_from", None)
                                         or [])
                        ],
                    })

                egress_rules = []
                for rule in (np.spec.egress or []):
                    egress_rules.append({
                        "ports": [
                            {"port": p.port, "protocol": p.protocol}
                            for p in (rule.ports or [])
                        ],
                        "to": [
                            self._serialize_network_policy_peer(peer)
                            for peer in (rule.to or [])
                        ],
                    })

                policies.append({
                    "name": np.metadata.name,
                    "namespace": np.metadata.namespace,
                    "policy_types": policy_types,
                    "pod_selector": (
                        dict(np.spec.pod_selector.match_labels or {})
                        if np.spec.pod_selector and np.spec.pod_selector.match_labels
                        else {}
                    ),
                    "ingress": ingress_rules,
                    "egress": egress_rules,
                    "labels": dict(np.metadata.labels or {}),
                })

        except ApiException as e:
            logger.error("API error listing network policies in '%s': %s",
                         namespace, e)
        except Exception as e:
            logger.error("Error listing network policies: %s", e)

        return policies

    # ------------------------------------------------------------------
    # Authorized read-only etcd discovery & check (A5)
    # ------------------------------------------------------------------

    @staticmethod
    def check_etcd_endpoint(
        host: str = "127.0.0.1",
        port: int = 2379,
        timeout: float = 2.0,
        use_tls: bool = False,
    ) -> dict:
        """Perform a safe, read-only signature check against an etcd HTTP endpoint.

        Queries ``/version`` only (never reads ``/v3/kv/*`` keys or Secrets).
        Matches Choi et al. (2024) Section III-B / Table 2 signatures.
        """
        import requests

        scheme = "https" if use_tls else "http"
        base = f"{scheme}://{host}:{port}"
        result: dict[str, Any] = {
            "endpoint": f"{base}/version",
            "reachable": False,
            "is_etcd": False,
            "unauthenticated": False,
            "status_code": None,
            "etcd_version": None,
        }
        try:
            resp = requests.get(f"{base}/version", timeout=timeout, verify=use_tls)
            result["reachable"] = True
            result["status_code"] = resp.status_code
            if resp.status_code == 200:
                try:
                    data = resp.json()
                    if isinstance(data, dict) and "etcdserver" in data:
                        result["is_etcd"] = True
                        result["unauthenticated"] = True
                        result["etcd_version"] = data.get("etcdserver")
                except Exception:  # noqa: BLE001
                    pass
            elif resp.status_code == 404 and "404 page not found" in (resp.text or "").lower():
                result["is_etcd"] = True
        except Exception as exc:  # noqa: BLE001
            result["error"] = str(exc)
        return result

    def get_etcd_resources(self, namespace: str = "kube-system") -> list:
        """Collect etcd pods/services in ``kube-system`` (best-effort, read-only)."""
        if not self.connected or self.core_api is None:
            return []
        etcd_items: list = []
        try:
            for pod in self.get_pods(namespace=namespace):
                name = str(pod.get("name") or "").lower()
                comp = str((pod.get("labels") or {}).get("component") or "").lower()
                if "etcd" in name or comp == "etcd":
                    etcd_items.append(pod)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not read etcd pods from %s: %s", namespace, exc)
        try:
            for svc in self.get_services(namespace=namespace):
                if "etcd" in str(svc.get("name") or "").lower():
                    etcd_items.append(svc)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Could not read etcd services from %s: %s", namespace, exc)
        return etcd_items

    # ------------------------------------------------------------------
    # Full discovery
    # ------------------------------------------------------------------

    def discover_all(self, namespace: str = "default") -> dict:
        """
        Run full Kubernetes environment discovery.

        Args:
            namespace: Target namespace (individual resource calls may span all).

        Returns:
            Structured dict with the full cluster inventory.
        """
        logger.info("Starting full Kubernetes discovery (namespace=%s)", namespace)

        discovery = {
            "connected": self.is_connected(),
            "namespace": namespace,
            "pods": [],
            "all_pods": [],
            "deployments": [],
            "services": [],
            "namespaces": [],
            "rbac": {},
            "network_policies": [],
        }

        if not discovery["connected"]:
            logger.warning("Not connected — returning empty discovery")
            return discovery

        discovery["namespaces"] = self.get_namespaces()
        discovery["pods"] = self.get_pods(namespace=namespace)
        discovery["all_pods"] = self.get_all_pods()
        discovery["deployments"] = self.get_deployments(namespace=namespace)
        discovery["services"] = self.get_services(namespace=namespace)
        discovery["rbac"] = self.get_roles_and_bindings(namespace=namespace)
        discovery["network_policies"] = self.get_network_policies(namespace=namespace)
        discovery["etcd_resources"] = (
            [] if namespace == "kube-system" else self.get_etcd_resources(namespace="kube-system")
        )

        logger.info(
            "Kubernetes discovery complete: %d namespaces, %d pods (ns), "
            "%d pods (all), %d deployments, %d services, %d network policies, %d etcd resources",
            len(discovery["namespaces"]),
            len(discovery["pods"]),
            len(discovery["all_pods"]),
            len(discovery["deployments"]),
            len(discovery["services"]),
            len(discovery["network_policies"]),
            len(discovery["etcd_resources"]),
        )

        return discovery

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _serialize_security_context(sc):
        """Convert a V1SecurityContext to a plain dict."""
        if sc is None:
            return None
        return {
            "privileged": sc.privileged,
            "run_as_user": sc.run_as_user,
            "run_as_non_root": sc.run_as_non_root,
            "read_only_root_filesystem": sc.read_only_root_filesystem,
            "allow_privilege_escalation": sc.allow_privilege_escalation,
            "capabilities": {
                "add": sc.capabilities.add,
                "drop": sc.capabilities.drop,
            } if sc.capabilities else None,
        }

    @staticmethod
    def _serialize_network_policy_peer(peer):
        """Convert a V1NetworkPolicyPeer to a plain dict."""
        result = {}
        if peer.ip_block:
            result["ip_block"] = {
                "cidr": peer.ip_block.cidr,
                "except": peer.ip_block._except,
            }
        if peer.namespace_selector:
            result["namespace_selector"] = (
                dict(peer.namespace_selector.match_labels or {})
            )
        if peer.pod_selector:
            result["pod_selector"] = (
                dict(peer.pod_selector.match_labels or {})
            )
        return result
