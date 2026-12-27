"""API client for the Container Security Platform backend."""

import requests
from typing import Optional, List, Dict, Any

API_BASE = "http://localhost:8000"


class APIClient:
    """HTTP client for the Container Security Platform FastAPI backend."""

    def __init__(self, base_url: str = API_BASE):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})

    def _get(self, path: str, params: Optional[Dict] = None) -> Any:
        try:
            response = self.session.get(f"{self.base_url}{path}", params=params, timeout=10)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            return None
        except requests.exceptions.HTTPError:
            return None
        except Exception:
            return None

    def _post(
        self,
        path: str,
        data: Optional[Dict] = None,
        params: Optional[Dict] = None,
    ) -> Any:
        try:
            response = self.session.post(
                f"{self.base_url}{path}",
                json=data or {},
                params=params,
                timeout=30,
            )
            response.raise_for_status()
            return response.json()
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            return None
        except requests.exceptions.HTTPError:
            return None
        except Exception:
            return None

    def is_backend_alive(self) -> bool:
        """Ping /health to check if backend is reachable."""
        try:
            response = self.session.get(f"{self.base_url}/health", timeout=5)
            return response.status_code == 200
        except Exception:
            return False

    def get_scans(self) -> List[Dict]:
        """Get all scans."""
        result = self._get("/scans")
        if result is None:
            return []
        return result if isinstance(result, list) else []

    def get_scan(self, scan_id: str) -> Dict:
        """Get a single scan by ID."""
        result = self._get(f"/scan/{scan_id}")
        return result if result else {}

    def get_containers(self, scan_id: Optional[str] = None) -> List[Dict]:
        """Get all containers, optionally filtered by scan_id."""
        params = {}
        if scan_id:
            params["scan_id"] = scan_id
        result = self._get("/containers", params=params)
        if result is None:
            return []
        return result if isinstance(result, list) else []

    def get_findings(
        self,
        scan_id: Optional[str] = None,
        severity: Optional[str] = None,
        rule_id: Optional[str] = None,
        skip: int = 0,
        limit: int = 500,
    ) -> List[Dict]:
        """Get findings with optional filters."""
        params: Dict[str, Any] = {"skip": skip, "limit": limit}
        if scan_id:
            params["scan_id"] = scan_id
        if severity:
            params["severity"] = severity
        if rule_id:
            params["rule_id"] = rule_id
        result = self._get("/findings", params=params)
        if result is None:
            return []
        return result if isinstance(result, list) else []

    def get_vulnerabilities(
        self,
        scan_id: Optional[str] = None,
        severity: Optional[str] = None,
        skip: int = 0,
        limit: int = 500,
    ) -> List[Dict]:
        """Get vulnerabilities with optional filters."""
        params: Dict[str, Any] = {"skip": skip, "limit": limit}
        if scan_id:
            params["scan_id"] = scan_id
        if severity:
            params["severity"] = severity
        result = self._get("/vulnerabilities", params=params)
        if result is None:
            return []
        return result if isinstance(result, list) else []

    def get_risk_summary(self, scan_id: Optional[str] = None) -> Dict:
        """Get aggregated risk summary."""
        params = {}
        if scan_id:
            params["scan_id"] = scan_id
        result = self._get("/risk-summary", params=params)
        return result if result else {}

    def get_risk_assessments(
        self,
        scan_id: Optional[str] = None,
        skip: int = 0,
        limit: int = 500,
    ) -> List[Dict]:
        """Get risk assessments."""
        params: Dict[str, Any] = {"skip": skip, "limit": limit}
        if scan_id:
            params["scan_id"] = scan_id
        result = self._get("/risk-assessments", params=params)
        if result is None:
            return []
        return result if isinstance(result, list) else []

    def get_report(self, scan_id: str) -> Dict:
        """Get a full report for a scan."""
        result = self._get(f"/reports/{scan_id}")
        return result if result else {}

    def start_docker_scan(self, include_vulnerabilities: bool = True) -> Dict:
        """Trigger a new Docker scan."""
        result = self._post(
            "/scan/docker",
            params={"include_vulnerabilities": str(include_vulnerabilities).lower()},
        )
        return result if result else {}

    def start_kubernetes_scan(self, namespace: str = "default") -> Dict:
        """Trigger a new Kubernetes scan."""
        result = self._post("/scan/kubernetes", params={"namespace": namespace})
        return result if result else {}
