"""API client for the Container Security Platform backend."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import requests

API_BASE = "http://localhost:8000"


class APIClient:
    """HTTP client for the Container Security Platform FastAPI backend."""

    def __init__(self, base_url: str = API_BASE):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.session.headers.update({"Content-Type": "application/json"})
        self.last_error: Optional[str] = None

    def _record_http_error(self, exc: requests.exceptions.HTTPError, path: str) -> None:
        detail = ""
        resp = exc.response
        if resp is not None:
            try:
                body = resp.json()
                if isinstance(body, dict) and body.get("detail"):
                    detail = f" — {body['detail']}"
            except Exception:  # noqa: BLE001
                detail = f" — {resp.text[:160]}" if resp.text else ""
            self.last_error = f"HTTP {resp.status_code} on {path}{detail}"
        else:
            self.last_error = f"HTTP error on {path}: {exc}"

    def _get(self, path: str, params: Optional[Dict] = None) -> Any:
        try:
            response = self.session.get(f"{self.base_url}{path}", params=params, timeout=10)
            response.raise_for_status()
            self.last_error = None
            return response.json()
        except requests.exceptions.ConnectionError:
            self.last_error = f"Cannot connect to backend at {self.base_url}."
            return None
        except requests.exceptions.Timeout:
            self.last_error = f"Request to {path} timed out."
            return None
        except requests.exceptions.HTTPError as exc:
            self._record_http_error(exc, path)
            return None
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"Unexpected error calling {path}: {exc}"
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
            self.last_error = None
            return response.json()
        except requests.exceptions.ConnectionError:
            self.last_error = f"Cannot connect to backend at {self.base_url}."
            return None
        except requests.exceptions.Timeout:
            self.last_error = f"Request to {path} timed out."
            return None
        except requests.exceptions.HTTPError as exc:
            self._record_http_error(exc, path)
            return None
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"Unexpected error calling {path}: {exc}"
            return None

    def is_backend_alive(self) -> bool:
        """Ping /health to check if backend is reachable."""
        try:
            response = self.session.get(f"{self.base_url}/health", timeout=5)
            ok = response.status_code == 200
            if ok:
                self.last_error = None
            else:
                self.last_error = f"Backend health check returned HTTP {response.status_code}."
            return ok
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"Backend unreachable at {self.base_url}: {exc}"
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

    def get_report(self, scan_id: str, save: bool = False) -> Dict:
        """Get a full report for a scan."""
        params = {"save": "true"} if save else None
        result = self._get(f"/reports/{scan_id}", params=params)
        return result if result else {}

    def download_report_file(self, scan_id: str, fmt: str = "html") -> Optional[bytes]:
        """Download a generated HTML or JSON report file from the backend."""
        path = f"/reports/{scan_id}/download"
        try:
            response = self.session.get(
                f"{self.base_url}{path}",
                params={"format": fmt},
                timeout=30,
            )
            response.raise_for_status()
            self.last_error = None
            return response.content
        except requests.exceptions.ConnectionError:
            self.last_error = f"Cannot connect to backend at {self.base_url}."
            return None
        except requests.exceptions.Timeout:
            self.last_error = f"Downloading {fmt.upper()} report timed out."
            return None
        except requests.exceptions.HTTPError as exc:
            self._record_http_error(exc, path)
            return None
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"Failed to download {fmt.upper()} report: {exc}"
            return None

    def get_saved_reports(self) -> List[Dict]:
        """List saved report files on the backend."""
        result = self._get("/reports")
        if isinstance(result, dict):
            return result.get("reports", [])
        return []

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
