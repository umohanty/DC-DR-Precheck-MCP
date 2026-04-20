import json
import warnings
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import requests
from fastmcp import FastMCP
from urllib3.exceptions import InsecureRequestWarning

warnings.filterwarnings("ignore", category=InsecureRequestWarning)


class MCPError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


@dataclass
class VManageConfig:
    host: str
    port: str
    username: str
    password: str


class Authentication:
    @staticmethod
    def get_jsessionid(config: VManageConfig) -> str:
        url = f"https://{config.host}:{config.port}/j_security_check"
        payload = {"j_username": config.username, "j_password": config.password}

        try:
            response = requests.post(url=url, data=payload, verify=False, timeout=30)
            cookies = response.headers["Set-Cookie"]
        except requests.RequestException as exc:
            raise MCPError(-32001, f"Authentication request failed for {config.host}", str(exc)) from exc
        except KeyError as exc:
            raise MCPError(-32001, f"Login failed for {config.host}: missing JSESSIONID") from exc

        jsessionid = cookies.split(";")[0]
        if "JSESSIONID" not in jsessionid:
            raise MCPError(-32001, f"Login failed for {config.host}: invalid credentials or session")
        return jsessionid

    @staticmethod
    def get_token(config: VManageConfig, jsessionid: str) -> str | None:
        headers = {"Cookie": jsessionid}
        url = f"https://{config.host}:{config.port}/dataservice/client/token"

        try:
            response = requests.get(url=url, headers=headers, verify=False, timeout=30)
        except requests.RequestException as exc:
            raise MCPError(-32001, f"Failed to obtain XSRF token for {config.host}", str(exc)) from exc

        if response.status_code == 200:
            return response.text
        return None


class VManageClient:
    def __init__(self, config: VManageConfig) -> None:
        self.config = config
        jsessionid = Authentication.get_jsessionid(config)
        token = Authentication.get_token(config, jsessionid)
        self.headers = {"Cookie": jsessionid, "X-XSRF-TOKEN": token} if token else {"Cookie": jsessionid}

    def _get(self, path: str) -> Any:
        url = f"https://{self.config.host}:{self.config.port}{path}"
        try:
            response = requests.get(url, headers=self.headers, verify=False, timeout=60)
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            raise MCPError(-32002, f"GET {path} failed for {self.config.host}", str(exc)) from exc

    def _post(self, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"https://{self.config.host}:{self.config.port}{path}"
        try:
            response = requests.post(
                url,
                headers=self.headers,
                data=payload or {},
                verify=False,
                timeout=60,
            )
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            raise MCPError(-32002, f"POST {path} failed for {self.config.host}", str(exc)) from exc

    def get_device_list(self) -> dict[str, Any]:
        data = self._get("/dataservice/disasterrecovery/localdc")
        if not isinstance(data, list):
            raise MCPError(-32003, "Unexpected response format for device list")
        return {"items": format_device_list(data)}

    def get_replication_details(self) -> dict[str, Any]:
        data = self._get("/dataservice/disasterrecovery/details")
        if "replicationDetails" not in data:
            raise MCPError(-32003, "Unexpected response format for replication details")
        return {"items": format_replication_details(data["replicationDetails"])}

    def get_dr_status(self) -> dict[str, Any]:
        data = self._get("/dataservice/disasterrecovery/drstatus")
        if not isinstance(data, list):
            raise MCPError(-32003, "Unexpected response format for disaster recovery status")
        return {"items": format_dr_status(data)}

    def get_cluster_management_list(self) -> dict[str, Any]:
        data = self._get("/dataservice/clusterManagement/list").get("data", [])
        if not isinstance(data, list):
            raise MCPError(-32003, "Unexpected response format for cluster management list")
        return {"items": format_cluster_management_list(data)}

    def get_reachability_list(self) -> dict[str, Any]:
        data = self._get("/dataservice/clusterManagement/health/status").get("data", [])
        if not isinstance(data, list):
            raise MCPError(-32003, "Unexpected response format for reachability list")
        return {"items": format_reachability_list(data)}

    def get_vbond_list(self) -> list[str]:
        data = self._get("/dataservice/device/monitor").get("data", [])
        if not isinstance(data, list):
            raise MCPError(-32003, "Unexpected response format for device monitor list")
        return [item.get("system-ip", "") for item in data if item.get("device-type") == "vbond"]

    def get_serial_list(self) -> dict[str, Any]:
        vbond_list = self.get_vbond_list()
        serials_by_vbond: dict[str, list[str]] = {}
        detailed_results: list[dict[str, Any]] = []

        for vbond in vbond_list:
            path = f"/dataservice/device/orchestrator/validvsmarts?deviceId={vbond}"
            data = self._get(path).get("data", [])
            if not isinstance(data, list):
                raise MCPError(-32003, f"Unexpected response format for valid vSmarts on {vbond}")
            formatted = format_serial_list(data)
            serials_by_vbond[vbond] = sorted(item["serial_number"] for item in formatted)
            detailed_results.append({"vbond": vbond, "items": formatted})

        return {
            "vbond_devices": vbond_list,
            "serial_details": detailed_results,
            "consistency_check": compare_vdevice_name(serials_by_vbond, vbond_list),
        }

    def send_to_controller(self) -> dict[str, Any]:
        data = self._post("/dataservice/certificate/vedge/list?action=push")
        return {"status": "Task Successful", "response": data}


def format_timestamp(epoch_ms: int | float | None) -> str:
    if not epoch_ms:
        return ""
    return datetime.fromtimestamp(epoch_ms / 1000).strftime("%Y-%m-%d %H:%M:%S")


def format_device_list(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    formatted_data = []
    for item in raw_data:
        if "dcName" in item and "nodes" in item:
            nodes = [
                {
                    "host_name": node.get("hostName", ""),
                    "device_ip": node.get("deviceIP", ""),
                    "state": node.get("state", ""),
                }
                for node in item["nodes"]
            ]
            formatted_data.append({"dc_name": item["dcName"], "nodes": nodes})
    return formatted_data


def format_replication_details(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "last_replicated": format_timestamp(item.get("lastReplicated")),
            "export_duration": item.get("exportDuration", ""),
            "export_size": item.get("exportSize", ""),
            "replication_status": item.get("replicationStatus", ""),
        }
        for item in raw_data
    ]


def format_dr_status(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "management_ip": item.get("mgmtIPAddress", ""),
            "data_center_personality": item.get("dcPersonality", ""),
        }
        for item in raw_data
    ]


def format_cluster_management_list(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    formatted_data = []
    for item in raw_data:
        if item.get("isIPConfigured"):
            for data in item.get("data", []):
                config = data.get("configJson", {})
                formatted_data.append(
                    {
                        "vmanage_id": data.get("vmanageID", ""),
                        "uuid": config.get("uuid", ""),
                        "host_name": config.get("host-name", ""),
                        "device_ip": config.get("deviceIP", ""),
                        "state": config.get("state", ""),
                        "container_manager": config.get("container-manager", ""),
                        "persona": config.get("persona", ""),
                    }
                )
    return formatted_data


def format_reachability_list(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "device_ip": item.get("deviceIP", ""),
            "statistics_db": item.get("statistics-db", False),
            "application_server": item.get("application-server", False),
            "messaging_server": item.get("messaging-server", False),
            "configuration_db": item.get("configuration-db", False),
        }
        for item in raw_data
    ]


def format_serial_list(raw_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "vdevice_data_key": item.get("vdevice-dataKey", ""),
            "vdevice_name": item.get("vdevice-name", ""),
            "serial_number": item.get("serial-number", ""),
            "last_updated": format_timestamp(item.get("lastupdated")),
            "vdevice_host_name": item.get("vdevice-host-name", ""),
        }
        for item in raw_data
    ]


def compare_vdevice_name(vdevice_dict: dict[str, list[str]], vbond_list: list[str]) -> list[dict[str, Any]]:
    if not vbond_list:
        return []

    baseline = vdevice_dict.get(vbond_list[0], [])
    results = []
    for index, vbond in enumerate(vbond_list):
        results.append(
            {
                "vbond": vbond,
                "check_index": index,
                "passed": baseline == vdevice_dict.get(vbond, []),
            }
        )
    return results


def build_client(arguments: dict[str, Any], prefix: str = "") -> VManageClient:
    config = VManageConfig(
        host=require_arg(arguments, f"{prefix}host"),
        port=str(arguments.get(f"{prefix}port", "8443")),
        username=require_arg(arguments, f"{prefix}username"),
        password=require_arg(arguments, f"{prefix}password"),
    )
    return VManageClient(config)


def require_arg(arguments: dict[str, Any], name: str) -> str:
    value = arguments.get(name)
    if value in (None, ""):
        raise MCPError(-32602, f"Missing required argument: {name}")
    return str(value)


mcp = FastMCP("dc-dr-mcp")


@mcp.tool
def get_device_list(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get local disaster recovery device inventory from a vManage controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_device_list()


@mcp.tool
def get_replication_details(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get disaster recovery replication details from a vManage controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_replication_details()


@mcp.tool
def get_dr_status(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get disaster recovery status from a vManage controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_dr_status()


@mcp.tool
def get_cluster_management_list(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get cluster management data from a vManage controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_cluster_management_list()


@mcp.tool
def get_reachability_list(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get service reachability information from a vManage controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_reachability_list()


@mcp.tool
def get_serial_list(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Get valid vSmart serial data for each vBond and compare consistency."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).get_serial_list()


@mcp.tool
def send_to_controller(host: str, username: str, password: str, port: str = "8443") -> dict[str, Any]:
    """Push vedge certificate list to the controller."""
    return build_client({"host": host, "port": port, "username": username, "password": password}).send_to_controller()


@mcp.tool
def run_dc_dr_summary(
    host: str,
    username: str,
    password: str,
    dr_host: str,
    port: str = "8443",
    dr_port: str | None = None,
    dr_username: str | None = None,
    dr_password: str | None = None,
) -> dict[str, Any]:
    """Run the full DC and DR summary using both primary and DR vManage controllers."""
    primary = build_client({"host": host, "port": port, "username": username, "password": password})
    dr = build_client(
        {
            "host": dr_host,
            "port": dr_port or port,
            "username": dr_username or username,
            "password": dr_password or password,
        }
    )
    return {
        "dc": {
            "device_list": primary.get_device_list(),
            "replication_details": primary.get_replication_details(),
            "dr_status": primary.get_dr_status(),
            "cluster_management_list": primary.get_cluster_management_list(),
            "reachability_list": primary.get_reachability_list(),
            "serial_list": primary.get_serial_list(),
        },
        "dr": {
            "cluster_management_list": dr.get_cluster_management_list(),
            "reachability_list": dr.get_reachability_list(),
        },
    }


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
