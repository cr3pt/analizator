# FILE: src/analizator/detect/sigma_windows.py
"""Windows event log records as Sigma events (T-056c): services and categories like SigmaHQ.

Services follow the SigmaHQ windows logsource map (channel -> service). Categories come from
Sysmon event ids, Security 4688 (process_creation, with the Sysmon field names added: Image,
ParentImage, User) and PowerShell 4103/4104 and classic 400/600/800. Field names stay as in the
event data, plus EventID, Provider_Name, Channel and Computer as Sigma's Windows rules use them.
"""
from typing import Any

SERVICES = {
    "microsoft-windows-ntfs/operational": "ntfs",
    "microsoft-windows-dfsn-server/admin": "dfsn-server",
    "microsoft-windows-vhdmp-operational": "vhdmp",
    "powershellcore/operational": "powershell",
    "microsoft-windows-terminalservices-gateway/operational": "terminalservices-gateway",
    "microsoft-windows-terminalservices-rdpclient/operational": "terminalservices-rdpclient",
    "security": "security", "system": "system", "application": "application",
    "windows powershell": "powershell-classic", "microsoft-windows-powershell/operational": "powershell",
    "microsoft-windows-sysmon/operational": "sysmon", "microsoft-windows-taskscheduler/operational": "taskscheduler",
    "microsoft-windows-windows defender/operational": "windefend",
    "microsoft-windows-terminalservices-localsessionmanager/operational": "terminalservices-localsessionmanager",
    "microsoft-windows-terminalservices-remoteconnectionmanager/operational": "terminalservices-remoteconnectionmanager",
    "microsoft-windows-wmi-activity/operational": "wmi", "microsoft-windows-codeintegrity/operational": "codeintegrity-operational",
    "microsoft-windows-bits-client/operational": "bits-client", "dns server": "dns-server",
    "microsoft-windows-dns-client/operational": "dns-client",
    "microsoft-windows-windows firewall with advanced security/firewall": "firewall-as",
    "microsoft-windows-ntlm/operational": "ntlm", "microsoft-windows-smbclient/security": "smbclient-security",
    "microsoft-windows-smbserver/security": "smbserver-security",
    "microsoft-windows-printservice/admin": "printservice-admin", "microsoft-windows-printservice/operational": "printservice-operational",
    "microsoft-windows-shell-core/operational": "shell-core", "microsoft-windows-capi2/operational": "capi2",
    "microsoft-windows-appxdeployment-server/operational": "appxdeployment-server",
    "microsoft-windows-appxpackaging/operational": "appxpackaging-om", "microsoft-windows-vhdmp/operational": "vhdmp",
    "microsoft-windows-kernel-shimengine/operational": "shim-engine", "openssh/operational": "openssh",
    "microsoft-windows-diagnosis-scripted/operational": "diagnosis-scripted",
    "microsoft-windows-appmodel-runtime/admin": "appmodel-runtime", "msexchange management": "msexchange-management",
    "microsoft-windows-ldap-client/debug": "ldap_debug", "microsoft-windows-dhcp-server/operational": "dhcp",
    "microsoft-windows-driverframeworks-usermode/operational": "driver-framework",
    "microsoft-windows-security-mitigations/kernel mode": "security-mitigations",
    "microsoft-windows-security-mitigations/user mode": "security-mitigations",
    "microsoft-windows-applocker/exe and dll": "applocker", "microsoft-windows-applocker/msi and script": "applocker",
    "microsoft-windows-applocker/packaged app-deployment": "applocker",
    "microsoft-windows-applocker/packaged app-execution": "applocker",
}
SYSMON = {1: ("process_creation",), 2: ("file_change",), 3: ("network_connection",), 4: ("sysmon_status",),
          5: ("process_termination",), 6: ("driver_load",), 7: ("image_load",), 8: ("create_remote_thread",),
          9: ("raw_access_thread",), 10: ("process_access",), 11: ("file_event",),
          12: ("registry_event", "registry_add", "registry_delete"), 13: ("registry_event", "registry_set"),
          14: ("registry_event", "registry_rename"), 15: ("create_stream_hash",), 16: ("sysmon_status",),
          17: ("pipe_created",), 18: ("pipe_created",), 19: ("wmi_event",), 20: ("wmi_event",), 21: ("wmi_event",),
          22: ("dns_query",), 23: ("file_delete",), 24: ("clipboard_capture",), 25: ("process_tampering",),
          26: ("file_delete", "file_delete_detected"), 27: ("file_block_executable",), 28: ("file_block_shredding",),
          29: ("file_executable_detected",), 255: ("sysmon_error",)}
SYSMON_PROVIDER = "microsoft-windows-sysmon"


def _categories(eid: int | None, provider: str, channel: str) -> set[str]:
    if provider == SYSMON_PROVIDER and eid in SYSMON:
        cats = set(SYSMON[eid])
        if eid == 12:  # registry_add / registry_delete by the event type
            cats -= {"registry_add", "registry_delete"}
        return cats
    if channel == "security" and eid == 4688:
        return {"process_creation"}
    if channel in ("microsoft-windows-powershell/operational", "powershellcore/operational"):
        return {4103: {"ps_module"}, 4104: {"ps_script"}}.get(eid or 0, set())
    if channel == "windows powershell":
        return {400: {"ps_classic_start"}, 600: {"ps_classic_provider_start"}, 800: {"ps_classic_script"}}.get(eid or 0, set())
    return set()


def sigma_source_text(d: dict[str, Any]) -> dict[str, Any]:
    """Use known original spacing, not other Chainsaw-specific scalar conversions."""
    raw = d.get("fields") or {}
    replacements = {key: value for key, value in (d.get("tau_data") or {}).items()
                    if isinstance(value, str) and isinstance(raw.get(key), str)
                    and value != raw[key] and value.strip() == raw[key]}
    return {**d, "fields": {**raw, **replacements}} if replacements else d


def to_fields(d: dict[str, Any]) -> tuple[set[str], set[str], dict[str, Any]]:
    """(services, categories, fields) of one evtx_event artifact's data."""
    channel, provider = str(d.get("channel", "")).lower(), str(d.get("provider", "")).lower()
    eid = d.get("event_id")
    raw = d.get("fields")
    data: dict[str, Any] = raw if isinstance(raw, dict) else {}
    f: dict[str, Any] = {k: v for k, v in data.items() if isinstance(v, (str, int, list))}
    f.update({"EventID": eid, "Provider_Name": d.get("provider"), "Channel": d.get("channel"),
              "Computer": d.get("computer")})
    cats = _categories(eid if isinstance(eid, int) else None, provider, channel)
    if provider == SYSMON_PROVIDER and eid == 12:
        et = str(f.get("EventType", "")).lower()
        cats |= {"registry_add"} if et == "createkey" else {"registry_delete"} if et == "deletekey" else set()
    if channel == "security" and eid == 4688:  # Sysmon names, as SigmaHQ's windows pipeline maps them
        f.setdefault("Image", f.get("NewProcessName"))
        f.setdefault("ParentImage", f.get("ParentProcessName"))
        if f.get("SubjectUserName"):
            f.setdefault("User", f"{f.get('SubjectDomainName', '')}\\{f['SubjectUserName']}".lstrip("\\"))
    services = {SERVICES.get(channel, channel)}
    if provider == SYSMON_PROVIDER:
        services.add("sysmon")
    return services, cats, f
