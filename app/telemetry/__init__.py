"""
PhantomNet Telemetry Module

Provides:
- Session & connection metadata recording
- Command classification with MITRE ATT&CK mapping
- Threat scoring and analytics
- API & dashboard integration for threat intelligence
"""

import json
import logging
import re
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from app.database import store

logger = logging.getLogger("phantomnet.telemetry")

# =============================================================================
# MITRE ATT&CK Technique Mapping
# =============================================================================

MITRE_TECHNIQUES = {
    # Discovery
    "File and Directory Discovery": "T1083",
    "System Information Discovery": "T1082",
    "Process Discovery": "T1057",
    "Network Service Discovery": "T1046",
    "System Network Configuration Discovery": "T1016",
    "Remote System Discovery": "T1018",
    "Account Discovery": "T1087",
    "Permission Groups Discovery": "T1069",
    "System Owner/User Discovery": "T1033",
    "Network Share Discovery": "T1135",
    "Password Policy Discovery": "T1201",
    "Browser Bookmark Discovery": "T1217",
    "Cloud Infrastructure Discovery": "T1580",
    "Cloud Storage Object Discovery": "T1619",
    "Container and Resource Discovery": "T1613",
    "Debugger Evasion": "T1622",
    "Domain Trust Discovery": "T1482",
    "Group Policy Discovery": "T1615",
    "Keychain Access": "T1555",
    "Network Sniffing": "T1040",
    "Query Registry": "T1012",
    "Security Software Discovery": "T1518",
    "Virtualization/Sandbox Evasion": "T1497",
    "Software Discovery": "T1518",
    "System Service Discovery": "T1007",
    "System Time Discovery": "T1124",

    # Credential Access
    "OS Credential Dumping": "T1003",
    "Input Capture": "T1056",
    "Brute Force": "T1110",
    "Two-Factor Authentication Interception": "T1111",
    "Exploitation for Credential Access": "T1212",
    "Steal Application Access Token": "T1528",
    "Steal Web Session Cookie": "T1539",
    "Unsecured Credentials": "T1552",
    "Credentials from Password Stores": "T1555",
    "Credentials from Web Browsers": "T1555.003",
    "Forced Authentication": "T1187",
    "Man-in-the-Middle": "T1557",
    "Modify Authentication Process": "T1556",
    "Network Sniffing": "T1040",
    "Steal or Forge Kerberos Tickets": "T1558",

    # Execution
    "Command and Scripting Interpreter": "T1059",
    "PowerShell": "T1059.001",
    "AppleScript": "T1059.002",
    "Windows Command Shell": "T1059.003",
    "Unix Shell": "T1059.004",
    "Visual Basic": "T1059.005",
    "Python": "T1059.006",
    "JavaScript/JScript": "T1059.007",
    "Network Device CLI": "T1059.008",
    "Container Administration Command": "T1059.009",
    "Scheduled Task/Job": "T1053",
    "At (Linux)": "T1053.002",
    "Cron": "T1053.003",
    "Launchd": "T1053.004",
    "Scheduled Task": "T1053.005",
    "Systemd Timers": "T1053.006",
    "Container Orchestration Job": "T1053.007",
    "Software Deployment Tools": "T1072",
    "Native API": "T1106",
    "Shared Modules": "T1129",
    "Exploitation for Client Execution": "T1203",
    "User Execution": "T1204",
    "Inter-Process Communication": "T1559",
    "Component Object Model": "T1559.001",
    "Dynamic Data Exchange": "T1559.002",

    # Defense Evasion
    "Obfuscated Files or Information": "T1027",
    "Binary Padding": "T1027.001",
    "Software Packing": "T1027.002",
    "Steganography": "T1027.003",
    "Compile After Delivery": "T1027.004",
    "Indicator Removal on Host": "T1070",
    "Clear Windows Event Logs": "T1070.001",
    "Clear Linux/Mac System Logs": "T1070.002",
    "Clear Command History": "T1070.003",
    "File Deletion": "T1070.004",
    "Network Share Connection Removal": "T1070.005",
    "Timestomp": "T1070.006",
    "Rootkit": "T1014",
    "Modify Registry": "T1112",
    "Trusted Developer Utilities Proxy Execution": "T1127",
    "Signed Binary Proxy Execution": "T1218",
    "Scripting": "T1064",
    "Masquerading": "T1036",
    "Invalid Code Signature": "T1036.001",
    "Right-to-Left Override": "T1036.002",
    "Rename System Utilities": "T1036.003",
    "Match Legitimate Name or Location": "T1036.004",
    "Space after Filename": "T1036.005",
    "Double File Extension": "T1036.006",
    "Process Injection": "T1055",
    "Dynamic-link Library Injection": "T1055.001",
    "Portable Executable Injection": "T1055.002",
    "Thread Execution Hijacking": "T1055.003",
    "Asynchronous Procedure Call": "T1055.004",
    "Thread Local Storage": "T1055.005",
    "Ptrace System Calls": "T1055.006",
    "Process Hollowing": "T1055.012",
    "Process Doppelgänging": "T1055.013",
    "VDSO Hijacking": "T1055.014",
    "ListPlanting": "T1055.015",
    "Deobfuscate/Decode Files or Information": "T1140",
    "Traffic Signaling": "T1205",
    "Port Knocking": "T1205.001",
    "Socket Filters": "T1205.002",
    "Software Packing": "T1027.002",
    "Virtualization/Sandbox Evasion": "T1497",
    "System Checks": "T1497.001",
    "User Activity Based Checks": "T1497.002",
    "Time Based Evasion": "T1497.003",

    # Collection
    "Data from Local System": "T1005",
    "Data from Removable Media": "T1025",
    "Data from Network Shared Drive": "T1039",
    "Input Capture": "T1056",
    "Keylogging": "T1056.001",
    "GUI Input Capture": "T1056.002",
    "Web Portal Capture": "T1056.003",
    "Credential API Hooking": "T1056.004",
    "Data Staged": "T1074",
    "Local Data Staging": "T1074.001",
    "Remote Data Staging": "T1074.002",
    "Screen Capture": "T1113",
    "Email Collection": "T1114",
    "Local Email Collection": "T1114.001",
    "Remote Email Collection": "T1114.002",
    "Clipboard Data": "T1115",
    "Automated Collection": "T1119",
    "Audio Capture": "T1123",
    "Video Capture": "T1125",
    "Man-in-the-Middle": "T1557",
    "Archive Collected Data": "T1560",
    "Archive via Utility": "T1560.001",
    "Archive via Library": "T1560.002",
    "Archive via Custom Method": "T1560.003",

    # Unsupported/Exploit Attempt
    "Exploit Public-Facing Application": "T1190",
    "Exploitation for Privilege Escalation": "T1068",
    "Exploitation for Defense Evasion": "T1211",
    "Exploitation for Credential Access": "T1212",
    "Exploitation for Client Execution": "T1203",
    "Supply Chain Compromise": "T1195",
    "Trusted Relationship": "T1199",
    "Replication Through Removable Media": "T1091",
    "Drive-by Compromise": "T1189",
    "Phishing": "T1566",
    "Spearphishing Attachment": "T1566.001",
    "Spearphishing Link": "T1566.002",
    "Spearphishing via Service": "T1566.003",
}

# Command to technique mapping
COMMAND_TECHNIQUES = {
    # Discovery commands
    "ls": [("File and Directory Discovery", "T1083")],
    "find": [("File and Directory Discovery", "T1083"), ("System Information Discovery", "T1082")],
    "cat": [("File and Directory Discovery", "T1083")],
    "head": [("File and Directory Discovery", "T1083")],
    "tail": [("File and Directory Discovery", "T1083")],
    "grep": [("File and Directory Discovery", "T1083")],
    "pwd": [("System Information Discovery", "T1082")],
    "whoami": [("System Owner/User Discovery", "T1033")],
    "id": [("System Owner/User Discovery", "T1033"), ("Permission Groups Discovery", "T1069")],
    "uname": [("System Information Discovery", "T1082")],
    "hostname": [("System Information Discovery", "T1082")],
    "env": [("System Information Discovery", "T1082")],
    "ps": [("Process Discovery", "T1057")],
    "history": [("Command History Discovery", "T1552.004")],

    # Execution commands
    "bash": [("Command and Scripting Interpreter", "T1059"), ("Unix Shell", "T1059.004")],
    "sh": [("Command and Scripting Interpreter", "T1059"), ("Unix Shell", "T1059.004")],
    "python": [("Command and Scripting Interpreter", "T1059"), ("Python", "T1059.006")],
    "perl": [("Command and Scripting Interpreter", "T1059")],
    "python3": [("Command and Scripting Interpreter", "T1059"), ("Python", "T1059.006")],
    "node": [("Command and Scripting Interpreter", "T1059"), ("JavaScript/JScript", "T1059.007")],
    "php": [("Command and Scripting Interpreter", "T1059")],

    # Defense Evasion
    "clear": [("Indicator Removal on Host", "T1070"), ("Clear Command History", "T1070.003")],
    "rm": [("Indicator Removal on Host", "T1070"), ("File Deletion", "T1070.004")],
    "touch": [("Masquerading", "T1036"), ("Match Legitimate Name or Location", "T1036.004")],

    # Credential Access
    "sudo": [("Exploitation for Privilege Escalation", "T1068"), ("Valid Accounts", "T1078")],
    "su": [("Exploitation for Privilege Escalation", "T1068"), ("Valid Accounts", "T1078")],
    "passwd": [("OS Credential Dumping", "T1003"), ("Unsecured Credentials", "T1552")],

    # Collection
    "wget": [("Ingress Tool Transfer", "T1105"), ("Data from Local System", "T1005")],
    "curl": [("Ingress Tool Transfer", "T1105"), ("Data from Local System", "T1005")],
    "nc": [("Command and Scripting Interpreter", "T1059"), ("Network Service Discovery", "T1046")],
    "netcat": [("Command and Scripting Interpreter", "T1059"), ("Network Service Discovery", "T1046")],
    "scp": [("Data from Local System", "T1005")],
    "rsync": [("Data from Local System", "T1005")],

    # Unsupported/Exploit Attempt
    "nmap": [("Network Service Discovery", "T1046"), ("Active Scanning", "T1595")],
    "ssh": [("Valid Accounts", "T1078"), ("Remote Services", "T1021")],
    "telnet": [("Remote Services", "T1021")],
    "ftp": [("Remote Services", "T1021")],
    "chmod": [("Permission Groups Discovery", "T1069"), ("Modify Registry", "T1112")],
    "chown": [("Permission Groups Discovery", "T1069"), ("Modify Registry", "T1112")],
}

# Category mapping
TECHNIQUE_CATEGORIES = {
    "Discovery": [
        "T1083", "T1082", "T1057", "T1046", "T1016", "T1018", "T1087", "T1069",
        "T1033", "T1135", "T1201", "T1217", "T1580", "T1619", "T1613", "T1482",
        "T1615", "T1555", "T1040", "T1012", "T1518", "T1497", "T1007", "T1124",
    ],
    "Credential Access": [
        "T1003", "T1056", "T1110", "T1111", "T1212", "T1528", "T1539", "T1552",
        "T1555", "T1187", "T1557", "T1556", "T1558",
    ],
    "Execution": [
        "T1059", "T1059.001", "T1059.002", "T1059.003", "T1059.004", "T1059.005",
        "T1059.006", "T1059.007", "T1059.008", "T1059.009", "T1053", "T1053.002",
        "T1053.003", "T1053.004", "T1053.005", "T1053.006", "T1053.007", "T1072",
        "T1106", "T1129", "T1203", "T1204", "T1559", "T1559.001", "T1559.002",
    ],
    "Defense Evasion": [
        "T1027", "T1027.001", "T1027.002", "T1027.003", "T1027.004", "T1070",
        "T1070.001", "T1070.002", "T1070.003", "T1070.004", "T1070.005", "T1070.006",
        "T1014", "T1112", "T1127", "T1218", "T1064", "T1036", "T1036.001", "T1036.002",
        "T1036.003", "T1036.004", "T1036.005", "T1036.006", "T1055", "T1055.001",
        "T1055.002", "T1055.003", "T1055.004", "T1055.005", "T1055.006", "T1055.012",
        "T1055.013", "T1055.014", "T1055.015", "T1140", "T1205", "T1205.001", "T1205.002",
        "T1027.002", "T1497", "T1497.001", "T1497.002", "T1497.003",
    ],
    "Collection": [
        "T1005", "T1025", "T1039", "T1056", "T1056.001", "T1056.002", "T1056.003",
        "T1056.004", "T1074", "T1074.001", "T1074.002", "T1113", "T1114", "T1114.001",
        "T1114.002", "T1115", "T1119", "T1123", "T1125", "T1557", "T1560", "T1560.001",
        "T1560.002", "T1560.003",
    ],
    "Unsupported/Exploit Attempt": [
        "T1190", "T1068", "T1211", "T1212", "T1203", "T1195", "T1199", "T1091",
        "T1189", "T1566", "T1566.001", "T1566.002", "T1566.003",
    ],
}

# Category display names
CATEGORY_DISPLAY = {
    "Discovery": "🔍 Discovery",
    "Credential Access": "🔑 Credential Access",
    "Execution": "⚡ Execution",
    "Defense Evasion": "🛡️ Defense Evasion",
    "Collection": "📦 Collection",
    "Unsupported/Exploit Attempt": "⚠️ Exploit/Unsupported",
}

# Severity mapping
SEVERITY_MAP = {
    "Discovery": "low",
    "Credential Access": "high",
    "Execution": "medium",
    "Defense Evasion": "medium",
    "Collection": "medium",
    "Unsupported/Exploit Attempt": "high",
}


# =============================================================================
# Data Classes
# =============================================================================

@dataclass
class TelemetryEvent:
    """A single telemetry event from a session."""
    session_id: str
    timestamp: float
    command: str
    cwd: str
    output: str
    client_ip: str = "unknown"
    category: str = "Discovery"
    techniques: List[str] = field(default_factory=list)
    severity: str = "low"
    is_blocked: bool = False
    blocked_reason: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "timestamp": self.timestamp,
            "command": self.command,
            "cwd": self.cwd,
            "output": self.output[:500] if self.output else "",
            "client_ip": self.client_ip,
            "category": self.category,
            "techniques": self.techniques,
            "severity": self.severity,
            "is_blocked": self.is_blocked,
            "blocked_reason": self.blocked_reason,
            "latency_ms": self.latency_ms,
        }


@dataclass
class SessionTelemetry:
    """Aggregated telemetry for a session."""
    session_id: str
    client_ip: str
    start_time: float
    end_time: Optional[float] = None
    command_count: int = 0
    total_latency_ms: float = 0.0
    commands: List[str] = field(default_factory=list)
    categories: Counter = field(default_factory=Counter)
    techniques: Counter = field(default_factory=Counter)
    blocked_attempts: int = 0
    threat_score: float = 0.0

    def add_command(self, event: TelemetryEvent) -> None:
        self.command_count += 1
        self.total_latency_ms += event.latency_ms
        self.commands.append(event.command)
        self.categories[event.category] += 1
        for tech in event.techniques:
            self.techniques[tech] += 1
        if event.is_blocked:
            self.blocked_attempts += 1
        self._update_threat_score()

    def _update_threat_score(self) -> None:
        """Calculate threat score based on commands and categories."""
        score = 0.0
        # Weight by category severity
        severity_weights = {"low": 1, "medium": 5, "high": 15, "critical": 30}
        for cat, count in self.categories.items():
            sev = SEVERITY_MAP.get(cat, "low")
            score += count * severity_weights.get(sev, 1)
        # Bonus for blocked attempts
        score += self.blocked_attempts * 10
        # Bonus for unique techniques
        score += len(self.techniques) * 2
        self.threat_score = min(score, 1000.0)  # Cap at 1000

    def to_summary(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "duration_seconds": (self.end_time or time.time()) - self.start_time,
            "command_count": self.command_count,
            "avg_latency_ms": self.total_latency_ms / max(self.command_count, 1),
            "categories": dict(self.categories),
            "top_techniques": dict(self.techniques.most_common(10)),
            "blocked_attempts": self.blocked_attempts,
            "threat_score": round(self.threat_score, 1),
            "threat_level": self._threat_level(),
        }

    def _threat_level(self) -> str:
        if self.threat_score >= 200:
            return "critical"
        elif self.threat_score >= 100:
            return "high"
        elif self.threat_score >= 50:
            return "medium"
        elif self.threat_score >= 10:
            return "low"
        return "minimal"


# =============================================================================
# Telemetry Engine
# =============================================================================

class TelemetryEngine:
    """Core telemetry processing engine."""

    def __init__(self):
        self._sessions: Dict[str, SessionTelemetry] = {}
        self._events: List[TelemetryEvent] = []
        self._max_events = 10000
        self._lock = None  # For future threading if needed

    def record_event(
        self,
        session_id: str,
        command: str,
        cwd: str,
        output: str,
        client_ip: str = "unknown",
        latency_ms: float = 0.0,
        is_blocked: bool = False,
        blocked_reason: str = "",
    ) -> TelemetryEvent:
        """Record a command event and classify it."""
        category, techniques = self._classify_command(command)

        event = TelemetryEvent(
            session_id=session_id,
            timestamp=time.time(),
            command=command,
            cwd=cwd,
            output=output,
            client_ip=client_ip,
            category=category,
            techniques=techniques,
            severity=SEVERITY_MAP.get(category, "low"),
            is_blocked=is_blocked,
            blocked_reason=blocked_reason,
            latency_ms=latency_ms,
        )

        self._events.append(event)
        if len(self._events) > self._max_events:
            self._events = self._events[-self._max_events:]

        # Update session telemetry
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionTelemetry(
                session_id=session_id,
                client_ip=client_ip,
                start_time=event.timestamp,
            )
        self._sessions[session_id].add_command(event)

        return event

    def end_session(self, session_id: str) -> Optional[SessionTelemetry]:
        """Mark a session as ended."""
        if session_id in self._sessions:
            self._sessions[session_id].end_time = time.time()
            return self._sessions[session_id]
        return None

    def get_session(self, session_id: str) -> Optional[SessionTelemetry]:
        return self._sessions.get(session_id)

    def get_all_sessions(self) -> List[SessionTelemetry]:
        return list(self._sessions.values())

    def get_active_sessions(self) -> List[SessionTelemetry]:
        now = time.time()
        return [
            s for s in self._sessions.values()
            if s.end_time is None and (now - s.start_time) < 3600  # Active within 1 hour
        ]

    def _classify_command(self, command: str) -> Tuple[str, List[str]]:
        """Classify a command into MITRE ATT&CK category and techniques."""
        if not command:
            return "Discovery", []

        cmd_parts = command.strip().split()
        if not cmd_parts:
            return "Discovery", []

        base_cmd = cmd_parts[0].lower()

        # Check for injection/exploit patterns first
        if self._is_exploit_attempt(command):
            return "Unsupported/Exploit Attempt", ["T1190", "T1068"]

        # Look up command
        if base_cmd in COMMAND_TECHNIQUES:
            techniques = [tech_id for _, tech_id in COMMAND_TECHNIQUES[base_cmd]]
            # Determine category from first technique
            first_tech = techniques[0] if techniques else ""
            category = self._technique_to_category(first_tech)
            return category, techniques

        # Check for common malicious patterns
        if any(p in command.lower() for p in ["wget", "curl", "nc ", "netcat", "bash -i", "sh -i", "python -c", "perl -e"]):
            return "Execution", ["T1059", "T1105"]

        return "Discovery", ["T1083"]

    def _is_exploit_attempt(self, command: str) -> bool:
        """Detect potential exploit attempts."""
        exploit_patterns = [
            r";\s*(rm|wget|curl|nc|bash|sh|python|perl)",
            r"\|\s*(sh|bash|nc|python)",
            r"&&\s*(rm|wget|curl)",
            r"\$\(",
            r"`",
            r">\s*/dev/",
            r"/etc/passwd",
            r"/etc/shadow",
            r"proc/self/environ",
            r"whoami\s*\|\s*awk",
            r"id\s*\|\s*awk",
            r"cat\s+/etc/",
            r"base64\s+-d",
            r"echo\s+.*\|.*base64",
            r"msfconsole",
            r"metasploit",
            r"sqlmap",
            r"nmap\s+-sS",
            r"hydra",
            r"john\s+--",
            r"hashcat",
        ]
        cmd_lower = command.lower()
        return any(re.search(p, cmd_lower) for p in exploit_patterns)

    def _technique_to_category(self, technique: str) -> str:
        """Map technique ID to category."""
        for cat, techs in TECHNIQUE_CATEGORIES.items():
            if technique in techs:
                return cat
        return "Discovery"

    def get_summary(self) -> Dict[str, Any]:
        """Get overall telemetry summary."""
        all_sessions = self.get_all_sessions()
        active_sessions = self.get_active_sessions()

        # Aggregate stats
        total_commands = sum(s.command_count for s in all_sessions)
        total_blocked = sum(s.blocked_attempts for s in all_sessions)

        # Top commands
        all_commands = []
        for s in all_sessions:
            all_commands.extend(s.commands)
        top_commands = Counter(all_commands).most_common(20)

        # Threat breakdown
        category_counts = Counter()
        for s in all_sessions:
            category_counts.update(s.categories)

        # Top threat sessions
        top_threats = sorted(
            [s for s in all_sessions if s.threat_score > 0],
            key=lambda x: x.threat_score,
            reverse=True
        )[:10]

        return {
            "active_sessions": len(active_sessions),
            "total_sessions": len(all_sessions),
            "total_commands": total_commands,
            "total_blocked_attempts": total_blocked,
            "top_commands": [{"command": c, "count": n} for c, n in top_commands],
            "threat_breakdown": {
                cat: {"count": count, "display": CATEGORY_DISPLAY.get(cat, cat)}
                for cat, count in category_counts.most_common()
            },
            "top_threat_sessions": [s.to_summary() for s in top_threats],
            "recent_events": [e.to_dict() for e in self._events[-50:]],
        }


# Global telemetry engine instance
telemetry_engine = TelemetryEngine()


# =============================================================================
# Public API Functions
# =============================================================================

def record_command(
    session_id: str,
    command: str,
    cwd: str,
    output: str,
    client_ip: str = "unknown",
    latency_ms: float = 0.0,
    is_blocked: bool = False,
    blocked_reason: str = "",
) -> TelemetryEvent:
    """Record a command event (called from main.py)."""
    return telemetry_engine.record_event(
        session_id, command, cwd, output, client_ip, latency_ms, is_blocked, blocked_reason
    )


def end_session(session_id: str) -> Optional[SessionTelemetry]:
    """End a session."""
    return telemetry_engine.end_session(session_id)


def get_session_telemetry(session_id: str) -> Optional[SessionTelemetry]:
    """Get telemetry for a specific session."""
    return telemetry_engine.get_session(session_id)


def get_all_session_telemetry() -> List[SessionTelemetry]:
    """Get all session telemetry."""
    return telemetry_engine.get_all_sessions()


def get_active_session_telemetry() -> List[SessionTelemetry]:
    """Get active session telemetry."""
    return telemetry_engine.get_active_sessions()


def get_telemetry_summary() -> Dict[str, Any]:
    """Get overall telemetry summary for dashboard."""
    return telemetry_engine.get_summary()


def get_category_display(category: str) -> str:
    """Get display name for category."""
    return CATEGORY_DISPLAY.get(category, category)


def get_severity(category: str) -> str:
    """Get severity for category."""
    return SEVERITY_MAP.get(category, "low")


# =============================================================================
# Database Integration (Optional - for persistence)
# =============================================================================

def persist_telemetry_to_db(db_path=None) -> int:
    """Persist telemetry events to database (if schema extended)."""
    # This would require extending the database schema
    # For now, telemetry is in-memory only
    return len(telemetry_engine._events)