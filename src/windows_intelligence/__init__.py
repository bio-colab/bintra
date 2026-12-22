# -*- coding: utf-8 -*-
"""
Bintra Windows System Intelligence Layer.
Provides holistic environment profiling, dependency resolution, hardware/driver audits,
security/privilege inspection, crash telemetry analysis (WER/EventLog/MiniDump),
immutable read-only command execution, deep dual-view registry intelligence,
and native SetupAPI / CfgMgr32 / PSAPI / SCM system introspection.
"""

# Lazy facade (PEP 562): importing this package used to eagerly load every
# submodule (evidence, registry, telemetry...), costing ~100-300ms on every
# CLI invocation even for a simple host audit. Names resolve on first use.
import importlib as _importlib

_LAZY = {'CommandSpec': ('command_engine', 'CommandSpec'), 'CommandCatalog': ('command_engine', 'CommandCatalog'), 'CommandExecutor': ('command_engine', 'CommandExecutor'), 'PowerShellExecutor': ('command_engine', 'PowerShellExecutor'), 'OutputParsers': ('command_engine', 'OutputParsers'), 'RegistryCatalog': ('registry_intelligence', 'RegistryCatalog'), 'RegistryKeySpec': ('registry_intelligence', 'RegistryKeySpec'), 'WindowsRegistryReader': ('registry_intelligence', 'WindowsRegistryReader'), 'WindowsRegistryAnalyzer': ('registry_intelligence', 'WindowsRegistryAnalyzer'), 'WindowsRegistryEditor': ('registry_intelligence', 'WindowsRegistryEditor'), 'NativeDeviceInspector': ('system_introspection', 'NativeDeviceInspector'), 'KernelDriverInspector': ('system_introspection', 'KernelDriverInspector'), 'ServiceManagerInspector': ('system_introspection', 'ServiceManagerInspector'), 'ProcessMitigationInspector': ('system_introspection', 'ProcessMitigationInspector'), 'PortInspector': ('system_introspection', 'PortInspector'), 'NetworkHardwareInspector': ('system_introspection', 'NetworkHardwareInspector'), 'MiniDumpParser': ('runtime_telemetry', 'MiniDumpParser'), 'EventLogCollector': ('runtime_telemetry', 'EventLogCollector'), 'EtwController': ('runtime_telemetry', 'EtwController'), 'VirtualMemoryInspector': ('runtime_telemetry', 'VirtualMemoryInspector'), 'ProcessMemoryMapSnapshot': ('runtime_telemetry', 'ProcessMemoryMapSnapshot'), 'ProcessMemoryRegion': ('runtime_telemetry', 'ProcessMemoryRegion'), 'ProcessMemoryScanner': ('runtime_telemetry', 'ProcessMemoryScanner'), 'PointerScanner': ('runtime_telemetry', 'PointerScanner'), 'StructureDissector': ('runtime_telemetry', 'StructureDissector'), 'CrashRootCauseAnalyzer': ('runtime_telemetry', 'CrashRootCauseAnalyzer'), 'EtwLiveCaptureSession': ('runtime_telemetry', 'EtwLiveCaptureSession'), 'EtwEventRecord': ('runtime_telemetry', 'EtwEventRecord'), 'EtwTimelineCorrelator': ('runtime_telemetry', 'EtwTimelineCorrelator'), 'DeviceIdentity': ('device_intelligence', 'DeviceIdentity'), 'DriverPackageInventory': ('device_intelligence', 'DriverPackageInventory'), 'DriverMatcher': ('device_intelligence', 'DriverMatcher'), 'DeviceManagerInspector': ('device_intelligence', 'DeviceManagerInspector'), 'EvidenceGraph': ('evidence_engine', 'EvidenceGraph'), 'EvidenceNode': ('evidence_engine', 'EvidenceNode'), 'EvidenceEdge': ('evidence_engine', 'EvidenceEdge'), 'CausalitySynthesizer': ('evidence_engine', 'CausalitySynthesizer'), 'WindowsOSProfiler': ('os_profiler', 'WindowsOSProfiler'), 'WindowsDependencyResolver': ('dependency_resolver', 'WindowsDependencyResolver'), 'WindowsDeviceInspector': ('device_inspector', 'WindowsDeviceInspector'), 'WindowsSecurityInspector': ('security_inspector', 'WindowsSecurityInspector'), 'WindowsCrashAnalyzer': ('crash_analyzer', 'WindowsCrashAnalyzer'), 'DiagnosticEvidenceCorrelator': ('evidence_correlator', 'DiagnosticEvidenceCorrelator'), 'DiagnosticEvidenceCorrelator as WindowsEvidenceCorrelator': ('evidence_correlator', 'DiagnosticEvidenceCorrelator as WindowsEvidenceCorrelator'), 'WindowsSignatureIntelligence': ('signature_intelligence', 'WindowsSignatureIntelligence')}

__all__ = [
    # Core Diagnostics
    "WindowsOSProfiler",
    "WindowsDependencyResolver",
    "WindowsDeviceInspector",
    "WindowsSecurityInspector",
    "WindowsCrashAnalyzer",
    "DiagnosticEvidenceCorrelator",
    "WindowsEvidenceCorrelator",
    # Command Engine
    "CommandSpec",
    "CommandCatalog",
    "CommandExecutor",
    "PowerShellExecutor",
    "OutputParsers",
    # Registry Intelligence
    "RegistryCatalog",
    "RegistryKeySpec",
    "WindowsRegistryReader",
    "WindowsRegistryAnalyzer",
    "WindowsRegistryEditor",
    # Native System Introspection (Phase 2)
    "NativeDeviceInspector",
    "KernelDriverInspector",
    "ServiceManagerInspector",
    "ProcessMitigationInspector",
    "PortInspector",
    "NetworkHardwareInspector",
    # Runtime Telemetry & Crash Intelligence (Phase 3)
    "MiniDumpParser",
    "EventLogCollector",
    "EtwController",
    "VirtualMemoryInspector",
    "ProcessMemoryMapSnapshot",
    "ProcessMemoryRegion",
    "ProcessMemoryScanner",
    "PointerScanner",
    "StructureDissector",
    "CrashRootCauseAnalyzer",
    "EtwLiveCaptureSession",
    "EtwEventRecord",
    "EtwTimelineCorrelator",
    # Evidence Graph & Causality (Phase 4)
    "EvidenceGraph",
    "EvidenceNode",
    "EvidenceEdge",
    "CausalitySynthesizer",
    # Device & Driver Intelligence
    "DeviceIdentity",
    "DriverPackageInventory",
    "DriverMatcher",
    "DeviceManagerInspector",
    # Signature & Digital Trust Intelligence
    "WindowsSignatureIntelligence"
]


def __getattr__(name):
    if name in _LAZY:
        mod_name, orig = _LAZY[name]
        mod = _importlib.import_module(f".{mod_name}", __name__)
        value = getattr(mod, orig)
        globals()[name] = value
        return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

def __dir__():
    return sorted(list(globals()) + list(_LAZY))
