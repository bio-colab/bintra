"""MCP tool handlers: weights. Methods are bound into BintraMcpServer via mixin inheritance."""
from typing import Any, Dict

from bintra_engine import (
    AmenabilityDiagnostic, CrossLayerCircuitAnalyzer, SafetensorsHandler, WeightPatcher, WeightSecurityAuditor,
)



class WeightsToolsMixin:
    """Handlers for the weights MCP tools (signature: (self, name, args) -> result)."""

    def _tool_wsp_audit(self, name: str, args: Dict[str, Any]) -> Any:
        """bintra_wsp_audit"""
        from bintra_engine import wsp_audit_model
        return wsp_audit_model(args["model_path"], args.get("tensor"))

    def _tool_patch_weights(self, name: str, args: Dict[str, Any]) -> Any:
        """bintra_patch_weights"""
        src = args["source_path"]
        out = args["output_path"]
        tname = args["tensor_name"]
        num_cols = int(args.get("num_columns", 64))
        tensor_arr, _ = SafetensorsHandler.read_tensor(src, tname)
        patched_arr, metrics = WeightPatcher.apply_patch(
            tensor_arr,
            patch_operation="column_direction_subtract",
            parameters={"num_columns": num_cols},
        )
        res = SafetensorsHandler.write_patched_safetensors(
            src, out, {tname: patched_arr}
        )
        res["status"] = res.get("status", "success")
        res["tensor_name"] = tname
        res["operation"] = "column_direction_subtract"
        res["metrics"] = metrics
        return res
