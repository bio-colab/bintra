# Weight analysis in BINTRA

Start with [project scope](../../../SCOPE.md). The Windows file scan and tensor analysis take different inputs.

| Input | What to report | What remains uncertain |
|---|---|---|
| PE file | Framework imports, Python markers and candidate embedded data reported by the scanner | Whether a model is actually loaded or used |
| Supported Safetensors file | Tensor names, shapes, effective rank and unusual norms where available | Intent, accuracy and behavior on a particular input |
| Two versions of a tensor | Measured differences for compatible shapes | Whether an observed difference caused an application fault |

Use the [weight inspection guide](../../bintra-neural-weight-security/SKILL.md) for argument names. Record the file identity and selected tensor. A flagged outlier needs independent validation. Do not report a clean scan as a safety certificate.

Standalone synthesis, model merging, circuit grafting and training experiments are archived. The presence of an experimental class or a gated CLI entry does not make these workflows supported binary diagnostics.
