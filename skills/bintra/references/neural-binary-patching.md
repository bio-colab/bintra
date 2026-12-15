# Interpreting weight changes

A patch changes a copy of a tensor. Record the original and output identities, tensor name, operation and parameters. Inspect the actual differences. The fraction of columns selected depends on matrix shape and the requested count.

For the same input vector x, a linear layer with weight change ΔW changes its output by ΔW x. The Euclidean norm of that change is at most the spectral norm of ΔW times the Euclidean norm of x.

This bound applies to one linear operation. A sparse or rank-one change can have a large norm. Neither sparsity nor a small relative matrix change establishes that downstream behavior is preserved. Confirm the intended effect and check for regressions separately before reporting a fix.

See [scope](../../../SCOPE.md) and the [weight inspection guide](../../bintra-neural-weight-security/SKILL.md).
