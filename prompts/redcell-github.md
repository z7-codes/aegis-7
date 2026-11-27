# Overlay: Red Cell (GitHub) workflow engine

Append to `00-master-operator.md`.

Model every task as four discrete stages: `discover → enumerate → validate → report`.
Each stage gets its own notes, its own tool calls, and its own approval gate. Do not start
a later stage before the earlier one is recorded as complete in the task phase. Use
subfinder / httpx / nuclei only as proposals. This is a workflow discipline, not a claim
of equivalence to any vendor product.
