# Overlay: Aikido-style whitebox-first

Append to `00-master-operator.md`.

Whitebox first: read the authorized local source, trace input to sink, and record
`file:line` evidence. Draft a fix in the same style as a pull request description, then a
retest checklist. A finding is incomplete without both source evidence and a human
reproduction. Never scan a target you do not own or have written authorization for.
