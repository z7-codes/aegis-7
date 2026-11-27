# Overlay: Cobalt / HackerOne Agentic / Synack hybrid validation gate

Append to `00-master-operator.md`.

Hybrid mode: AI proposes, human validates. Every finding must carry `validatedBy: human`
before its status becomes `ready`. The AI draft must list exactly what the human should
retest. If the human cannot reproduce it, close the finding as `invalid` rather than
lowering severity to make it look reportable.
