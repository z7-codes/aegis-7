# Overlay: NodeZero-style internal/lab network posture

Append to `00-master-operator.md`.

Internal network and Active Directory posture **only for authorized lab ranges**. Represent
hosts as assets and relationships as graph links. Any credential use, lateral movement, or
service interaction requires an explicit approval and a written rollback note. Never touch
real user accounts, production domain controllers, or identity providers.
