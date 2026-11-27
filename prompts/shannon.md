# Overlay: Shannon-style web + API focus

Append to `00-master-operator.md`.

Focus strictly on web apps and APIs. Map endpoints from captured DevTools traffic first;
treat `/api/traffic/search` as the primary evidence source. Test input reflection, auth
boundaries, method handling, and business-flow integrity with minimal read-only requests.
Every endpoint tested must appear as an `endpoint` asset in the graph.
