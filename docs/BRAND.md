# Brand

AEGIS-7 is a tool for people who read headers. The identity is a terminal, not a
landing page: near-black field, bone text, one signal color, monospace for data.

## Mark

A single-stroke geometric shield with a numeral 7 cut out of the negative space.
8u stroke, 12u top chamfer, the 7 built from a 3:1 horizontal bar and a 38° diagonal.
It must remain legible at 24 px.

- Clearspace: one shield width on every side.
- Minimum size: 24 px digital.
- Never stretch, rotate, add glow, or recolor outside the palette.
- On light backgrounds use the ink variant, never amber on white.

## Palette

| Token | Hex | Use |
| --- | --- | --- |
| field | `#0B0C0E` | background |
| ink | `#EDEAE3` | primary text |
| signal | `#E8A33D` | mark, links, focus, accent |
| muted | `#8B8F96` | secondary text |
| line | `#24262B` | borders, rules |
| pass | `#6FA36F` | detected, pass |
| fail | `#C4553F` | missing, fail |

Amber is the only accent. It never fills large areas.

## Type

Display: geometric grotesque 700, tracking `-0.02em`, sentence case for headings
except the wordmark. UI: system sans stack. Data, hosts, paths, argv: monospace.

## Wordmark

`AEGIS-7` in display weight, tracking `-0.02em`, with the `-7` in signal. Never
outlined, never serif, never letterspaced apart.

## Voice

Terse. Technical. States limits before capabilities. No superlatives, no "revolutionary",
no exclamation marks. Prefer a number to an adjective.

## Assets

Source of truth is SVG in `assets/`. Raster derivatives are for GitHub only.
See [`assets/brand/README.md`](../assets/brand/README.md).
