# Brand

AEGIS-7 is a tool for people who read headers. The identity is a terminal, not a
landing page: light-first field, ink text, one signal color, monospace for data.
No gradients, no soft shadows, 1px rules.

## Mark

A single-stroke geometric shield with a numeral 7 cut out of the negative space.
8u stroke, 12u top chamfer, the 7 built from a 3:1 horizontal bar and a 38° diagonal.
It must remain legible at 24 px.

- Clearspace: one shield width on every side.
- Minimum size: 24 px digital.
- Never stretch, rotate, add glow, or recolor outside the palette.
- Amber stays signal. Crimson is reserved for live/running/recording only.

## Palette (light, default)

| Token | Hex | Use |
| --- | --- | --- |
| field | `#FBFBF9` | background |
| surface | `#FFFFFF` | panels, surfaces |
| ink | `#0E1013` | primary text |
| muted | `#5F6570` | secondary text |
| rule | `#E4E2DC` | borders, 1px rules |
| signal | `#A96300` | amber: mark, links, focus, accent |
| live | `#C4121F` | crimson: running/recording only |
| pass | `#2F7D4F` | detected, pass |
| fail | `#B3402E` | missing, fail |

Amber is the only accent. It never fills large areas. Crimson is never decorative.

## Dark variant

| Token | Hex |
| --- | --- |
| field | `#0B0D10` |
| surface | `#14181D` |
| ink | `#E7E9ED` |
| muted | `#A3AAB4` |
| rule | `#2A3038` |
| signal | `#E8A33D` |
| live | `#FF4D5E` |
| pass | `#6FCF97` |
| fail | `#F06A5A` |

Theme follows `localStorage` (`aegis-theme`) when set; otherwise `prefers-color-scheme`.

## Type

Display: geometric grotesque 700, tracking `-0.02em`, sentence case for headings
except the wordmark. UI: system sans stack. Data, hosts, paths, argv: monospace.

## UI rules

- Radius: 3px.
- Borders: 1px rules, no soft shadows.
- Motion: 120ms; respect `prefers-reduced-motion`.
- Density: comfortable / dense toggle (persisted).
- Icons: 16px SVG, 1.5 stroke, `currentColor`.

## Wordmark

`AEGIS-7` in display weight, tracking `-0.02em`, with the `-7` in signal. Never
outlined, never serif, never letterspaced apart.

## Voice

Terse. Technical. States limits before capabilities. No superlatives, no "revolutionary",
no exclamation marks. Prefer a number to an adjective.

## Assets

Source of truth is SVG in `assets/`. Raster derivatives are for GitHub only.
See [`assets/brand/README.md`](../assets/brand/README.md).
