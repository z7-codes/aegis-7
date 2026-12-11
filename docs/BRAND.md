# Aegis brand

Aegis is a self-hosted, human-in-the-loop security operator console. The identity
should feel precise, calm, and transparent: an operator cockpit for reviewing
scope, reasoning, exact commands, evidence, and approval state.

## Visual system

- Dark mode is the default; light mode remains available.
- Use amber `#E8A33D` as a restrained signal color for focus, active state, and
  the mark. Do not use it as a large surface fill.
- Use graphite backgrounds, translucent panels, fine borders, and restrained
  depth. Keep text and evidence easy to read before adding atmosphere.
- The ambient canvas is decorative only. It must remain lightweight, stop when
  hidden, and be disabled when `prefers-reduced-motion` is enabled.
- Activity indicators must reflect real application state. Never simulate
  progress, findings, or model reasoning that has not occurred.

## Mark and wordmark

The shield mark contains a numeral 7 as a geometric detail. That numeral is
confined to the mark; the wordmark and all product copy use **Aegis** only.
Keep the shield proportions and amber signal color. Never stretch, rotate, add
ornamental glow, or recolor outside the palette.

## Color

| Token | Dark | Light | Use |
| --- | --- | --- | --- |
| field | `#080A0F` | `#FBFBF9` | Page background |
| surface | `#11151D` | `#FFFFFF` | Panels and controls |
| ink | `#E8EAF0` | `#0E1013` | Primary text |
| muted | `#8E98A8` | `#5F6570` | Supporting text |
| rule | `rgba(164,178,198,.13)` | `#E4E2DC` | Dividers and borders |
| signal | `#E8A33D` | `#A96300` | Amber focus and active state |
| pass | `#7CC9A0` | `#2F7D4F` | Positive state |
| fail | `#F17968` | `#B3402E` | Failure state |

Preserve readable contrast for small UI text. Status color is always paired with
a label or icon; color alone must not carry meaning.

## Typography and data

- Use the system sans stack for interface text and headings.
- Use monospace for hosts, paths, argv, request details, and timestamps.
- Prefer sentence case for product copy and concise labels for operator states.
- Keep proposed command arguments, evidence, and reasoning visually distinct.

## Interaction

- Preserve clear scope, approval, and evidence boundaries in every view.
- Show the exact argv and supporting rationale before an operator approves an
  action.
- Use short transitions (120–200 ms) and honor reduced-motion preferences.
- Keep responsive layouts usable by keyboard and screen reader.

## Voice

Terse, technical, and honest about limits. State what is known, what remains
unconfirmed, and what the operator can do next. Avoid superlatives, fake
confidence, and simulated intelligence.
