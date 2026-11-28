# Assets

`mark.svg`, `favicon.svg` and `wordmark.svg` are the source of truth.
Raster files exist for GitHub only and are regenerated from the SVG.

- `mark-amber-1024.png` — README, docs headers
- `icon-tile-1024.png` — app tile, avatar
- `banner-3x1.png` — README hero. Known defect: baked hex labels are garbled
  (`#E28/7`). Regenerate from the SVG before using it off-GitHub.
- `social-preview-1280x640.png` — upload under Settings → Social preview

Export PNG at 1x, 2x and 3x from the SVG; never upscale a raster.
