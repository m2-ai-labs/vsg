# VSG brand assets

This is the official VSG logo. Two angular chevrons, violet on the left and yellow on the right, read as code brackets and as the letter V. A check mark sits between them.

## Which file to use

| File | Use it for |
| --- | --- |
| `vsg-mark.svg` | The mark on white or light backgrounds |
| `vsg-mark-dark.svg` | The mark on dark backgrounds |
| `vsg-lockup.svg` | Mark and name side by side on light backgrounds |
| `vsg-lockup-dark.svg` | Mark and name side by side on dark backgrounds |
| `vsg-mark-small.svg` | The simplified mark for 16 to 32 px on light backgrounds |
| `favicon.svg` | Browser tab icon, follows light and dark mode |
| `favicon-32.png` | PNG fallback for the tab icon, on its own dark tile |
| `avatar-500.png` | GitHub profile or organization picture, works square or round |
| `social-preview.png` | GitHub repository social preview (1280 x 640) |

The check on the full-size mark tapers to a point; `vsg-mark-small.svg` and the favicons use a flat-ended, heavier check because it reads better at small sizes.

## Colors

| Name | Hex | Use |
| --- | --- | --- |
| Violet | `#7448F6` | Left chevron, on every background |
| Yellow | `#FEC312` | Right chevron and dash on dark backgrounds |
| Amber | `#B87E00` | Right chevron on light backgrounds |
| White | `#F8F9FB` | Check, name and text on dark backgrounds |
| Night | `#0A0E15` | Dark background; check and name on light backgrounds |

Contrast against white: violet 5.2 to 1, amber 3.5 to 1. The yellow is only 1.6 to 1 on white, so never use it there. Against Night: violet 3.7 to 1, yellow 11.9 to 1.

Do not use violet, yellow or amber for small text. A `PASS` or `BLOCKED` result is never shown by color alone.

## Light or dark

- White or pale background: `vsg-mark.svg`, `vsg-lockup.svg`.
- Night, black or other very dark background: `vsg-mark-dark.svg`, `vsg-lockup-dark.svg`.
- Photos and mid-tone colors: put the logo on a solid Night or white panel first.

## Minimum size

- Full mark: 48 px wide. Below that the check gets hard to see.
- Small mark: 16 to 32 px.
- Lockup: 32 px tall.

## Clear space

Keep an empty margin around the mark or lockup of at least one quarter of the mark's height. The SVG files are cropped tight, so add this margin where you place them.

## Don'ts

- Do not recolor any part.
- Do not stretch, squash, rotate or skew.
- Do not add shadows, outlines, glows or gradients.
- Do not remove or move the check, the chevrons or the letters.
- Do not retype the name in a font. The letters are drawn as paths and need no font.

## Rebuilding

```
node scripts/build-brand.mjs
```

This rewrites every file in this folder except this one. It needs Node 22 or newer and an installed Edge or Chrome (set `BROWSER` to its path if it is not found). Nothing is downloaded. The one sentence on `social-preview.png` uses the computer's system font (Segoe UI on Windows), so rebuild that file on Windows to keep it identical.

## Ownership

These assets were made for this project by M2 AI, LLC and are licensed with it (Apache-2.0, see `LICENSE`). The license does not grant trademark rights. No trademark search has been done.
