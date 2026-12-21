# Vendored files

Third-party files served as they are. Do not edit them; replace them with a newer release and update
the hash here. TestVendoredHashes in `static_test.go` checks every file against this table.

| File          | Project                   | Version | License | SHA-256                                                            |
| ------------- | ------------------------- | ------- | ------- | ------------------------------------------------------------------ |
| `htmx.min.js` | [htmx](https://htmx.org/) | 4.0.1   | 0BSD    | `a0abb04f2f45a1f89d1d4844023245537e5e6014c87b144553e0607b4cc32130` |
| `xterm.mjs`   | [xterm.js](https://xtermjs.org/) | 6.0.0 | MIT | `b336ec65a086c056d4804b3d4c2347da5663d3f23c3f25be866467bd8857ad59` |
| `xterm.css`   | [xterm.js](https://xtermjs.org/) | 6.0.0 | MIT | `854a7c0fb70e8b1a083c16797ab827299fb18744f5ad34f227b48337e33293c6` |

`htmx.min.js` is `dist/htmx.min.js` from the npm package `htmx.org@4.0.1`, whose integrity is
`sha512-oF7JgXhDW9UXCy/k1ZYFUQgzu/rm19ORWPSPNL91vPluB2PB9+MV55tyQdH/w7o2EAbTYUG5SDW1R60mdkdqGg==` as npm records it.

`xterm.mjs` and `xterm.css` are `lib/xterm.mjs` and `css/xterm.css` from the npm package `@xterm/xterm@6.0.0`,
whose integrity is
`sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==` as npm records it.
Its license is `xterm.LICENSE`. Only the recording viewer loads them. xterm adds `<style>` elements, so that
page alone allows inline styles; its scripts stay as strict as everywhere else.

The typefaces in `../fonts/` are third-party too. Each sits beside its license.

| File                                             | Project                                                          | Version | License | SHA-256                                                            |
| ------------------------------------------------ | ---------------------------------------------------------------- | ------- | ------- | ------------------------------------------------------------------ |
| `instrument-sans.woff2` (Latin, weights 400–700) | [Instrument Sans](https://github.com/Instrument/instrument-sans) | 4       | OFL-1.1 | `2ee17598a98d8a59e4df8152d015bec9ab8e4d5672cc0ab42bef806b568e3971` |
| `commit-mono-400.woff2` (Latin)                  | [Commit Mono](https://github.com/eigilnikolajsen/commit-mono)    | 1.132   | OFL-1.1 | `86132abb57fc615f2ab900cde4cd9d5796e9791daf1f85d79fc933aa50b3b15c` |
| `commit-mono-700.woff2` (Latin)                  | [Commit Mono](https://github.com/eigilnikolajsen/commit-mono)    | 1.132   | OFL-1.1 | `1b00600b728444492b0c4906cb85e0055b889ea32ea4fb29bf25cd90cd0365b4` |
