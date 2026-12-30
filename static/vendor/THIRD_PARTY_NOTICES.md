# Third-party frontend assets

CKEditor 5 is the only rich-text editor shipped by OpenSigWeave. Legacy Quill assets have been removed.



## CKEditor 5 49.3.2

- Files: `ckeditor5.js` (bundled from the pinned npm package), `ckeditor5.css`, `LICENSE.md`
- Upstream: https://github.com/ckeditor/ckeditor5
- Version: `49.3.2`
- License: GNU GPL version 2 or later; used with the GPL distribution and `licenseKey: 'GPL'`.
- Build: the pinned `ckeditor5@49.3.2` npm package is bundled with esbuild during the Docker image build.
- Runtime delivery: self-hosted from `/static/vendor/ckeditor5/49.3.2/`; no CKEditor CDN requests are made.
- The application must continue to use only GPL-available features; premium plugins are not included.

## Tabler Icons v3.64.0

- Files: `tabler-icons/contrast.svg`, `tabler-icons/sun.svg`, `tabler-icons/moon.svg`, and `tabler-icons/LICENSE`.
- Upstream: https://github.com/tabler/tabler-icons
- Source tag: `v3.64.0` (`e5a9efbccc476fb83f452c45afd5e40da2a77fdc`).
- License: MIT. The complete upstream license and copyright notice are preserved in `tabler-icons/LICENSE`.
- Copyright: Copyright (c) 2020-2026 Paweł Kuna.
- Local adaptation: the three outline SVGs use a `1.8` stroke width to match the existing CKEditor theme-control weight; their upstream paths and 24×24 view boxes are retained.
- Runtime delivery: these three SVGs are loaded only from local CSS masks. No Tabler package, JavaScript dependency, or CDN request is used.
