# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The loading screen has a dial around the logo, a segmented track, corner
  marks, a UTC clock and two status lines that report when the scene and the
  first data are ready. Side panels carry small corner marks.
- A briefing item with a `fix` (and `cause`) shows them under "How to fix". An
  item at level `ok` is listed but not counted as needing a look.
- `owner_cap` (`DASH_OWNER_CAP`): a tailnet app capability, forwarded by
  Tailscale Serve, that counts as the owner. Tagged devices carry no tailnet
  login, so until now they had to type the token.

## [1.2.0] - 2026-11-08

### Changed

- Status colours are named tokens (`--ok`, `--warn`, `--bad`) that read at
  4.5:1 on every colour scheme, Daylight included, and stay apart for
  colour-blind viewers. A service with a warning shows a diamond and its HTTP
  code, and feed values that need a look carry the same diamond.
- The briefing and security pages give each level a shape (circle, diamond,
  ring) and a word for screen readers, a down cell in a strip graph stands
  taller, and high-priority alerts are tagged "high".
- The layer, colour-scheme and panel toggles and the clocks are buttons, the
  overlays are dialogs that take focus and give it back, a closed overlay
  leaves the tab order, and every control shows the same focus ring.
- With reduced motion set, the globe stops turning, its pulses and orbits hold
  still, and panels and toasts fade in place.
- Daylight's accent, muted text and INTEL tabs are dark enough to read; panels
  and popovers share one corner radius.

### Fixed

- On a high-density screen wider than 1000 pixels, the globe's canvas drew at
  twice the window's size, so the globe sat off-centre towards the bottom
  right. It now fills the window.
