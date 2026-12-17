# SEST-BRAND-01 — Owner-approved Sestovi artwork

Date: 17 December 2026
Base: 6f05aa8cb32dc47926f9cafb4ec0e6b8348387d3

The owner approved the separate bronze Roman coin and Roman splash artwork.
This branding-only changeset does not alter monetary policy, consensus,
activation heights, producer admission, build interlocks, wallet migration,
network configuration or distribution gates.

- Mainnet Qt and Linux desktop icon: transparent 512×512 PNG, centered on a
  square canvas with preserved coin proportions.
- Windows: multi-resolution ICOs (16–256 px), with distinct testnet, signet
  and regtest variants aligned with the inherited Qt network hue shifts.
- macOS: multi-resolution ICNS through 512 px; the icon reference in the
  bundle template points to the Sestovi asset. Native bundle packaging is
  still gated and requires separate qualification.
- Splash: the approved Roman artwork fitted to the existing 960×540 art
  area. Dynamic version, network and startup text are in a separate
  100-pixel footer, leaving the lettering visible. The existing startup
  signals and shutdown shortcut are retained.
- Existing non-brand wallet-navigation resources remain unchanged.
  Inherited internal Aurzola Qt aliases resolve to the new Sestovi
  images for compatibility. Broader desktop identity and packaging
  isolation are deferred to SEST-REL-02.

Source artwork SHA-256:
- Bronze Roman Coin with Laurel Wreath.png:
  ebbe10aeb2bcd7be87106f8d83f6af9d05e004673a58480f460adc01493b46f2
- Roman Coin Crypto Splash Screen.png:
  9051b839bca715e726c228bac806748f0506a3a9ab9177a0651b794eebf483b8

Asset checks: decoded each PNG, all seven size frames in each ICO and
all PNG chunks in the ICNS; verified dimensions, alpha, resource aliases,
Windows icon paths, Linux desktop-install image and macOS icon filename.
The splash layout was also visually checked using a static preview;
this is not a native Qt runtime screenshot.

No build, workflow dispatch, release, deployment or activation was
performed. Actual Ubuntu/Windows/macOS GUI rendering and distribution
qualification remain pending. The artwork names intended functionality
and does not establish that RandomX or Quantum Shield is active.
