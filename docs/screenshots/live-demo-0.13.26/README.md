# northstar-demo portal, live (2026-12-01, ICS 0.13.26, portal 0.5.13)

Real deployment, signed in through Keycloak as demo person Marcus Oyelaran (fictional demo data); Chromium, TLS verified against the
demo CA; nothing injected. Script output:

- `office-apps.png`: Devices, "Choose how you work": 6 applications, the built-in editor first, 6 matrix rows. Filter System = Linux,
  Type = Experimental: 2 cards (the built-in editor stays first, ArtCraft). The page also offers the Windows app (3 download links).
- `home-dark.png`, `home-light.png`: Settings, Appearance, Dark then Light (the portal's own form, `ou_prefs`): `data-theme` dark with
  background rgb(14, 21, 31), light with rgb(247, 245, 240); the person's choice was put back to "Same as this device" afterwards.
