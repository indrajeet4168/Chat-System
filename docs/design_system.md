# Design System

## Aesthetic & Tokens
Defined in `frontend/src/styles/tokens.css` and mapped into `frontend/tailwind.config.js`:
- **Dark Theme (Default):** `#0A0F1C` base, `#0F1629` raised, `#131C33` card, `#1A2540` elevated, `#22D3EE` cyan accent, `#34D399` emerald trust accent, `#FBBF24` amber warning, `#F87171` red danger.
- **Light Theme:** Clean slate-white (`#F8FAFC` base, `#FFFFFF` cards, `#0891B2` cyan, `#059669` emerald) toggled via `ThemeContext` and persisted in `localStorage`.
- **Typography:** `@fontsource-variable/inter` for UI, `@fontsource/jetbrains-mono` for fingerprints, nonces, and ciphertext.
- **Accessibility:** WCAG 2.2 AA contrast, visible `2px` cyan focus rings, `prefers-reduced-motion` support, semantic landmarks, and `aria-live` message regions.
- **Dev Styleguide:** Available at `/styleguide`.
