# Design notes

The pack's own look, "night shift": calm and dark where analysts rest their eyes, with warm colours kept for the alerts that need action. The app and the landing page share it.

| Element | Choice |
| --- | --- |
| Navigation | Deep ink sidebar (`#0F2430` light, `#081118` dark) with a jade active bar |
| Primary | Jade: `#0E7C66` on light, `#2FD3A7` on dark (both AA on their backgrounds) |
| Priority scale | P1 burnt orange `#C2410C`, P2 amber `#B87503`, P3 jade, P4 grey. Warm is used only for priority. |
| Sources | Fixed colours per detection source (Cloud, EDR, Email, Identity, Network) across charts |
| Type | System sans for text, monospace for IDs, hosts, times and the wordmark's "COPILOT" |
| Shape | Small 6 px radius, thin borders, no shadows |
| Wordmark | Shield with a jade face and an ink core, in `app/assets/` and `docs/try/` |
| Motion | Short fade between pages; staged steps and skeleton lines while Sample AI responses "think" (4–8 s). Motion is turned off when the reader asks for reduced motion. |

- The Streamlit theme is in `.streamlit/config.toml`, with `[theme.light]`, `[theme.dark]` and sidebar sections.
- The hosted example uses `docs/try/try.css` and the landing page uses `docs/site.css`, both with `prefers-color-scheme` variants.
