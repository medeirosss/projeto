# MAGI 7.1.1 — Workflow Builder UX Hotfix
- New workflows start with Manual Trigger only. Existing graphs are preserved.
- Drag output to input, or use two clicks. Escape cancels. Click a connection to remove it with confirmation. Reconnecting an output replaces its previous edge.
- Live preview, compatible input highlighting, cycle rejection, branch colors, incomplete connection diagnostics and scoped theme styling.
- No backend, database, Campaign or Runner changes. Execution remains unavailable until 7.2.
- Chromium isolated frontend smoke test with mocked API: drag two connections and save payload. JavaScript syntax checked. Real deployment and full regression pending.
- Automatic insertion into existing edges and parameter validation are not included in this hotfix.
