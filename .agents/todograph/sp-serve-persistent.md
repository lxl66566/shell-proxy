---
id: sp-serve-persistent
description: Keep a resident sp-serve per (host, session) to cut per-command bash startup and state dump/restore cost
status: open
priority: 2
type: task
tags: [perf, architecture]
created_at: 2026-12-15T10:01:39.7138171Z
updated_at: 2026-12-15T10:01:39.7138171Z
---
Current design spawns sp-serve plus bash -i per command and round-trips the full shell state through ~/.local/share/shell-proxy/sessions/<session>.state (dump + eval, capped at 256 KiB). A resident serve per (host, session) holding one bash coprocess would remove that O(state) per-command cost, at the price of daemon-lifetime process management, crash recovery and state migration.