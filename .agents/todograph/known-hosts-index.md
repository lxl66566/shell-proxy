---
id: known-hosts-index
description: Index large known_hosts files once instead of scanning every line per handshake
status: open
priority: 3
type: task
tags: [perf, ssh]
created_at: 2026-12-15T10:01:40.1707633Z
updated_at: 2026-12-15T10:01:40.1707633Z
---
check_server_key reads and scans each known_hosts file on every connection; a per-process index keyed by path plus mtime would help enterprise merged files.