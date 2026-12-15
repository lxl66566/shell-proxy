---
id: resolved-host-cache
description: Cache ResolvedHost in the daemon with explicit invalidation when ssh config changes
status: open
priority: 3
type: task
tags: [perf, ssh]
created_at: 2026-12-15T10:01:39.8217485Z
updated_at: 2026-12-15T10:01:39.8217485Z
---
ssh_config::resolve runs ssh -G on every connect and reconnect. A daemon-level cache was deferred because a TTL would make ~/.ssh/config edits take effect late; a cache invalidated by ssh config / config.toml mtime would be safe.