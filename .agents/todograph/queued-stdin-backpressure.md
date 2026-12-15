---
id: queued-stdin-backpressure
description: Queued daemon requests can block control frames behind a full stdin lane
status: open
priority: 3
type: task
tags: [daemon, concurrency]
created_at: 2026-12-15T10:01:40.2759429Z
updated_at: 2026-12-15T10:01:40.2759429Z
---
While waiting for the session lock, the client-frame reader pushes stdin frames into a bounded lane; a client streaming several MiB of stdin could stall the reader before later signal frames are observed. Signals queued during the wait are handled only once the reader reaches them.