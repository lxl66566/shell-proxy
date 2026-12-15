---
id: stdin-data-bytes
description: Switch ExecFrame::StdinData payload from Vec<u8> to Bytes for a zero-copy client stdin path
status: open
priority: 3
type: task
tags: [perf, proto]
created_at: 2026-12-15T10:01:39.9325248Z
updated_at: 2026-12-15T10:01:39.9325248Z
---
EventFrame payloads and daemon output are Bytes end to end; ExecFrame::StdinData is still Vec<u8>, and client.rs copies each stdin chunk twice (read buffer to Bytes is fine, then to Vec for the frame).