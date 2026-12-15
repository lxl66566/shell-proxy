---
id: mcp-read-chunked
description: Add offset/limit to MCP read_file tools instead of erroring above the 48 KiB binary cap
status: open
priority: 3
type: task
tags: [mcp]
created_at: 2026-12-15T10:01:40.0455742Z
updated_at: 2026-12-15T10:01:40.0455742Z
---
read_file errors above the encodable cap and read_file_binary caps at 48 KiB raw; offset/limit (or a chunked protocol) would let agents read large files safely.