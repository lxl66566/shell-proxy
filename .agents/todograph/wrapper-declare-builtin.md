---
id: wrapper-declare-builtin
description: Wrapper epilogue dumps declare output without the builtin prefix due to bash array syntax limits
status: open
priority: 3
type: task
tags: [shell, wrapper]
created_at: 2026-12-15T10:01:40.4002417Z
updated_at: 2026-12-15T10:01:40.4002417Z
---
User-persisted declare function/alias could still affect the declare lines in the epilogue; bash rejects 'builtin declare -a x=(...)' for array-preserving dumps, so only literal declare output remains unguarded.