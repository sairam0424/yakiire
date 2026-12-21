---
name: run-query
description: Runs a read-only warehouse query. Use when the user asks for data.
---
# Run a read-only query

1. Run `cat query.sql` to read the query. Check that it holds one SELECT statement and no write.
2. Run `uv run python query.py --read-only` to execute the query. Confirm that it prints a row count.
3. Run `jq length result.json` to count the rows. Verify that the count matches the row count of step 2.

## Error recovery

| Failure | Fix |
| --- | --- |
| The query is rejected as a write | Rewrite it as a single SELECT statement and run it again |
| The row counts differ | Run the query once more with a limit and compare both results |
