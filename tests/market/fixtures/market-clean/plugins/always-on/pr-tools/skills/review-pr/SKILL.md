---
name: review-pr
description: Reviews a pull request. Use when the user asks for a review.
---
# Review a pull request

1. Run `git diff --stat main...HEAD` to list the changed files. Check that it prints at least one file.
2. Run `git log --oneline main..HEAD` to read the commit messages. Confirm that each message names its change.
3. Run `gh pr checks` to read the status of the checks. Verify that every check passes.
4. Run `gh pr review --comment --body-file notes.md` to post the review. Expect it to print the link of the review.

## Error recovery

| Failure | Fix |
| --- | --- |
| The diff is empty | Confirm that the branch is ahead of main and fetch the latest changes |
| A check fails | Open the log of the failing check and report its first error line |
