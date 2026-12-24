# Bug checks

Trace real journeys through the code. Report only bugs you can describe as "do this, and that goes wrong".

## Usual vibe-coding leftovers

- Fake or hardcoded data shown as real; buttons and forms wired to nothing; `TODO` in a main path
- "Success" shown before, or regardless of, the server's answer
- Empty `catch` blocks, or errors only sent to the console
- Calls to functions, columns, routes or package options that don't exist
- Two versions of the same logic that disagree; old files still imported
- Works only on `localhost`: hardcoded URLs, missing production env vars, files saved to a disk that is wiped on deploy

## Data

- Missing `await`; a promise nobody handles
- Several writes that must succeed together, without a transaction
- Double click or retry creating two orders; no unique constraint
- Two people editing at once, last one silently wins
- Money in floating point; use whole cents or a decimal type
- Dates: time zones, daylight saving, date-only values shifting a day
- Deletes that leave orphans or cascade too far
- Schema changes with no migration, or one that fails on existing rows

## Inputs and edges

- Empty list, first-ever user, null field, zero, negative, very long text, emoji, right-to-left text
- `if (value)` treating `0` or `""` as missing
- Off-by-one in pages and ranges; last page; item deleted while paging
- Expired session in the middle of a form

## Frontend

- No loading, empty or error state; blank screen when a request fails
- Effects with missing dependencies, infinite loops, listeners and timers never cleaned up
- Older slow response overwriting a newer one (search boxes)
- Server and browser rendering different output (dates, random, `window`)
- List keys using the index where items move or get deleted
- Broken on a phone, by keyboard, after refresh, or with the back button

## Backend and speed

- No timeout or retry limit on outside calls
- Wrong status codes, such as 200 with an error inside
- A query per row in a loop; missing index on filtered columns; loading a whole table
- A new database connection per request on serverless
- Work continuing after a serverless response has been sent, and getting cut off
- Module-level variables holding per-user data: a bug that is also a data leak

## Checking

Run the type checker, linter, tests and a production build where possible. Reproduce the bug locally if you can. For each fix, add or describe a check that fails before and passes after.
