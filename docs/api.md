# FilterCheck API (draft contract)

Not implemented yet. This is what `site/app.js` already expects, so the server
can be built against it. Where the server will be hosted is still undecided.

## GET /api/result?domain=example.com&provider=netfree

Returns the latest stored result for a domain and provider. Domain only, never a path.

```json
{
  "status": "none | pending | done",
  "verdict": "reachable | blocked_matched | blocked_suspected | inconclusive",
  "confidence": "high | medium | low",
  "level": "verified | declared | unknown",
  "checkedAt": "2026-12-04T01:13:39Z",
  "stations": { "agreeing": 2, "total": 3 },
  "stale": false
}
```

- `status: none` means nothing is stored; the page then calls `POST /api/check`.
- `level` is the weakest provider identification among the stations that agreed:
  `verified` only if every one passed a technical check, otherwise `declared`.
- `stale: true` means the result is older than the freshness window; the page offers a new check.

## POST /api/check

Body: `{ "domain": "example.com", "provider": "netfree" }`.
Queues a check for stations of that provider and returns `{ "status": "pending" }`,
or the stored result if one is fresh. The server must validate the domain with the same
rules as `internal/target`, rate limit per client, and keep a block list of domains it refuses.

## Station <-> server (not built)

The station polls over outbound HTTPS only and reports exactly the JSON that
`filtercheck check -json` prints. No inbound connection, no port.
