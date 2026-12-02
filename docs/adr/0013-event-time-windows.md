# 0013. Detector windows follow event time and refuse late events

Status: accepted
Date: 2026-11-30

## Context

Each detector counts distinct values per key in a sliding window (for
example: ports one host tried on another in 60 s). The window kept events in
arrival order and dropped them from the front. When an older event arrived
behind a newer one, it stayed behind it and was never dropped on time, so
the count grew.

Out-of-order events are normal, not rare:

- login attempts are reported when the connection *ends*, and connections
  end after different timeouts (5 s after a reset, up to 120 s when idle);
- Suricata writes its alerts from several threads, and Flagman reads them
  every half second;
- a capture file can hold packets slightly out of order.

A test reproduces the damage: eight old login attempts reported after a
newer one made "10 attempts in 60 s" out of activity spread over 101 s, a
false brute force alert.

## Decision

- Events are kept sorted by their own timestamp. In-order events (the common
  case) are appended with no search.
- The window's clock is its **watermark**: the newest timestamp it has seen.
- An event more than one window older than the watermark is **refused**,
  counted, and shown as `detector_late_events` in `/api/health` and the
  dashboard. It cannot open a finding, but it still counts in a finding that
  is already open for the same key.
- Timestamps are never changed to make an event fit.

## Consequences

- Counts are exact for any arrival order within one window of delay. A
  randomised test checks this against a brute-force count.
- A very late event is not counted. That can only lower a count, never raise
  it, so it cannot cause a false alert; the counter makes it visible.
- Inserting out of order costs a search and a shift in a window of at most
  10,000 events.

## Alternatives considered

- **Clamp late timestamps to the watermark.** Rejected: it moves events in
  time and can still inflate counts.
- **A fixed reorder buffer before the detectors.** It delays every alert by
  the buffer length, and the right length differs per source.
- **Reject every out-of-order event.** Rejected: it would drop many
  legitimate login attempts.
