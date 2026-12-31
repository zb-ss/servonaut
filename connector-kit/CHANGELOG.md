# Changelog

## 1.0.0 (not released)

First version. The pre-release `1.0.0a1` on PyPI holds an earlier state of it.

- The `Connector` object with `Server` (keywords only), `ProviderError` and
  `SetupError`.
- An HTTP client with sign-in and paging helpers: a query in `params={...}`, a
  body or a form for every change, `check=` and `retry_after=` that get the
  `Answer`, and options that are checked when the client is made.
- A change is sent once, and the user is told when its outcome is not known.
  A list call and a state read end after 15 seconds, a power action after 25.
- Secrets are kept out of answers and logs.
- The test module `servonaut_connector.testing`: a stand-in of the provider
  with faults, the exact sign-in header, and pytest fixtures. It also plays a
  provider that refuses with status 200 (`good_status_refusal`).
