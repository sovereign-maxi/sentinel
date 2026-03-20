defmodule Sentinel do
  @moduledoc """
  Stateless JWT session and identity library.

  Pure functions for JWT token lifecycle (create, verify, refresh, revoke),
  pubkey hashing, and deterministic pseudonym generation. No GenServers,
  no ETS, no persistence. The parent application manages all state and I/O.

  ## Modules

  | Module | Purpose |
  |--------|---------|
  | `Sentinel.Token` | JWT creation, verification, refresh, revocation |
  | `Sentinel.Hashing` | SHA-256 pubkey hashing and random hex generation |
  | `Sentinel.Pseudonym` | Deterministic pseudonym generation from pubkeys |
  | `Sentinel.Events` | Session domain event structs |
  """
end
