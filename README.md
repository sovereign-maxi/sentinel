# Sentinel

Stateless JWT session and identity library: token lifecycle, pubkey hashing, and deterministic pseudonym generation.

Source: [github.com/sovereign-maxi/sentinel](https://github.com/sovereign-maxi/sentinel)

## Installation

Add `sentinel` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:sentinel, path: "../sentinel"}
  ]
end
```

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                          sentinel                               │
│                                                                 │
│  Inputs                                 Outputs                 │
│  ──────                                 ───────                 │
│  (pubkey,            ┌──────────────┐                           │
│   ttl_hours) ───────►│    Token     │───► jwt, pubkey_hash      │
│                      │   create     │───► TokenCreated event    │
│                      └──────────────┘                           │
│                      ┌──────────────┐                           │
│  (jwt)          ────►│   verify     │───► TokenVerified event   │
│                      └──────────────┘───► {:error, reason}      │
│                      ┌──────────────┐                           │
│  (jwt)          ────►│   refresh    │───► TokenRefreshed event  │
│                      └──────────────┘───► {:error, reason}      │
│                      ┌──────────────┐                           │
│  (pubkey)       ────►│  Pseudonym   │───► "SwiftWolf4921"       │
│                      └──────────────┘                           │
│                                                                 │
│  (Stateless - app manages GenServers/persistence/PubSub)        │
└─────────────────────────────────────────────────────────────────┘
```

## Modules

| Module | Purpose |
|--------|---------|
| `Sentinel.Token` | JWT creation, verification, refresh, revocation |
| `Sentinel.Hashing` | SHA-256 pubkey hashing and random hex generation |
| `Sentinel.Pseudonym` | Deterministic pseudonym generation from pubkeys |
| `Sentinel.Events` | Session domain event structs |

## Usage

### Token Lifecycle

```elixir
alias Sentinel.Token
alias Sentinel.Events.{TokenCreateRequested, TokenVerifyRequested, TokenRefreshRequested}

config = %{secret: "my-jwt-secret-at-least-32-chars"}

# Create a token after authentication
event = %TokenCreateRequested{pubkey: "03abc...", timestamp: DateTime.utc_now()}
{:ok, [%TokenCreated{token: jwt, pubkey_hash: hash, pseudonym: pseudo}]} =
  Token.create(event, config)

# Verify on each request
event = %TokenVerifyRequested{token: jwt, timestamp: DateTime.utc_now()}
{:ok, [%TokenVerified{pubkey: pubkey, pubkey_hash: hash}]} = Token.verify(event, config)

# Invalid token
{:error, :invalid, [%TokenInvalid{reason: :invalid_signature}]} =
  Token.verify(%TokenVerifyRequested{token: "bad", timestamp: DateTime.utc_now()}, config)

# Refresh before expiry
event = %TokenRefreshRequested{token: jwt, timestamp: DateTime.utc_now()}
{:ok, [%TokenRefreshed{new_token: new_jwt}]} = Token.refresh(event, config)

# Revoke
event = %TokenRevokeRequested{token: jwt, reason: :logout, timestamp: DateTime.utc_now()}
{:ok, [%TokenRevoked{}], token_hash} = Token.revoke(event, config)

# Peek at claims (unsafe — for debugging only)
{:ok, claims} = Token.peek_claims(jwt)
```

### Pseudonym Generation

```elixir
alias Sentinel.Pseudonym

# Deterministic — same pubkey always produces same pseudonym
Pseudonym.generate("03abc123...")
# => "SwiftWolf4921"

# From an already-hashed pubkey
Pseudonym.generate_from_hash("a1b2c3d4...")
# => "SwiftWolf4921"
```

### Hashing

```elixir
alias Sentinel.Hashing

# Hash a pubkey (32-char hex, truncated SHA-256)
Hashing.hash_pubkey("03abc123...")
# => "a1b2c3d4e5f6..."

# Full SHA-256
Hashing.sha256_hex("hello")
# => "2cf24dba5fb0a30e..."

# Random hex
Hashing.random_hex(16)
# => "7f3a9b2c1e4d..."
```

## Events

| Event | Description |
|-------|-------------|
| `TokenCreateRequested` | Request to create a new JWT |
| `TokenCreated` | JWT successfully created |
| `TokenVerifyRequested` | Request to verify a JWT |
| `TokenVerified` | JWT successfully verified |
| `TokenRefreshRequested` | Request to refresh a JWT |
| `TokenRefreshed` | JWT successfully refreshed |
| `TokenRevokeRequested` | Request to revoke a JWT |
| `TokenRevoked` | JWT revoked |
| `AllTokensRevokeRequested` | Request to revoke all user tokens |
| `AllTokensRevoked` | All user tokens revoked |
| `TokenInvalid` | Token verification failed |
| `TokenRefreshFailed` | Token refresh failed |

## Token Claims

| Claim | Description |
|-------|-------------|
| `sub` | Public key (subject) |
| `pubkey_hash` | SHA-256 hash of pubkey (32 chars, for indexing) |
| `pseudo` | Deterministic pseudonym for display |
| `exp` | Expiration (Unix seconds) |

Default TTL: 24 hours.

## Architecture

Sentinel is **stateless** — apps manage their own:

- GenServers for session management
- ETS/DETS for revocation tracking
- PubSub broadcasts for auth events
- Secret key management

Example app integration:

```elixir
defmodule MyApp.SessionManager do
  use GenServer

  alias Sentinel.Token
  alias Sentinel.Events.{TokenCreateRequested, TokenVerifyRequested}

  @ets_table :revocations

  def create_session(pubkey) do
    event = %TokenCreateRequested{pubkey: pubkey, timestamp: DateTime.utc_now()}
    {:ok, [created]} = Token.create(event, token_config())
    {:ok, created}
  end

  def verify_session(jwt) do
    token_hash = Token.hash_token(jwt)

    case :ets.lookup(@ets_table, token_hash) do
      [{^token_hash, _, _}] -> {:error, :revoked}
      [] ->
        event = %TokenVerifyRequested{token: jwt, timestamp: DateTime.utc_now()}
        Token.verify(event, token_config())
    end
  end

  defp token_config do
    %{secret: Application.get_env(:my_app, :jwt_secret)}
  end
end
```

## Development

### Pre-commit Hook

```bash
# Enable pre-commit hooks (format, credo, tests, dialyzer)
git config core.hooksPath hooks
```

### Testing

```bash
# Run tests
mix test

# Run with coverage
mix coveralls

# Check code style
mix credo --strict
```

## Dependencies

```elixir
defp deps do
  [
    {:joken, "~> 2.6"}
  ]
end
```

## License

MIT. See [LICENSE](LICENSE).
