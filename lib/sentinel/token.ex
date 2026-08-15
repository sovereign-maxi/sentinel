defmodule Sentinel.Token do
  @moduledoc """
  JWT token handling.

  Stateless — pass secret via config.

  ## Token Claims

  Tokens contain the following claims:
  - `sub` — public key (subject)
  - `pubkey_hash` — hashed public key for indexing
  - `pseudo` — pseudonym for display
  - `exp` — expiration timestamp (Unix seconds)
  - `iat` — issue timestamp (Unix seconds), recorded at mint so
    issue-time decisions never depend on the current TTL config

  ## Token Lifecycle

  1. Create token after successful authentication
  2. Client includes token in requests (Authorization header)
  3. Server verifies token on each request
  4. Token can be refreshed before expiry
  5. Token can be revoked (app tracks revocation)
  """

  alias Sentinel.{Hashing, Pseudonym}

  alias Sentinel.Events.{
    AllTokensRevoked,
    AllTokensRevokeRequested,
    TokenCreated,
    TokenCreateRequested,
    TokenInvalid,
    TokenRefreshed,
    TokenRefreshFailed,
    TokenRefreshRequested,
    TokenRevoked,
    TokenRevokeRequested,
    TokenVerified,
    TokenVerifyRequested
  }

  @default_ttl_hours 24

  @doc """
  Creates a JWT token for an authenticated user.

  ## Parameters

  - `event` — TokenCreateRequested event
  - `config` — map with `:secret` (required), `:ttl_hours` (default: 24)

  ## Returns

  - `{:ok, [TokenCreated.t()]}`
  """
  @spec create(TokenCreateRequested.t(), map()) :: {:ok, [TokenCreated.t()]}
  def create(%TokenCreateRequested{} = event, config) do
    ttl_hours = event.ttl_hours || Map.get(config, :ttl_hours, @default_ttl_hours)
    pubkey_hash = Hashing.hash_pubkey(event.pubkey)
    pseudonym = Pseudonym.generate(event.pubkey)
    now = System.system_time(:second)
    exp = now + ttl_hours * 3600

    claims = %{
      "sub" => event.pubkey,
      "pubkey_hash" => pubkey_hash,
      "pseudo" => pseudonym,
      "exp" => exp,
      "iat" => now
    }

    signer = signer!(config)
    {:ok, token, _claims} = Joken.generate_and_sign(%{}, claims, signer)

    {:ok,
     [
       %TokenCreated{
         token: token,
         pubkey_hash: pubkey_hash,
         pseudonym: pseudonym,
         expires_at: DateTime.from_unix!(exp),
         timestamp: event.timestamp,
         version: 1
       }
     ]}
  end

  @doc """
  Verifies a JWT token.

  ## Parameters

  - `event` — TokenVerifyRequested event
  - `config` — map with `:secret` (required)

  ## Returns

  - `{:ok, [TokenVerified.t()]}` — valid token
  - `{:error, reason, [TokenInvalid.t()]}` — invalid token
  """
  @spec verify(TokenVerifyRequested.t(), map()) ::
          {:ok, [TokenVerified.t()]} | {:error, atom(), [TokenInvalid.t()]}
  def verify(%TokenVerifyRequested{} = event, config) do
    signer = signer!(config)
    token_config = %{"exp" => %Joken.Claim{validate: &validate_exp/3}}

    case Joken.verify_and_validate(token_config, event.token, signer) do
      {:ok, claims} ->
        {:ok,
         [
           %TokenVerified{
             pubkey: claims["sub"],
             pubkey_hash: claims["pubkey_hash"],
             pseudonym: claims["pseudo"],
             expires_at: DateTime.from_unix!(claims["exp"]),
             issued_at: unix_to_datetime(claims["iat"]),
             timestamp: event.timestamp,
             version: 1
           }
         ]}

      {:error, [message: _, claim: "exp", claim_val: _]} ->
        {:error, :expired,
         [%TokenInvalid{reason: :expired, timestamp: event.timestamp, version: 1}]}

      {:error, :token_expired} ->
        {:error, :expired,
         [%TokenInvalid{reason: :expired, timestamp: event.timestamp, version: 1}]}

      {:error, _reason} ->
        {:error, :invalid,
         [%TokenInvalid{reason: :invalid_signature, timestamp: event.timestamp, version: 1}]}
    end
  end

  @doc """
  Peek at claims without verification (for logging/debugging).

  Note: This should NOT be used for authorization decisions.
  """
  @spec peek_claims(String.t()) :: {:ok, map()} | :error
  def peek_claims(token) do
    case Joken.peek_claims(token) do
      {:ok, claims} -> {:ok, claims}
      _error -> :error
    end
  end

  @doc """
  Refreshes a token if it's still valid.

  ## Parameters

  - `event` — TokenRefreshRequested event
  - `config` — map with `:secret` (required), `:ttl_hours` (default: 24)
  - `context` — map with `:revoked_tokens` (MapSet of revoked token hashes)

  ## Returns

  - `{:ok, [TokenRefreshed.t()]}` — new token issued
  - `{:error, reason, [TokenRefreshFailed.t()]}` — refresh failed
  """
  @spec refresh(TokenRefreshRequested.t(), map(), map()) ::
          {:ok, [TokenRefreshed.t()]} | {:error, atom(), [TokenRefreshFailed.t()]}
  def refresh(%TokenRefreshRequested{} = event, config, context \\ %{}) do
    signer = signer!(config)
    revoked = Map.get(context, :revoked_tokens, MapSet.new())
    token_hash = hash_token(event.token)

    # Validate `exp` on refresh the same way `verify/2` does — an
    # expired token must not refresh into a fresh one. Without the
    # `%Joken.Claim{validate: ...}` entry, Joken's empty-config
    # validation was a signature-only check and expired tokens
    # refreshed forever.
    token_config = %{"exp" => %Joken.Claim{validate: &validate_exp/3}}

    if MapSet.member?(revoked, token_hash) do
      {:error, :revoked,
       [%TokenRefreshFailed{reason: :revoked, timestamp: event.timestamp, version: 1}]}
    else
      case Joken.verify_and_validate(token_config, event.token, signer) do
        {:ok, claims} ->
          ttl_hours = Map.get(config, :ttl_hours, @default_ttl_hours)
          new_exp = System.system_time(:second) + ttl_hours * 3600
          new_claims = Map.put(claims, "exp", new_exp)
          {:ok, new_token, _} = Joken.generate_and_sign(%{}, new_claims, signer)

          {:ok,
           [
             %TokenRefreshed{
               new_token: new_token,
               old_token_hash: token_hash,
               pubkey_hash: claims["pubkey_hash"],
               pseudonym: claims["pseudo"],
               expires_at: DateTime.from_unix!(new_exp),
               timestamp: event.timestamp,
               version: 1
             }
           ]}

        {:error, [message: _, claim: "exp", claim_val: _]} ->
          {:error, :expired,
           [%TokenRefreshFailed{reason: :expired, timestamp: event.timestamp, version: 1}]}

        {:error, :token_expired} ->
          {:error, :expired,
           [%TokenRefreshFailed{reason: :expired, timestamp: event.timestamp, version: 1}]}

        {:error, _} ->
          {:error, :invalid,
           [%TokenRefreshFailed{reason: :invalid, timestamp: event.timestamp, version: 1}]}
      end
    end
  end

  @doc """
  Revokes a token. App should store the returned hash.

  ## Returns

  - `{:ok, [TokenRevoked.t()], token_hash}`
  """
  @spec revoke(TokenRevokeRequested.t(), map()) :: {:ok, [TokenRevoked.t()], String.t()}
  def revoke(%TokenRevokeRequested{} = event, _config) do
    token_hash = hash_token(event.token)

    pubkey_hash =
      case peek_claims(event.token) do
        {:ok, claims} -> claims["pubkey_hash"]
        :error -> nil
      end

    {:ok,
     [
       %TokenRevoked{
         token_hash: token_hash,
         pubkey_hash: pubkey_hash,
         reason: event.reason,
         timestamp: event.timestamp,
         version: 1
       }
     ], token_hash}
  end

  @doc """
  Revokes all tokens for a user. App handles actual revocation.

  ## Returns

  - `{:ok, [AllTokensRevoked.t()]}`
  """
  @spec revoke_all(AllTokensRevokeRequested.t(), [String.t()]) :: {:ok, [AllTokensRevoked.t()]}
  def revoke_all(%AllTokensRevokeRequested{} = event, active_token_hashes) do
    {:ok,
     [
       %AllTokensRevoked{
         pubkey_hash: event.pubkey_hash,
         revoked_count: length(active_token_hashes),
         reason: event.reason,
         timestamp: event.timestamp,
         version: 1
       }
     ]}
  end

  @doc """
  Hashes a token for storage/comparison (SHA-256, truncated to 32 chars).
  """
  @spec hash_token(String.t()) :: String.t()
  def hash_token(token) do
    :crypto.hash(:sha256, token)
    |> Base.encode16(case: :lower)
    |> String.slice(0, 32)
  end

  # --- Private ---

  @min_secret_bytes 32

  # Builds the HS256 signer, failing fast on a weak secret. A short
  # HMAC secret is brute-forceable offline from a single captured
  # token — misconfiguration must not silently sign.
  defp signer!(config) do
    secret = Map.fetch!(config, :secret)

    unless is_binary(secret) and byte_size(secret) >= @min_secret_bytes do
      size = if is_binary(secret), do: byte_size(secret), else: :non_binary

      raise ArgumentError,
            "Sentinel: JWT secret must be at least #{@min_secret_bytes} bytes, " <>
              "got: #{inspect(size)}"
    end

    Joken.Signer.create("HS256", secret)
  end

  defp validate_exp(exp, _claims, _context) when is_integer(exp) do
    exp > System.system_time(:second)
  end

  defp validate_exp(_exp, _claims, _context), do: false

  # Reads an optional Unix-seconds claim back into a DateTime.
  # Absent or malformed (legacy tokens carry no `iat`) → nil; the
  # caller decides how to approximate issue time in that case.
  defp unix_to_datetime(unix) when is_integer(unix), do: DateTime.from_unix!(unix)
  defp unix_to_datetime(_), do: nil
end
