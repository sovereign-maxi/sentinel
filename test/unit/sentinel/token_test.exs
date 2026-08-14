defmodule Sentinel.TokenTest do
  @moduledoc "Unit tests for Sentinel.Token."

  use ExUnit.Case, async: true

  alias Sentinel.Token

  alias Sentinel.Events.{
    TokenCreated,
    TokenCreateRequested,
    TokenInvalid,
    TokenRefreshed,
    TokenRefreshRequested,
    TokenRevoked,
    TokenRevokeRequested,
    TokenVerified,
    TokenVerifyRequested
  }

  @secret "test-secret-at-least-32-chars-long!!"
  @config %{secret: @secret}
  @pubkey "03abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab"

  # --- create/2 ---

  describe "create/2" do
    test "returns a TokenCreated event with JWT" do
      event = %TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}
      {:ok, [%TokenCreated{} = created]} = Token.create(event, @config)

      assert is_binary(created.token)
      assert is_binary(created.pubkey_hash)
      assert is_binary(created.pseudonym)
      assert %DateTime{} = created.expires_at
      assert String.length(created.pubkey_hash) == 32
    end

    test "token is verifiable" do
      event = %TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}
      {:ok, [created]} = Token.create(event, @config)

      verify_event = %TokenVerifyRequested{token: created.token, timestamp: DateTime.utc_now()}
      assert {:ok, [%TokenVerified{}]} = Token.verify(verify_event, @config)
    end

    test "respects custom ttl_hours" do
      event = %TokenCreateRequested{
        pubkey: @pubkey,
        ttl_hours: 1,
        timestamp: DateTime.utc_now()
      }

      {:ok, [created]} = Token.create(event, @config)
      diff = DateTime.diff(created.expires_at, DateTime.utc_now())
      assert diff <= 3600
      assert diff > 3500
    end

    test "raises on a weak secret" do
      event = %TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}

      assert_raise ArgumentError, ~r/at least 32 bytes/, fn ->
        Token.create(event, %{secret: "too-short"})
      end
    end
  end

  # --- verify/2 ---

  describe "verify/2" do
    test "succeeds with valid token" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      event = %TokenVerifyRequested{token: created.token, timestamp: DateTime.utc_now()}
      {:ok, [%TokenVerified{} = verified]} = Token.verify(event, @config)

      assert verified.pubkey == @pubkey
      assert verified.pubkey_hash == created.pubkey_hash
      assert verified.pseudonym == created.pseudonym
    end

    test "fails with wrong secret" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      event = %TokenVerifyRequested{token: created.token, timestamp: DateTime.utc_now()}
      wrong_config = %{secret: "wrong-secret-completely-different!!"}

      assert {:error, :invalid, [%TokenInvalid{reason: :invalid_signature}]} =
               Token.verify(event, wrong_config)
    end

    test "fails with garbage token" do
      event = %TokenVerifyRequested{token: "not.a.jwt", timestamp: DateTime.utc_now()}

      assert {:error, :invalid, [%TokenInvalid{}]} = Token.verify(event, @config)
    end
  end

  # --- peek_claims/1 ---

  describe "peek_claims/1" do
    test "returns claims without verification" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      {:ok, claims} = Token.peek_claims(created.token)
      assert claims["sub"] == @pubkey
      assert is_binary(claims["pubkey_hash"])
      assert is_binary(claims["pseudo"])
      assert is_integer(claims["exp"])
    end

    test "returns error for garbage" do
      assert :error = Token.peek_claims("not-a-jwt")
    end
  end

  # --- refresh/3 ---

  describe "refresh/3" do
    test "issues a valid token with preserved identity" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      event = %TokenRefreshRequested{token: created.token, timestamp: DateTime.utc_now()}
      {:ok, [%TokenRefreshed{} = refreshed]} = Token.refresh(event, @config)

      assert is_binary(refreshed.new_token)
      assert refreshed.pubkey_hash == created.pubkey_hash
      assert refreshed.pseudonym == created.pseudonym

      # New token is verifiable.
      verify_event = %TokenVerifyRequested{
        token: refreshed.new_token,
        timestamp: DateTime.utc_now()
      }

      assert {:ok, [%TokenVerified{pubkey: @pubkey}]} = Token.verify(verify_event, @config)
    end

    test "rejects revoked token" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      token_hash = Token.hash_token(created.token)
      revoked = MapSet.new([token_hash])

      event = %TokenRefreshRequested{token: created.token, timestamp: DateTime.utc_now()}

      assert {:error, :revoked, _} = Token.refresh(event, @config, %{revoked_tokens: revoked})
    end
  end

  # --- revoke/2 ---

  describe "revoke/2" do
    test "returns token hash" do
      {:ok, [created]} =
        Token.create(%TokenCreateRequested{pubkey: @pubkey, timestamp: DateTime.utc_now()}, @config)

      event = %TokenRevokeRequested{
        token: created.token,
        reason: :logout,
        timestamp: DateTime.utc_now()
      }

      {:ok, [%TokenRevoked{} = revoked], hash} = Token.revoke(event, @config)

      assert is_binary(hash)
      assert revoked.token_hash == hash
      assert revoked.reason == :logout
      assert revoked.pubkey_hash == created.pubkey_hash
    end
  end

  # --- hash_token/1 ---

  describe "hash_token/1" do
    test "returns 32-char hex" do
      hash = Token.hash_token("some-jwt-token")
      assert String.length(hash) == 32
      assert String.match?(hash, ~r/^[0-9a-f]+$/)
    end

    test "deterministic" do
      assert Token.hash_token("abc") == Token.hash_token("abc")
    end

    test "different tokens produce different hashes" do
      assert Token.hash_token("abc") != Token.hash_token("def")
    end
  end
end
