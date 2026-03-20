defmodule Sentinel.EventsTest do
  @moduledoc "Unit tests for Sentinel.Events structs."

  use ExUnit.Case, async: true

  alias Sentinel.Events.{
    AllTokensRevoked,
    TokenCreated,
    TokenInvalid,
    TokenRefreshed,
    TokenRefreshFailed,
    TokenRevoked,
    TokenVerified
  }

  test "TokenCreated has expected fields" do
    event = %TokenCreated{
      token: "jwt",
      pubkey_hash: "hash",
      pseudonym: "SwiftWolf4201",
      expires_at: DateTime.utc_now(),
      timestamp: DateTime.utc_now()
    }

    assert event.version == 1
    assert event.token == "jwt"
  end

  test "TokenVerified has expected fields" do
    event = %TokenVerified{
      pubkey: "03abc",
      pubkey_hash: "hash",
      pseudonym: "SwiftWolf4201",
      expires_at: DateTime.utc_now(),
      timestamp: DateTime.utc_now()
    }

    assert event.version == 1
    assert event.pubkey == "03abc"
  end

  test "TokenRefreshed has expected fields" do
    event = %TokenRefreshed{
      new_token: "new_jwt",
      old_token_hash: "old_hash",
      pubkey_hash: "hash",
      pseudonym: "SwiftWolf4201",
      expires_at: DateTime.utc_now(),
      timestamp: DateTime.utc_now()
    }

    assert event.version == 1
    assert event.new_token == "new_jwt"
  end

  test "TokenRevoked has expected fields" do
    event = %TokenRevoked{
      token_hash: "hash",
      pubkey_hash: "pk_hash",
      reason: :logout,
      timestamp: DateTime.utc_now()
    }

    assert event.version == 1
    assert event.reason == :logout
  end

  test "AllTokensRevoked has expected fields" do
    event = %AllTokensRevoked{
      pubkey_hash: "hash",
      revoked_count: 3,
      reason: :security,
      timestamp: DateTime.utc_now()
    }

    assert event.revoked_count == 3
  end

  test "TokenInvalid has expected fields" do
    event = %TokenInvalid{reason: :expired, timestamp: DateTime.utc_now()}
    assert event.reason == :expired
  end

  test "TokenRefreshFailed has expected fields" do
    event = %TokenRefreshFailed{reason: :revoked, timestamp: DateTime.utc_now()}
    assert event.reason == :revoked
  end
end
