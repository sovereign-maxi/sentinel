defmodule Sentinel.HashingTest do
  @moduledoc "Unit tests for Sentinel.Hashing."

  use ExUnit.Case, async: true

  alias Sentinel.Hashing

  describe "hash_pubkey/1" do
    test "returns 32-char hex string" do
      hash = Hashing.hash_pubkey("03abc123")
      assert String.length(hash) == 32
      assert String.match?(hash, ~r/^[0-9a-f]+$/)
    end

    test "deterministic" do
      assert Hashing.hash_pubkey("key") == Hashing.hash_pubkey("key")
    end

    test "different keys produce different hashes" do
      assert Hashing.hash_pubkey("key_a") != Hashing.hash_pubkey("key_b")
    end
  end

  describe "sha256_hex/1" do
    test "returns 64-char hex string" do
      hash = Hashing.sha256_hex("hello")
      assert String.length(hash) == 64
      assert hash == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    end
  end

  describe "random_hex/1" do
    test "returns hex string of expected length" do
      hex = Hashing.random_hex(16)
      assert String.length(hex) == 32
      assert String.match?(hex, ~r/^[0-9a-f]+$/)
    end

    test "different calls produce different results" do
      assert Hashing.random_hex() != Hashing.random_hex()
    end

    test "respects byte count" do
      assert String.length(Hashing.random_hex(8)) == 16
      assert String.length(Hashing.random_hex(32)) == 64
    end
  end
end
