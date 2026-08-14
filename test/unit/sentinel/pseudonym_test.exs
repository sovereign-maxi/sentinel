defmodule Sentinel.PseudonymTest do
  @moduledoc "Unit tests for Sentinel.Pseudonym."

  use ExUnit.Case, async: true

  alias Sentinel.Pseudonym

  describe "generate/1" do
    test "returns AdjectiveAnimalNumber format" do
      pseudo = Pseudonym.generate("03abc123")
      assert Regex.match?(~r/^[A-Z][a-z]+[A-Z][a-z]+\d{4}$/, pseudo)
    end

    test "deterministic — same pubkey produces same pseudonym" do
      assert Pseudonym.generate("key_a") == Pseudonym.generate("key_a")
    end

    test "different pubkeys produce different pseudonyms" do
      assert Pseudonym.generate("key_a") != Pseudonym.generate("key_b")
    end
  end

  describe "generate_from_hash/1" do
    test "returns AdjectiveAnimalNumber format" do
      hash = Sentinel.Hashing.hash_pubkey("03abc123")
      pseudo = Pseudonym.generate_from_hash(hash)
      assert Regex.match?(~r/^[A-Z][a-z]+[A-Z][a-z]+\d{4}$/, pseudo)
    end

    test "deterministic" do
      hash = Sentinel.Hashing.hash_pubkey("key_a")
      assert Pseudonym.generate_from_hash(hash) == Pseudonym.generate_from_hash(hash)
    end
  end

  describe "adjectives/0" do
    test "returns a non-empty list of binaries" do
      assert [_ | _] = adjectives = Pseudonym.adjectives()
      assert Enum.all?(adjectives, &is_binary/1)
    end
  end

  describe "animals/0" do
    test "returns a non-empty list of binaries" do
      assert [_ | _] = animals = Pseudonym.animals()
      assert Enum.all?(animals, &is_binary/1)
    end
  end
end
