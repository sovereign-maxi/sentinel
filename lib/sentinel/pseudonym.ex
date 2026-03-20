defmodule Sentinel.Pseudonym do
  @moduledoc """
  Generates deterministic pseudonyms from pubkeys.

  Format: `{Adjective}{Animal}{4DigitNumber}`
  Example: `SwiftWolf4921`

  Same pubkey always produces the same pseudonym.
  """

  @adjectives ~w(
    Swift Silent Shadow Fierce Brave Bold Quick Clever Sharp Wild
    Storm Thunder Lightning Frost Ember Flame Spark Void Dark Light
    Iron Steel Silver Golden Crimson Azure Jade Onyx Crystal Ancient
    Noble Phantom Ghost Spirit Savage Lucky Rogue Mystic Cosmic Solar
    Lunar Stellar Neon Cyber Digital Quantum Atomic Electric Magnetic
  )

  @animals ~w(
    Wolf Bear Tiger Lion Hawk Eagle Raven Cobra Viper Dragon Phoenix
    Panther Jaguar Falcon Shark Whale Kraken Sphinx Hydra Griffin Titan
    Specter Wraith Serpent Raptor Mantis Scorpion Spider Lynx Puma Fox
    Otter Badger Mongoose Jackal Hyena Crow Owl Bat Dolphin Octopus
  )

  @doc """
  Generates a pseudonym from a pubkey.

  ## Examples

      iex> pseudo1 = Sentinel.Pseudonym.generate("03abc123...")
      iex> pseudo2 = Sentinel.Pseudonym.generate("03abc123...")
      iex> pseudo1 == pseudo2
      true
  """
  @spec generate(String.t()) :: String.t()
  def generate(pubkey) do
    hash = :crypto.hash(:sha256, pubkey)
    generate_from_bytes(hash)
  end

  @doc """
  Generates a pseudonym from a pubkey hash (already hashed).

  ## Examples

      iex> hash = Sentinel.Hashing.hash_pubkey("03abc123...")
      iex> pseudo = Sentinel.Pseudonym.generate_from_hash(hash)
      iex> is_binary(pseudo)
      true
  """
  @spec generate_from_hash(String.t()) :: String.t()
  def generate_from_hash(pubkey_hash) do
    hash =
      case Base.decode16(pubkey_hash, case: :mixed) do
        {:ok, decoded} when byte_size(decoded) >= 4 -> decoded
        _other -> :crypto.hash(:sha256, pubkey_hash)
      end

    generate_from_bytes(hash)
  end

  @doc "Returns the list of adjectives used for pseudonym generation."
  @spec adjectives() :: [String.t()]
  def adjectives, do: @adjectives

  @doc "Returns the list of animals used for pseudonym generation."
  @spec animals() :: [String.t()]
  def animals, do: @animals

  # --- Private ---

  defp generate_from_bytes(<<adj_idx::8, animal_idx::8, num::16, _rest::binary>>) do
    adjective = Enum.at(@adjectives, rem(adj_idx, length(@adjectives)))
    animal = Enum.at(@animals, rem(animal_idx, length(@animals)))
    number = num |> rem(10_000) |> Integer.to_string() |> String.pad_leading(4, "0")

    "#{adjective}#{animal}#{number}"
  end
end
