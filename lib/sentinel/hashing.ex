defmodule Sentinel.Hashing do
  @moduledoc """
  Hashing utilities for identity.

  Provides functions for hashing public keys and generating
  random hex strings used in the authentication system.
  """

  @doc """
  Hashes a pubkey to a 32-char hex string.

  Uses SHA-256 truncated to 128 bits:
  - Strong collision resistance (~2^64 pubkeys before collision)
  - Compact storage
  - Privacy (can't reverse to pubkey)

  ## Examples

      iex> hash = Sentinel.Hashing.hash_pubkey("03abc123...")
      iex> String.length(hash)
      32
  """
  @spec hash_pubkey(String.t()) :: String.t()
  def hash_pubkey(pubkey) do
    pubkey
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode16(case: :lower)
    |> String.slice(0, 32)
  end

  @doc """
  Hashes arbitrary data to a full 64-char hex string (SHA-256).

  ## Examples

      iex> Sentinel.Hashing.sha256_hex("hello")
      "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
  """
  @spec sha256_hex(binary()) :: String.t()
  def sha256_hex(data) do
    :crypto.hash(:sha256, data)
    |> Base.encode16(case: :lower)
  end

  @doc """
  Generates a cryptographically secure random hex string.

  ## Parameters

  - `bytes` — number of random bytes (default: 32)

  ## Examples

      iex> hex = Sentinel.Hashing.random_hex(16)
      iex> String.length(hex)
      32
  """
  @spec random_hex(pos_integer()) :: String.t()
  def random_hex(bytes \\ 32) do
    :crypto.strong_rand_bytes(bytes)
    |> Base.encode16(case: :lower)
  end
end
