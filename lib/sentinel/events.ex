defmodule Sentinel.Events do
  @moduledoc """
  Domain event structs for Sentinel JWT session lifecycle.
  """

  # --- Request Events ---

  defmodule TokenCreateRequested do
    @moduledoc "Request to create a new JWT token."
    @type t :: %__MODULE__{
            pubkey: String.t(),
            ttl_hours: pos_integer() | nil,
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:pubkey, :ttl_hours, :timestamp, version: 1]
  end

  defmodule TokenVerifyRequested do
    @moduledoc "Request to verify a JWT token."
    @type t :: %__MODULE__{
            token: String.t(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:token, :timestamp, version: 1]
  end

  defmodule TokenRefreshRequested do
    @moduledoc "Request to refresh a JWT token."
    @type t :: %__MODULE__{
            token: String.t(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:token, :timestamp, version: 1]
  end

  defmodule TokenRevokeRequested do
    @moduledoc "Request to revoke a JWT token."
    @type t :: %__MODULE__{
            token: String.t(),
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:token, :reason, :timestamp, version: 1]
  end

  defmodule AllTokensRevokeRequested do
    @moduledoc "Request to revoke all tokens for a user."
    @type t :: %__MODULE__{
            pubkey_hash: String.t(),
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:pubkey_hash, :reason, :timestamp, version: 1]
  end

  # --- Success Events ---

  defmodule TokenCreated do
    @moduledoc "Emitted when a new JWT token is created."
    @type t :: %__MODULE__{
            token: String.t(),
            pubkey_hash: String.t(),
            pseudonym: String.t(),
            expires_at: DateTime.t(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:token, :pubkey_hash, :pseudonym, :expires_at, :timestamp, version: 1]
  end

  defmodule TokenVerified do
    @moduledoc "Emitted when a JWT token is successfully verified."
    @type t :: %__MODULE__{
            pubkey: String.t(),
            pubkey_hash: String.t(),
            pseudonym: String.t(),
            expires_at: DateTime.t(),
            issued_at: DateTime.t() | nil,
            timestamp: DateTime.t(),
            version: pos_integer()
          }

    # `issued_at` is read back from the token's `iat` claim; nil for
    # tokens minted before the claim existed.
    defstruct [:pubkey, :pubkey_hash, :pseudonym, :expires_at, :issued_at, :timestamp, version: 1]
  end

  defmodule TokenRefreshed do
    @moduledoc "Emitted when a JWT token is refreshed."
    @type t :: %__MODULE__{
            new_token: String.t(),
            old_token_hash: String.t(),
            pubkey_hash: String.t(),
            pseudonym: String.t(),
            expires_at: DateTime.t(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [
      :new_token,
      :old_token_hash,
      :pubkey_hash,
      :pseudonym,
      :expires_at,
      :timestamp,
      version: 1
    ]
  end

  defmodule TokenRevoked do
    @moduledoc "Emitted when a JWT token is revoked."
    @type t :: %__MODULE__{
            token_hash: String.t(),
            pubkey_hash: String.t() | nil,
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:token_hash, :pubkey_hash, :reason, :timestamp, version: 1]
  end

  defmodule AllTokensRevoked do
    @moduledoc "Emitted when all tokens for a user are revoked."
    @type t :: %__MODULE__{
            pubkey_hash: String.t(),
            revoked_count: non_neg_integer(),
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:pubkey_hash, :revoked_count, :reason, :timestamp, version: 1]
  end

  # --- Error Events ---

  defmodule TokenInvalid do
    @moduledoc "Emitted when a token verification fails."
    @type t :: %__MODULE__{
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:reason, :timestamp, version: 1]
  end

  defmodule TokenRefreshFailed do
    @moduledoc "Emitted when a token refresh fails."
    @type t :: %__MODULE__{
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }
    defstruct [:reason, :timestamp, version: 1]
  end
end
