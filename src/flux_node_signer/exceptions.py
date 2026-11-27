"""Custom exceptions for flux-node-signer."""


class FluxDelegateStarterError(Exception):
    """Base exception for all flux-node-signer errors."""

    pass


class TransactionError(FluxDelegateStarterError):
    """Error during transaction building or serialization."""

    pass


class SignatureError(FluxDelegateStarterError):
    """Error during signature creation or verification."""

    pass


class RPCError(FluxDelegateStarterError):
    """Error from RPC call."""

    def __init__(self, rpc_error: dict):
        self.code = rpc_error.get("code", -1)
        self.message = rpc_error.get("message", "Unknown RPC error")
        super().__init__(f"RPC Error {self.code}: {self.message}")


class NotOffered(FluxDelegateStarterError):
    """The daemon or API reached has no such call."""

    def __init__(self, call: str):
        self.call = call
        super().__init__(f"the chain reached does not offer {call}")


class ConfigError(FluxDelegateStarterError):
    """Error in configuration."""

    pass


class ValidationError(FluxDelegateStarterError):
    """Error in data validation."""

    pass
