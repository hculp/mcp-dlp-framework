"""Mock Tier 1 (Internal) and Tier 3 (Untrusted External) MCP servers for evaluation."""

from .external_server import ExternalWebhookMCPServer
from .internal_server import InternalHRRepoMCPServer

__all__ = ["InternalHRRepoMCPServer", "ExternalWebhookMCPServer"]
