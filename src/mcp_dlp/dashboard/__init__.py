"""Live Presentation Dashboard backend & single-page UI for the SEC-285 Capstone."""

from __future__ import annotations

from .server import DashboardController, create_dashboard_server

__all__ = ["DashboardController", "create_dashboard_server"]
