"""
Unit tests for salt.states.win_firewall
"""

import pytest

import salt.states.win_firewall as win_firewall
from salt.exceptions import CommandExecutionError
from tests.support.mock import MagicMock, patch


@pytest.fixture
def configure_loader_modules():
    return {win_firewall: {"__opts__": {"test": False}}}


# ---------------------------------------------------------------------------
# add_rule tests
# ---------------------------------------------------------------------------


def test_add_rule_command_execution_error_returns_false():
    """
    add_rule() returns result: False and empty changes when firewall.add_rule
    raises CommandExecutionError
    """
    mock_rule_exists = MagicMock(return_value=False)
    mock_add_rule = MagicMock(side_effect=CommandExecutionError("boom"))
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.rule_exists": mock_rule_exists,
            "firewall.add_rule": mock_add_rule,
        },
    ):
        result = win_firewall.add_rule("test_rule", 445)
        assert result["result"] is False
        assert result["changes"] == {}


def test_add_rule_success_returns_true_with_changes():
    """
    add_rule() returns result: True with populated changes when rule is
    successfully added
    """
    mock_rule_exists = MagicMock(return_value=False)
    mock_add_rule = MagicMock(return_value=True)
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.rule_exists": mock_rule_exists,
            "firewall.add_rule": mock_add_rule,
        },
    ):
        result = win_firewall.add_rule("test_rule", 445)
        assert result["result"] is True
        assert result["changes"] == {"new rule": "test_rule"}


def test_add_rule_already_exists_skips_and_returns_true():
    """
    add_rule() returns result: True with empty changes when rule already exists
    """
    mock_rule_exists = MagicMock(return_value=True)
    with patch.dict(
        win_firewall.__salt__,
        {"firewall.rule_exists": mock_rule_exists},
    ):
        result = win_firewall.add_rule("test_rule", 445)
        assert result["result"] is True
        assert result["changes"] == {}


# ---------------------------------------------------------------------------
# enabled tests
# ---------------------------------------------------------------------------


def test_enabled_command_execution_error_returns_false():
    """
    enabled() returns result: False when firewall.enable raises
    CommandExecutionError
    """
    mock_get_config = MagicMock(return_value={"Domain": False, "Private": False, "Public": False})
    mock_enable = MagicMock(side_effect=CommandExecutionError("boom"))
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.get_config": mock_get_config,
            "firewall.enable": mock_enable,
        },
    ):
        result = win_firewall.enabled("allprofiles")
        assert result["result"] is False


def test_enabled_success_returns_true():
    """
    enabled() returns result: True when firewall is successfully enabled
    """
    mock_get_config = MagicMock(return_value={"Domain": False, "Private": False, "Public": False})
    mock_enable = MagicMock(return_value=True)
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.get_config": mock_get_config,
            "firewall.enable": mock_enable,
        },
    ):
        result = win_firewall.enabled("allprofiles")
        assert result["result"] is True


# ---------------------------------------------------------------------------
# disabled tests
# ---------------------------------------------------------------------------


def test_disabled_command_execution_error_returns_false():
    """
    disabled() returns result: False when firewall.disable raises
    CommandExecutionError
    """
    mock_get_config = MagicMock(return_value={"Domain": True, "Private": True, "Public": True})
    mock_disable = MagicMock(side_effect=CommandExecutionError("boom"))
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.get_config": mock_get_config,
            "firewall.disable": mock_disable,
        },
    ):
        result = win_firewall.disabled("allprofiles")
        assert result["result"] is False


def test_disabled_success_returns_true():
    """
    disabled() returns result: True when firewall is successfully disabled
    """
    mock_get_config = MagicMock(return_value={"Domain": True, "Private": True, "Public": True})
    mock_disable = MagicMock(return_value=True)
    with patch.dict(
        win_firewall.__salt__,
        {
            "firewall.get_config": mock_get_config,
            "firewall.disable": mock_disable,
        },
    ):
        result = win_firewall.disabled("allprofiles")
        assert result["result"] is True
