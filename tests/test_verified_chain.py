"""Mock-only transport orchestration tests."""
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from nettwin.collect.nested.verified_chain import (
    VerifiedChainError,
    VerifiedHop,
    open_verified_chain,
)

SEED = VerifiedHop("192.0.2.1", "lab", "synthetic-secret")
CHILD = VerifiedHop("192.0.2.2", "lab2", "other-secret")
THIRD = VerifiedHop("192.0.2.3", "lab3", "third-secret")
SCOPE = ("192.0.2.0/24",)


@pytest.fixture
def ssh(monkeypatch):
    clients = [Mock() for _ in range(3)]
    channels = [Mock() for _ in range(2)]
    for index, client in enumerate(clients):
        transport = client.get_transport.return_value
        transport.is_active.return_value = True
        transport.is_authenticated.return_value = True
        if index < len(channels):
            transport.open_channel.return_value = channels[index]
    policy = Mock()
    factory = Mock(side_effect=clients)
    monkeypatch.setitem(
        sys.modules, "paramiko", SimpleNamespace(SSHClient=factory, RejectPolicy=policy),
    )
    return clients, channels, factory, policy


def test_independent_clients_and_exact_forwarding(ssh):
    clients, channels, factory, policy = ssh
    with open_verified_chain((SEED, CHILD, THIRD), allowed_cidrs=SCOPE) as final:
        assert final is clients[2]
        assert factory.call_count == 3
        assert policy.call_count == 3
        for index, (hop, client) in enumerate(zip((SEED, CHILD, THIRD), clients, strict=True)):
            client.load_system_host_keys.assert_called_once()
            client.set_missing_host_key_policy.assert_called_once_with(policy.return_value)
            kwargs = client.connect.call_args.kwargs
            assert kwargs["hostname"] == hop.host
            assert kwargs["username"] == hop.username
            assert kwargs["password"] == hop.password
            assert kwargs["sock"] is (None if index == 0 else channels[index - 1])
            assert kwargs["allow_agent"] is False
            assert kwargs["look_for_keys"] is False
            client.close.assert_not_called()
        for index, hop in enumerate((CHILD, THIRD)):
            clients[index].get_transport.return_value.open_channel.assert_called_once_with(
                "direct-tcpip", (hop.host, 22), ("127.0.0.1", 0), timeout=15.0,
            )
    for resource in (*clients, *channels):
        resource.close.assert_called_once()


@pytest.mark.parametrize(
    ("hops", "scope"),
    [
        ((), SCOPE),
        ((SEED, SEED), SCOPE),
        ((SEED, VerifiedHop("198.51.100.1", "lab", "secret")), SCOPE),
        ((SEED, VerifiedHop("router.example", "lab", "secret")), SCOPE),
        ((SEED,), ()),
        ((SEED,), ("0.0.0.0/0",)),
        ((SEED,), ("not-a-network",)),
        (tuple(VerifiedHop(f"192.0.2.{i}", "lab", "secret") for i in range(1, 10)), SCOPE),
    ],
)
def test_invalid_chain_rejected_before_io(ssh, hops, scope):
    _, _, factory, _ = ssh
    with pytest.raises(VerifiedChainError, match="unauthorized"):
        with open_verified_chain(hops, allowed_cidrs=scope):
            pytest.fail("invalid chain opened")
    factory.assert_not_called()


def test_child_failure_stops_and_cleans_up(ssh):
    clients, channels, factory, _ = ssh
    clients[1].connect.side_effect = RuntimeError("other-secret")
    with pytest.raises(VerifiedChainError, match="hop 2 failed") as exc:
        with open_verified_chain((SEED, CHILD, THIRD), allowed_cidrs=SCOPE):
            pytest.fail("unverified client yielded")
    assert "other-secret" not in str(exc.value)
    assert factory.call_count == 2
    clients[0].close.assert_called_once()
    clients[1].close.assert_called_once()
    channels[0].close.assert_called_once()
    clients[2].connect.assert_not_called()


def test_forwarding_denial_does_not_fall_back_to_cli(ssh):
    clients, _, factory, _ = ssh
    clients[0].get_transport.return_value.open_channel.side_effect = RuntimeError("denied")
    with pytest.raises(VerifiedChainError, match="hop 2 failed"):
        with open_verified_chain((SEED, CHILD), allowed_cidrs=SCOPE):
            pytest.fail("unsupported forwarding succeeded")
    assert factory.call_count == 1
    clients[0].invoke_shell.assert_not_called()
    clients[0].close.assert_called_once()


def test_unauthenticated_parent_never_forwards(ssh):
    clients, _, factory, _ = ssh
    clients[0].get_transport.return_value.is_authenticated.return_value = False
    with pytest.raises(VerifiedChainError, match="hop 1 failed"):
        with open_verified_chain((SEED, CHILD), allowed_cidrs=SCOPE):
            pytest.fail("unauthenticated client yielded")
    assert factory.call_count == 1
    clients[0].get_transport.return_value.open_channel.assert_not_called()
    clients[0].close.assert_called_once()


def test_consumer_error_propagates_with_cleanup(ssh):
    clients, channels, _, _ = ssh
    with pytest.raises(RuntimeError, match="consumer"):
        with open_verified_chain((SEED, CHILD), allowed_cidrs=SCOPE):
            raise RuntimeError("consumer")
    for resource in (clients[0], clients[1], channels[0]):
        resource.close.assert_called_once()


def test_credentials_not_in_repr():
    assert "synthetic-secret" not in repr(SEED)
    assert "lab" not in repr(SEED)
