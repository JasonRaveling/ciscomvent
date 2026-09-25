# Copyright (C) 2026  Jason Raveling <ciscomvent@webunraveling.com>
# Part of ciscomvent. This program comes with ABSOLUTELY NO WARRANTY; it is
# free software under the GNU GPL v3 or later. See the LICENSE file at the
# root of this distribution, or <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: GPL-3.0-or-later
"""Putting a held claim's accepts back, and why that needs no approval.

Secure Client inserts its jumps above our accepts every time it re-establishes
the tunnel. On Wi-Fi that can be every few minutes, and the tunnel address
survives it, so it is not a new session: the claim is still installed, and only
its accepts have stopped deciding anything.
"""

from __future__ import annotations

import ipaddress
import logging

from ciscomvent.apply import FirewallState
from ciscomvent.config import Config
from ciscomvent.daemon import Daemon
from ciscomvent.discovery import DiscoveryResult
from ciscomvent.model import Scope, ScopeKind, Subnet, VpnState
from ciscomvent.reconcile import Claim

net = ipaddress.ip_network

BRIDGE = "br-0123456789ab"
SCOPE = Scope(
    name="docker:app",
    kind=ScopeKind.DOCKER,
    device=BRIDGE,
    subnets=(Subnet(network=net("172.18.0.0/16")),),
    enabled_by_default=True,
)
HELD = Claim(net("172.18.0.0/16"), BRIDGE)
VPN_UP = VpnState(
    devices=("cscotun0",),
    addresses=("192.168.224.199",),
    captured_prefixes=(net("172.18.0.0/16"),),
    has_default_route=True,
)
CISCO = ("ciscovpninitial", "ciscovpn", "ciscovpnfw", "ciscovpnfinal")


def _daemon(monkeypatch, firewall, held=(HELD,), vpn=VPN_UP):
    """A confirm-mode daemon holding no session grants, as after a restart.

    Returns it with the scope names it reasserted and pruned accepts for, so
    nothing here reaches the kernel.
    """
    import ciscomvent.daemon as dmn
    import ciscomvent.reconcile as rec

    config = Config()
    reasserted: list[str] = []
    pruned: list[str] = []

    def reassert(scope):
        reasserted.append(scope.name)
        return []

    def prune(name):
        pruned.append(name)
        return []

    monkeypatch.setattr(dmn, "load_config", lambda: config)
    monkeypatch.setattr(dmn, "vpn_state", lambda: vpn)
    monkeypatch.setattr(
        dmn, "discover_scopes", lambda _config: DiscoveryResult(scopes=(SCOPE,))
    )
    monkeypatch.setattr(dmn, "read_firewall_state", lambda: firewall)
    monkeypatch.setattr(dmn, "firewall_reassert_actions", reassert)
    monkeypatch.setattr(dmn, "firewall_removal_actions", prune)
    monkeypatch.setattr(dmn, "removal_actions", lambda *_args: [])
    monkeypatch.setattr(
        rec, "actual_claims", lambda: (set(held), {c.network for c in held})
    )
    monkeypatch.setattr(rec, "link_states", lambda: {BRIDGE: "UP"})
    monkeypatch.setattr(rec, "read_firewall_state", lambda: firewall)
    return Daemon(config=config, dry_run=True), reasserted, pruned


def test_buried_accepts_go_back_on_top_without_a_prompt(monkeypatch, caplog):
    """The case that broke: restarting the daemon forgot the session approval,
    and the next roam buried the accepts. Waiting on a prompt then would leave
    a working claim broken for no gain in safety."""
    buried = FirewallState(
        present=frozenset({"docker:app"}), buried={"docker:app": CISCO}
    )
    daemon, reasserted, _pruned = _daemon(monkeypatch, buried)

    with caplog.at_level(logging.INFO, logger="ciscomvent"):
        daemon.reconcile_once()

    assert reasserted == ["docker:app"]
    assert daemon.pending_approval == []
    logged = [r.getMessage() for r in caplog.records]
    assert any(
        "buried below ciscovpninitial, ciscovpn, ciscovpnfw, ciscovpnfinal" in line
        for line in logged
    )


def test_missing_accepts_are_restored_without_a_prompt(monkeypatch, caplog):
    daemon, reasserted, _pruned = _daemon(monkeypatch, FirewallState())

    with caplog.at_level(logging.INFO, logger="ciscomvent"):
        daemon.reconcile_once()

    assert reasserted == ["docker:app"]
    assert any("were missing" in r.getMessage() for r in caplog.records)


def test_a_new_claim_still_waits_for_approval(monkeypatch):
    """Repair must not become a way around the prompt. With nothing held the
    same scope is a claim, and confirm mode asks before making it."""
    daemon, reasserted, _pruned = _daemon(monkeypatch, FirewallState(), held=())
    daemon.reconcile_once()

    assert reasserted == []
    assert daemon.pending_approval == ["docker:app"]


def test_accepts_in_effect_are_left_alone(monkeypatch):
    healthy = FirewallState(
        present=frozenset({"docker:app"}), installed=frozenset({"docker:app"})
    )
    daemon, reasserted, _pruned = _daemon(monkeypatch, healthy)

    assert daemon.reconcile_once().is_noop
    assert reasserted == []


def test_buried_accepts_are_still_pruned_with_their_claim(monkeypatch):
    """Pruning goes by presence, not position. A buried accept is still ours,
    and would outlive its claim if only accepts in effect were cleaned up."""
    buried = FirewallState(
        present=frozenset({"docker:app"}), buried={"docker:app": CISCO}
    )
    daemon, reasserted, pruned = _daemon(monkeypatch, buried, vpn=VpnState())
    daemon.reconcile_once()

    assert pruned == ["docker:app"]
    assert reasserted == []
