"""Fault-injection commands for the air-gapped staging environment.

These build the exact shell commands a tester runs by hand (manual and hybrid flows) and
that the staging adapter will run over SSH once staging exists. They never execute anything
themselves, so they are safe to call from tests and from the run-sheet generator.
"""
from __future__ import annotations

import shlex


# ----------------------------------------------------------------- backhaul (Section 4.1, gaps)
def netem_loss(iface: str, pct: float) -> str:
    """Packet loss on the backhaul interface (TC-4.1-02/03)."""
    if not 0 <= pct <= 100:
        raise ValueError("loss percentage must be 0-100")
    return f"tc qdisc replace dev {shlex.quote(iface)} root netem loss {pct:g}%"


def netem_delay(iface: str, ms: int, loss_pct: float = 0) -> str:
    """Added latency, optionally with loss (TC-G-09: 2 s latency at 0 % loss)."""
    cmd = f"tc qdisc replace dev {shlex.quote(iface)} root netem delay {int(ms)}ms"
    return cmd + (f" loss {loss_pct:g}%" if loss_pct else "")


def netem_clear(iface: str) -> str:
    return f"tc qdisc del dev {shlex.quote(iface)} root"


def link_down(iface: str) -> str:
    """Full WAN severance (TC-4.1-01)."""
    return f"ip link set dev {shlex.quote(iface)} down"


def link_up(iface: str) -> str:
    return f"ip link set dev {shlex.quote(iface)} up"


def flap_script(iface: str, period_s: int = 2, duration_s: int = 300) -> str:
    """Link up/down every `period_s` for `duration_s` (TC-4.1-10)."""
    q = shlex.quote(iface)
    cycles = duration_s // (2 * period_s)
    return (f"for i in $(seq {cycles}); do ip link set dev {q} down; sleep {period_s}; "
            f"ip link set dev {q} up; sleep {period_s}; done")


# ----------------------------------------------------------------- hardware (Section 4.2)
def bmc_power_off(bmc_host: str, user_env: str = "BMC_USER") -> str:
    """Hard power loss through IPMI (TC-4.2-04).

    The password is read by ipmitool from IPMI_PASSWORD (-E), never put on the command line.
    """
    return (f"ipmitool -I lanplus -H {shlex.quote(bmc_host)} -U \"${user_env}\" -E "
            f"chassis power off")


def bmc_power_status(bmc_host: str, user_env: str = "BMC_USER") -> str:
    return f"ipmitool -I lanplus -H {shlex.quote(bmc_host)} -U \"${user_env}\" -E chassis power status"


# ----------------------------------------------------------------- clocks (TC-G-03)
def stop_time_sync() -> str:
    return "systemctl stop ptp4l phc2sys chronyd"


def drift_clock(seconds: float) -> str:
    """Steps the wall clock by whole seconds, either way (negative steps it back)."""
    return f"date -s \"@$(( $(date +%s) + ({int(seconds)}) ))\""


# ----------------------------------------------------------------- storage (TC-G-12)
def fill_disk(path: str, size_gb: int) -> str:
    return f"fallocate -l {int(size_gb)}G {shlex.quote(path.rstrip('/') + '/nexus-fill.bin')}"
