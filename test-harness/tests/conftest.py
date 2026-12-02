"""Shared fixtures: catalog binding, target selection, evidence and worst-case repetition.

    pytest                                              # simulator (default)
    pytest --target=services                            # real Rust services (F-5), see nexus_harness/services.py
    pytest --target=staging --site=config/staging.yaml  # real staging environment
"""
from __future__ import annotations

import pytest

from nexus_harness.config import catalog, targets
from nexus_harness.evidence import Evidence
from nexus_harness.target import Target


def pytest_addoption(parser: pytest.Parser) -> None:
    g = parser.getgroup("nexus")
    g.addoption("--target", choices=("sim", "services", "staging"), default="sim", help="system under test")
    g.addoption("--site", default="config/staging.yaml", help="staging site config (with --target=staging)")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "case(id): binds a test to a test-plan ID such as TC-4.1-01")
    for mode in ("auto", "hybrid", "manual"):
        config.addinivalue_line("markers", f"{mode}: test-plan mode {mode}")
    config.addinivalue_line("markers", "slow: long runs (72 h buffer, 8 h soak)")
    config.addinivalue_line("markers", "sim_only: needs simulator internals; skipped on real targets")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    cat = catalog()
    on_real_target = config.getoption("--target") != "sim"
    for item in items:
        if on_real_target and item.get_closest_marker("sim_only"):
            item.add_marker(pytest.mark.skip(reason="simulator-only check"))
        m = item.get_closest_marker("case")
        if m is None:
            continue
        test_id = m.args[0]
        if test_id not in cat:
            raise pytest.UsageError(f"{item.nodeid}: {test_id} is not in catalog/test_catalog.yaml")
        item.add_marker(getattr(pytest.mark, cat[test_id].mode))


@pytest.hookimpl(wrapper=True)
def pytest_runtest_call(item: pytest.Item):
    """A capability the target lacks is a skip with the capability named, not a failure."""
    try:
        return (yield)
    except NotImplementedError as exc:
        pytest.skip(f"{item.config.getoption('--target')} target cannot run this yet: {exc}")


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo):
    outcome = yield
    rep = outcome.get_result()
    if rep.when == "call" or (rep.when == "setup" and rep.outcome != "passed"):
        item._nexus_outcome = "xfailed" if hasattr(rep, "wasxfail") else rep.outcome


@pytest.fixture
def cfg() -> dict:
    return targets()


@pytest.fixture
def ev(request: pytest.FixtureRequest):
    """Evidence record for the test's plan ID; written to evidence/<run>/<id>.json afterwards."""
    m = request.node.get_closest_marker("case")
    if m is None:
        pytest.fail("tests using `ev` need @pytest.mark.case('TC-...')")
    record = Evidence(m.args[0], test_name=request.node.name)
    yield record
    record.write(getattr(request.node, "_nexus_outcome", "unknown"))


@pytest.fixture
def make_target(request: pytest.FixtureRequest):
    """Factory: make_target(seed) -> a fresh, warmed-up system under test.

    On the simulator each call is an independent run with its own seed. On staging the seed
    is ignored and each call connects to the same environment (reset between runs is the
    standard flow's step 5). On services each call starts fresh service processes, which
    are stopped when the test ends.
    """
    kind = request.config.getoption("--target")
    started: list[Target] = []

    def _make(seed: int = 0, tracks: int | None = None) -> Target:
        if kind == "staging":
            from nexus_harness.staging import StagingTarget
            t = StagingTarget.from_file(request.config.getoption("--site"))
            t.poll_events()
            return t
        if kind == "services":
            from nexus_harness.services import ServicesTarget
            # N-7: the 4.2 cases get the site's two edge hosts (primary and standby).
            m = request.node.get_closest_marker("case")
            case = m.args[0] if m else ""
            # CORE-3: the 4.3 cases get the two cores over the three-server state store.
            t = ServicesTarget(tracks=tracks, cluster=case.startswith("TC-4.2-"),
                               core_pair=case.startswith("TC-4.3-") or case in ("TC-G-07", "TC-G-08"))
            started.append(t)
            return t
        from nexus_harness.sim import SimTarget
        return SimTarget(seed=seed, tracks=tracks)

    yield _make
    for t in started:
        t.close()
