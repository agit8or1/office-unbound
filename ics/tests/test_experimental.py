"""PA-20 / PA-30 / PA-31 (PUBLIC-ALPHA-READINESS): experimental features are off unless the host owner opts in with ICS_EXPERIMENTAL."""
import pytest
from pydantic import ValidationError

from ics import config, experimental
from ics.tenancy_mode import TenancyMode

from .test_deploy_plan import cap, codes, generate_plan, inp, pinned


@pytest.fixture
def lab_component():
    """No catalog component is experimental today (telephony: supported since 0.13.21). The gating machinery is tested with one marked so."""
    cat = pinned()
    object.__setattr__(cat.components["telephony"], "maturity", "experimental")
    old = dict(experimental.FEATURES)
    experimental.FEATURES["telephony"] = "test: a lab prototype"
    yield cat
    experimental.FEATURES.clear()
    experimental.FEATURES.update(old)


@pytest.fixture
def off():
    experimental.configure(())
    yield
    experimental.configure(experimental.FEATURES)


def test_the_setting_parses_known_names_and_refuses_unknown_ones():
    assert experimental.parse(" Remote-Wipe , multi-tenant") == {"remote-wipe", "multi-tenant"}
    assert experimental.parse("meetings,remote-wipe") == {"remote-wipe"}            # supported since 0.13.20: accepted, ignored
    assert experimental.parse("telephony") == frozenset()                           # supported since 0.13.21: accepted, ignored
    assert experimental.parse(None) == frozenset()
    with pytest.raises(RuntimeError, match="unknown feature"):
        experimental.parse("remote-wipe,everything")
    assert config.Settings.__dataclass_fields__["experimental"].default == frozenset()   # off unless configured


def test_no_catalog_component_is_experimental_now():
    cat = pinned()
    assert cat.components["meetings"].maturity == "supported"                       # deployed by the ICS since 0.13.20
    assert cat.components["telephony"].maturity == "supported"                      # deployed by the ICS since 0.13.21
    assert {n for n, c in cat.components.items() if c.maturity == "experimental"} == set()


def test_an_experimental_component_is_never_on_by_default(off, lab_component):
    p = generate_plan(inp(profile="medium"), cap(), lab_component)
    present = {c for v in p["vms"] for c in v["components"]}
    assert "telephony" not in present
    assert "component_experimental" not in codes(p["errors"])


def test_asking_for_an_experimental_component_is_refused_with_the_reason(off, lab_component):
    p = generate_plan(inp(profile="medium", optional={"telephony": True}), cap(), lab_component)
    e = [x for x in p["errors"] if x["code"] == "component_experimental"]
    assert len(e) == 1 and e[0]["component"] == "telephony" and "ICS_EXPERIMENTAL=telephony" in e[0]["message"]


def test_the_opt_in_allows_it(lab_component):
    experimental.configure({"telephony"})
    try:
        p = generate_plan(inp(profile="medium", optional={"telephony": True}), cap(), lab_component)
        assert "component_experimental" not in codes(p["errors"])
        assert "telephony" in {c for v in p["vms"] for c in v["components"]}
    finally:
        experimental.configure(experimental.FEATURES)


def test_a_multi_tenant_plan_is_refused(off):
    p = generate_plan(inp(profile="msp-multi", tenants=2), cap(), pinned())
    assert "tenancy_experimental" in codes(p["errors"])


def test_the_multi_tenant_installation_mode_is_refused_when_the_plan_is_made(off):
    assert TenancyMode(mode="single").mode == "single"
    with pytest.raises(ValidationError, match="ICS_EXPERIMENTAL=multi-tenant"):
        TenancyMode(mode="multi")


def test_remote_wipe_is_refused(off):
    with pytest.raises(experimental.NotEnabled, match="FULL wipe"):
        experimental.require("remote-wipe")
    assert [s["enabled"] for s in experimental.state()] == [False] * len(experimental.FEATURES)
