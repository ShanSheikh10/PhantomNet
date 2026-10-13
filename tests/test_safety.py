from phantomnet.core.safety import authorize_interaction


def test_allows_simulation_in_configured_lab():
    decision = authorize_interaction(
        lab_mode=True,
        target_is_configured=True,
        action="simulate",
    )
    assert decision.allowed is True


def test_denies_when_lab_mode_is_disabled():
    decision = authorize_interaction(
        lab_mode=False,
        target_is_configured=True,
        action="simulate",
    )
    assert decision.allowed is False


def test_denies_unconfigured_target():
    decision = authorize_interaction(
        lab_mode=True,
        target_is_configured=False,
        action="observe",
    )
    assert decision.allowed is False


def test_denies_unapproved_action():
    decision = authorize_interaction(
        lab_mode=True,
        target_is_configured=True,
        action="execute_command",
    )
    assert decision.allowed is False
