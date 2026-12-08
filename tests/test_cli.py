import argparse
from bgpshield.cli import build_parser, main


def test_cli_version(capsys):
    code = main(["version"])
    assert code == 0
    out = capsys.readouterr().out
    assert "bgpshield" in out


def test_cli_incidents_list(capsys):
    code = main(["incidents", "--list"])
    assert code == 0
    out = capsys.readouterr().out
    assert "INC-2019-DQE" in out
    assert "INC-2018-MAINONE" in out


def test_cli_parser_subcommands():
    parser = build_parser()
    expected = {
        "version",
        "live",
        "ingest-rpki",
        "ingest-bgp",
        "ingest-meta",
        "validate",
        "detect",
        "adoption",
        "correctness",
        "counterfactual",
        "incidents",
        "regional",
        "longitudinal",
        "report",
        "export",
        "reproduce",
    }
    subparsers_action = next(
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    )
    assert set(subparsers_action.choices.keys()) == expected