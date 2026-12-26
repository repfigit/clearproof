"""Pilot sanctions tree builder: feed address-list reuse, raw-address rules and audit re-verification.

No network: feed fetchers are replaced with synthetic results.
"""

import json
import runpy
import sys

import pytest

from scripts import build_pilot_sanctions_tree as builder
from scripts import build_sanctions_tree as feeds
from src.registry.pilot_sanctions import PilotSanctionsTree

A, B, C = "0x" + "ab" * 20, "0x" + "12" * 20, "0x" + "03" * 20


def address_list(path, addresses, **manifest):
    path.write_text(
        json.dumps(
            {
                "schema_version": feeds.ARTIFACT_SCHEMA,
                "address_list_digest": "synthetic-digest",
                "sorted_addresses": addresses,
                "source_manifest": {
                    "build_script_version": feeds.BUILD_SCRIPT_VERSION,
                    "fetch_timestamp": "synthetic-time",
                    "sources": {"synthetic": {"addresses_found": len(addresses)}},
                    "normalization_spec": {"ens_resolution": "never"},
                    **manifest,
                },
            }
        )
    )
    return path


def test_canonical_addresses_reuse_feed_normalization_and_dedupe():
    raw = ["  0xABABABABABABABABABABABABABABABABABABABAB ", A, "121212121212121212121212121212121212121" + "2", C]
    assert builder.canonical_addresses(raw) == sorted([A, B, C])


@pytest.mark.parametrize("raw", [None, [1], ["vitalik.eth"], ["0x" + "00" * 20], [""]])
def test_canonical_addresses_reject_names_zero_and_non_strings(raw):
    with pytest.raises(ValueError):
        builder.canonical_addresses(raw)


async def test_build_from_address_list_then_verify(tmp_path, capsys):
    source = address_list(tmp_path / "feeds.json", [A, B, C])
    output = tmp_path / "out" / "pilot.json"
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 0
    artifact = json.loads(output.read_text())
    tree = PilotSanctionsTree([A, B, C])
    assert artifact["root"] == tree.root and artifact["sorted_addresses"] == sorted([A, B, C])
    assert artifact["proof_profile"] == "pilot-transfer-v3" and artifact["ens_resolution"] == "never"
    assert artifact["input"]["kind"] == "sanctions-address-list"
    assert artifact["input"]["address_list_digest"] == "synthetic-digest"
    assert artifact["build"]["script_version"] == builder.BUILD_SCRIPT_VERSION
    assert "Next: publish" in capsys.readouterr().out
    assert await builder.main(["--verify", "--output", str(output)]) == 0
    assert "OK: 3 addresses" in capsys.readouterr().out


@pytest.mark.parametrize(
    "tamper",
    [
        lambda a: a.update(sorted_addresses=list(reversed(a["sorted_addresses"]))),
        lambda a: a.update(root="1"),
        lambda a: a.update(sorted_addresses=a["sorted_addresses"][1:]),
    ],
)
async def test_verify_rejects_unsorted_or_altered_publication(tmp_path, capsys, tamper):
    source = address_list(tmp_path / "feeds.json", [A, B, C])
    output = tmp_path / "pilot.json"
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 0
    artifact = json.loads(output.read_text())
    tamper(artifact)
    output.write_text(json.dumps(artifact))
    assert await builder.main(["--verify", "--output", str(output)]) == 1
    assert "FAIL:" in capsys.readouterr().err


async def test_verify_reports_missing_artifact(tmp_path, capsys):
    assert await builder.main(["--verify", "--output", str(tmp_path / "missing.json")]) == 1
    assert "FAIL:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "content,message",
    [
        ({"root": "1"}, "sorted_addresses"),
        ([], "sorted_addresses"),
        (
            {"sorted_addresses": [A], "source_manifest": {"normalization_spec": {"ens_resolution": "allowed"}}},
            "raw addresses only",
        ),
    ],
)
def test_address_list_must_list_raw_addresses(tmp_path, content, message):
    path = tmp_path / "feeds.json"
    path.write_text(json.dumps(content))
    with pytest.raises(ValueError, match=message):
        builder.load_address_list(str(path))


def test_address_list_without_manifest_is_accepted(tmp_path):
    path = tmp_path / "feeds.json"
    path.write_text(json.dumps({"sorted_addresses": [A]}))
    addresses, provenance = builder.load_address_list(str(path))
    assert addresses == [A] and provenance["sources"] is None


async def test_fetch_reuses_feed_fetchers_without_network(tmp_path, monkeypatch):
    calls = []

    def fake(name, found):
        async def fetch(client):
            calls.append(name)
            return found, {"fetched": True, "addresses_found": len(found)}

        return fetch

    monkeypatch.setattr(feeds, "fetch_ofac_sdn_xml", fake("sdn", [A]))
    monkeypatch.setattr(feeds, "fetch_ofac_consolidated_xml", fake("xml", [B.upper().replace("0X", "0x")]))
    monkeypatch.setattr(feeds, "fetch_eu_sanctions_xml", fake("eu", [C, A]))
    output = tmp_path / "pilot.json"
    assert await builder.main(["--fetch", "--output", str(output)]) == 0
    artifact = json.loads(output.read_text())
    assert calls == ["sdn", "xml", "eu"]
    assert artifact["sorted_addresses"] == sorted([A, B, C])
    assert artifact["input"]["kind"] == "live-feeds"
    assert set(artifact["input"]["sources"]) == {
        "ofac_sdn_xml",
        "ofac_consolidated_xml",
        "eu_sanctions_xml",
    }


async def test_offline_fetch_uses_only_synthetic_addresses(tmp_path, monkeypatch):
    async def forbidden(client):
        raise AssertionError("offline mode must not fetch")

    monkeypatch.setattr(feeds, "fetch_ofac_sdn_xml", forbidden)
    output = tmp_path / "pilot.json"
    assert await builder.main(["--fetch", "--offline", "--output", str(output)]) == 0
    artifact = json.loads(output.read_text())
    assert artifact["input"]["kind"] == "offline"
    assert artifact["sorted_addresses"] == sorted(feeds.OFFLINE_SYNTHETIC_ADDRESSES)
    assert set(artifact["input"]["sources"]) == {"offline_synthetic"}


async def test_empty_address_list_is_refused(tmp_path, capsys):
    source = address_list(tmp_path / "feeds.json", [])
    output = tmp_path / "pilot.json"
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 1
    assert not output.exists()
    assert "empty" in capsys.readouterr().err


async def test_offline_requires_fetch(capsys):
    with pytest.raises(SystemExit):
        await builder.main(["--offline"])
    assert "--offline requires --fetch" in capsys.readouterr().err


def test_cli_entry_verifies_isolated_artifact(tmp_path, monkeypatch):
    output = tmp_path / "pilot.json"
    output.write_text(json.dumps(PilotSanctionsTree([A]).artifact()))
    monkeypatch.setattr(sys, "argv", [builder.__file__, "--verify", "--output", str(output)])
    with pytest.raises(SystemExit) as exit_info:
        runpy.run_path(builder.__file__, run_name="__main__")
    assert exit_info.value.code == 0


@pytest.mark.parametrize(
    "token",
    [
        "0x7F19720A857F834696350e8484600F000000000",  # 39 hex digits (the old Garantex typo)
        "0x" + "ab" * 20 + "c",  # 41 hex digits
        "0x" + "ab" * 21,  # 42 hex digits
        "0x" + "zz" * 20,
        "",
    ],
)
def test_normalize_address_rejects_instead_of_padding_or_truncating(token):
    with pytest.raises(ValueError):
        feeds.normalize_address(token)
    assert feeds._looks_like_eth_address(token) is False


def test_offline_addresses_are_well_formed_and_absent_from_the_committed_list():
    with open(feeds.OUTPUT_PATH) as handle:
        committed = set(json.load(handle)["sorted_addresses"])
    for address in feeds.OFFLINE_SYNTHETIC_ADDRESSES:
        assert feeds.normalize_address(address) == address
        assert address not in committed


async def test_fetch_aborts_without_writing_when_a_feed_fails(tmp_path, monkeypatch, capsys):
    async def ok(client):
        return [B], {"fetched": True, "error": None}

    async def broken(client):
        return [], {"fetched": False, "error": "timeout"}

    monkeypatch.setattr(feeds, "fetch_ofac_sdn_xml", ok)
    monkeypatch.setattr(feeds, "fetch_ofac_consolidated_xml", broken)
    monkeypatch.setattr(feeds, "fetch_eu_sanctions_xml", ok)
    output = tmp_path / "pilot.json"
    assert await builder.main(["--fetch", "--output", str(output)]) == 1
    assert not output.exists()
    assert "ofac_consolidated_xml" in capsys.readouterr().err


async def test_address_list_input_with_failed_source_is_refused(tmp_path, capsys):
    source = address_list(
        tmp_path / "feeds.json", [A, B], sources={"eu_sanctions_xml": {"fetched": True, "error": "bad gateway"}}
    )
    output = tmp_path / "pilot.json"
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 1
    assert not output.exists()
    assert "eu_sanctions_xml" in capsys.readouterr().err


async def test_large_drop_is_refused_unless_explicitly_allowed(tmp_path, capsys):
    many = ["0x" + f"{i:040x}" for i in range(1, 11)]
    output = tmp_path / "pilot.json"
    assert (
        await builder.main(["--input", str(address_list(tmp_path / "full.json", many)), "--output", str(output)]) == 0
    )
    before = output.read_text()
    capsys.readouterr()

    shrunk = address_list(tmp_path / "shrunk.json", many[:4])
    assert await builder.main(["--input", str(shrunk), "--output", str(output)]) == 1
    captured = capsys.readouterr()
    assert "dropped more than 50%" in captured.err
    assert "removed 6" in captured.out
    assert output.read_text() == before

    assert await builder.main(["--input", str(shrunk), "--output", str(output), "--allow-large-drop"]) == 0
    assert json.loads(output.read_text())["address_count"] == 4


@pytest.mark.parametrize(
    "sources,failed",
    [
        ("not-a-dict", ["<malformed sources>"]),
        ({"a": "not-a-dict", "b": {"fetched": True}}, ["a"]),
        ({"b": {"error": "boom"}, "a": {"fetched": False}, "c": {}}, ["a", "b"]),
        ({"mode": "offline"}, []),
        ({"mode": "offline", "ofac_sdn_xml": {"fetched": False}}, ["mode", "ofac_sdn_xml"]),
        (None, []),
    ],
)
def test_failed_sources_flags_malformed_or_failed_metadata(sources, failed):
    assert builder.failed_sources({"sources": sources}) == failed


async def test_offline_address_list_builds_pilot_tree(tmp_path):
    source = address_list(tmp_path / "offline.json", [A, B], sources={"mode": "offline"})
    output = tmp_path / "pilot.json"
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 0
    artifact = json.loads(output.read_text())
    assert artifact["sorted_addresses"] == sorted([A, B])
    assert artifact["input"]["sources"] == {"mode": "offline"}


@pytest.mark.parametrize("previous", ["[]", '{"sorted_addresses": "x"}', "not json"])
async def test_unreadable_previous_artifact_stops_without_writing(tmp_path, capsys, previous):
    source = address_list(tmp_path / "feed.json", [A, B])
    output = tmp_path / "pilot.json"
    output.write_text(previous)
    assert await builder.main(["--input", str(source), "--output", str(output)]) == 1
    assert "FAIL:" in capsys.readouterr().err
    assert output.read_text() == previous
