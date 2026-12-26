"""Synthetic source parsing over HTTPX's in-process transport; no live requests."""

import hashlib
import json
import runpy
import sys
from pathlib import Path

import httpx
import pytest

from scripts import build_sanctions_tree as builder

ADDRESS = "0x" + "12" * 20
OTHER = "0x" + "34" * 20
SEED = "0x" + "56" * 20
OTHER_SEED = "0x" + "78" * 20
FETCHERS = [
    (builder.fetch_ofac_sdn_xml, builder.OFAC_SDN_XML_URL),
    (builder.fetch_ofac_consolidated_xml, builder.OFAC_CONS_ADVANCED_XML_URL),
    (builder.fetch_eu_sanctions_xml, builder.EU_SANCTIONS_URL),
]


@pytest.fixture(autouse=True)
def isolate_eu_feed(monkeypatch):
    monkeypatch.delenv("EU_SANCTIONS_URL", raising=False)


@pytest.mark.parametrize("namespace", ["", ' xmlns="urn:synthetic-sanctions"'])
async def test_ofac_xml_extracts_crypto_features_ids_and_raw_text(namespace):
    payload = (
        f"<sdnList{namespace}><sdnEntry><uid>1001</uid><sdnType>Individual</sdnType>"
        f"<feature>Digital currency address <value>{ADDRESS}</value></feature>"
        f"<id>ordinary label</id><id>ETH {OTHER}</id><feature/>"
        f"<notes>{ADDRESS}</notes><!-- {OTHER} --></sdnEntry></sdnList>"
    ).encode()
    calls = []

    def serve(request):
        calls.append(request)
        return httpx.Response(200, content=payload, headers={"Last-Modified": "synthetic-timestamp"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        addresses, metadata = await builder.fetch_ofac_sdn_xml(client)
    assert set(addresses) == {ADDRESS, OTHER}
    assert metadata["addresses_found"] == 2
    assert metadata["sha256"] == hashlib.sha256(payload).hexdigest()
    assert metadata["last_modified"] == "synthetic-timestamp"
    assert metadata["content_length"] == len(payload)
    assert metadata["fetched"] is True and metadata["error"] is None
    assert [str(request.url) for request in calls] == [builder.OFAC_SDN_XML_URL]


@pytest.mark.parametrize(
    "fetcher,url,payload",
    [
        (
            builder.fetch_ofac_consolidated_xml,
            builder.OFAC_CONS_ADVANCED_XML_URL,
            (
                f'<Sanctions xmlns="urn:synthetic-sanctions"><DistinctParties>'
                f'<DistinctParty FixedRef="2001"><Profile ID="2001"/>'
                f"<feature>Digital Currency Address - ETH <value>{ADDRESS}</value></feature>"
                f"<id>ordinary label</id><id>ETH {OTHER}</id><feature/><!-- {ADDRESS} -->"
                f"</DistinctParty></DistinctParties></Sanctions>"
            ),
        ),
        (
            builder.fetch_eu_sanctions_xml,
            builder.EU_SANCTIONS_URL,
            (
                f'<export><sanctionEntity logicalId="3001"><nameAlias wholeName="Synthetic"/>'
                f' "{ADDRESS}" <entry> {OTHER} </entry> {ADDRESS} ignored </sanctionEntity></export>'
            ),
        ),
    ],
)
async def test_csv_and_eu_sources_extract_addresses_and_record_raw_digest(fetcher, url, payload):
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text=payload))
    ) as client:
        addresses, metadata = await fetcher(client)
    assert set(addresses) == {ADDRESS, OTHER}
    assert metadata == {
        "source": url,
        "fetched": True,
        "error": None,
        "status_code": 200,
        "content_length": len(payload.encode()),
        "sha256": hashlib.sha256(payload.encode()).hexdigest(),
        "last_modified": "unknown",
        "addresses_found": 2,
    }


@pytest.mark.parametrize("fetcher,url", FETCHERS)
@pytest.mark.parametrize("failure", ["http", "timeout"])
async def test_source_failures_return_explicit_metadata_without_addresses(fetcher, url, failure):
    def serve(request):
        if failure == "timeout":
            raise httpx.ReadTimeout("synthetic read timeout", request=request)
        return httpx.Response(503, text="synthetic outage")

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        addresses, metadata = await fetcher(client)
    assert addresses == []
    assert metadata["source"] == url
    assert metadata["fetched"] is False
    assert metadata["error"]
    assert "sha256" not in metadata
    assert "addresses_found" not in metadata


async def test_malformed_ofac_xml_keeps_raw_digest_but_reports_parse_failure():
    payload = b"<unfinished"
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, content=payload))
    ) as client:
        addresses, metadata = await builder.fetch_ofac_sdn_xml(client)
    assert addresses == []
    assert metadata["fetched"] is False
    assert metadata["sha256"] == hashlib.sha256(payload).hexdigest()
    assert metadata["error"]
    assert "addresses_found" not in metadata


@pytest.mark.parametrize("value", ["synthetic.eth", "12" * 20, "0x" + "1" * 37, "0x" + "1" * 43, "0x" + "g" * 40])
def test_address_detection_rejects_names_and_malformed_tokens(value):
    assert not builder._looks_like_eth_address(value)


def test_address_tokenizer_handles_punctuation_and_case_without_name_resolution():
    upper = OTHER.upper()
    assert builder._extract_eth_addresses_from_text(f'[{ADDRESS}], "{upper}"; synthetic.eth') == [ADDRESS, upper]


@pytest.fixture
def outputs(tmp_path, monkeypatch):
    artifacts = tmp_path / "synthetic-artifacts"
    listing = artifacts / "sanctions_tree.json"
    monkeypatch.setattr(builder, "ARTIFACTS_DIR", str(artifacts))
    monkeypatch.setattr(builder, "OUTPUT_PATH", str(listing))
    monkeypatch.setattr(builder, "OFFLINE_SYNTHETIC_ADDRESSES", [SEED, SEED.upper(), OTHER_SEED])
    return listing


@pytest.mark.parametrize("offline", [False, True])
async def test_build_outputs_retain_provenance_and_verify_without_rewriting(outputs, monkeypatch, offline):
    listing = outputs
    requests = []

    def serve(request):
        requests.append(str(request.url))
        url = str(request.url)
        if url == builder.OFAC_SDN_XML_URL:
            return httpx.Response(
                200,
                text=f"<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType> {ADDRESS} </sdnEntry></sdnList>",
            )
        if url == builder.OFAC_CONS_ADVANCED_XML_URL:
            return httpx.Response(
                200,
                text=(
                    f'<Sanctions><DistinctParties><DistinctParty FixedRef="2"><Profile ID="2"/> '
                    f"{ADDRESS.upper()} {OTHER} </DistinctParty></DistinctParties></Sanctions>"
                ),
            )
        return httpx.Response(
            200,
            text=(
                f'<export><sanctionEntity logicalId="3"><subjectType code="enterprise"/> '
                f"{ADDRESS} </sanctionEntity></export>"
            ),
        )

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        builder.httpx,
        "AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(serve), **kwargs),
    )
    await builder.main(offline=offline)
    data = json.loads(listing.read_text())
    assert data["schema_version"] == builder.ARTIFACT_SCHEMA
    # Duplicate normalized inputs collapse; the list is lexicographic. Seeds never enter a live
    # build, so an address that every feed has delisted cannot stay on the list.
    expected = [SEED, OTHER_SEED] if offline else [ADDRESS, OTHER]
    assert data["sorted_addresses"] == expected and data["address_count"] == len(expected)
    assert data["address_list_digest"] == hashlib.sha256("\n".join(expected).encode()).hexdigest()
    assert "root" not in data and "depth" not in data
    manifest = data["source_manifest"]
    assert manifest["total_unique_addresses"] == len(expected)
    assert ("offline_synthetic" in manifest["address_counts_per_source"]) is offline
    assert manifest["normalization_spec"]["ens_resolution"] == "never"
    assert manifest["build_script_hash"] == hashlib.sha256(Path(builder.__file__).read_bytes()).hexdigest()
    if offline:
        assert requests == []
        assert manifest["sources"] == {"mode": "offline"}
    else:
        assert requests == [builder.OFAC_SDN_XML_URL, builder.OFAC_CONS_ADVANCED_XML_URL, builder.EU_PUBLIC_DOWNLOAD]
        assert manifest["sources"]["eu_sanctions_xml"]["source"] == builder.EU_SANCTIONS_URL
        assert "?token=" not in listing.read_text()
        assert all(source["fetched"] and source["error"] is None for source in manifest["sources"].values())
    before = listing.read_bytes()
    assert builder.verify_list() is True
    with pytest.raises(SystemExit) as result:
        await builder.main(verify=True)
    assert result.value.code == 0
    assert listing.read_bytes() == before


async def test_live_build_fails_when_only_the_sdn_feed_has_no_addresses(outputs, monkeypatch, capsys):
    """Another feed's addresses must not hide an SDN format change that drops every OFAC wallet."""

    async def other_feed(client):
        return [OTHER], {"fetched": True, "error": None}

    payload = "<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType></sdnEntry></sdnList>"
    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        builder.httpx,
        "AsyncClient",
        lambda **kwargs: client_type(
            transport=httpx.MockTransport(lambda request: httpx.Response(200, text=payload)), **kwargs
        ),
    )
    monkeypatch.setattr(builder, "fetch_ofac_consolidated_xml", other_feed)
    monkeypatch.setattr(builder, "fetch_eu_sanctions_xml", other_feed)
    with pytest.raises(SystemExit) as result:
        await builder.main()
    assert result.value.code == 1
    assert not outputs.exists()
    assert "ofac_sdn_xml" in capsys.readouterr().err


@pytest.mark.parametrize(
    "tamper",
    [
        lambda d: d.update(sorted_addresses=list(reversed(d["sorted_addresses"]))),
        lambda d: d.update(address_count=99),
        lambda d: d.update(address_list_digest="0"),
        lambda d: d.update(schema_version="other"),
        lambda d: d.update(sorted_addresses="not-a-list"),
        lambda d: d.update(sorted_addresses=["synthetic.eth"]),
        lambda d: d.pop("sorted_addresses"),
    ],
)
async def test_missing_and_altered_lists_fail_verification_without_writes(outputs, tamper):
    listing = outputs
    assert builder.verify_list() is False
    with pytest.raises(SystemExit) as result:
        await builder.main(verify=True)
    assert result.value.code == 1
    assert not listing.exists()
    await builder.main(offline=True)
    data = json.loads(listing.read_text())
    tamper(data)
    listing.write_text(json.dumps(data))
    before = listing.read_bytes()
    assert builder.verify_list() is False
    assert listing.read_bytes() == before


def test_cli_verify_entry_uses_isolated_existing_list(tmp_path, monkeypatch):
    root = tmp_path / "isolated"
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    script = scripts / "build_sanctions_tree.py"
    script.symlink_to(Path(builder.__file__).resolve())
    artifacts = root / "artifacts"
    artifacts.mkdir()
    listing = artifacts / "sanctions_tree.json"
    listing.write_text(
        json.dumps(
            {
                "schema_version": builder.ARTIFACT_SCHEMA,
                "sorted_addresses": [ADDRESS],
                "address_count": 1,
                "address_list_digest": builder.address_list_digest([ADDRESS]),
            }
        )
    )
    before = listing.read_bytes()
    monkeypatch.setattr(sys, "argv", [str(script), "--verify"])
    with pytest.raises(SystemExit) as result:
        runpy.run_path(str(script), run_name="__main__")
    assert result.value.code == 0
    assert listing.read_bytes() == before


def test_committed_address_list_is_canonical():
    assert builder.verify_list(builder.OUTPUT_PATH) is True


async def test_live_feed_failure_aborts_without_overwriting_existing_list(outputs, monkeypatch, capsys):
    listing = outputs
    monkeypatch.setenv("EU_SANCTIONS_URL", "")
    await builder.main(offline=True)
    before = listing.read_bytes()

    def serve(request):
        url = str(request.url)
        if url == builder.EU_PUBLIC_DOWNLOAD:
            return httpx.Response(503, text="outage")
        if url == builder.OFAC_SDN_XML_URL:
            return httpx.Response(
                200,
                text=f"<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType> {ADDRESS} </sdnEntry></sdnList>",
            )
        return httpx.Response(
            200,
            text=(
                f'<Sanctions><DistinctParties><DistinctParty FixedRef="2"><Profile ID="2"/> '
                f"{ADDRESS} </DistinctParty></DistinctParties></Sanctions>"
            ),
        )

    client_type = httpx.AsyncClient
    monkeypatch.setattr(
        builder.httpx,
        "AsyncClient",
        lambda **kwargs: client_type(transport=httpx.MockTransport(serve), **kwargs),
    )
    with pytest.raises(SystemExit) as result:
        await builder.main(offline=False)
    assert result.value.code == 1
    assert "eu_sanctions_xml" in capsys.readouterr().err
    assert listing.read_bytes() == before


def test_atomic_write_json_cleans_up_temp_file_on_failure(tmp_path, monkeypatch):
    work_dir = tmp_path / "atomic"
    work_dir.mkdir()
    target = work_dir / "sanctions_tree.json"
    target.write_text('{"preserved": true}\n', encoding="utf-8")

    def boom(_src, _dst):
        raise OSError("synthetic rename failure")

    monkeypatch.setattr(builder.os, "replace", boom)
    with pytest.raises(OSError, match="synthetic rename failure"):
        builder.atomic_write_json(str(target), {"preserved": False})
    assert json.loads(target.read_text(encoding="utf-8")) == {"preserved": True}
    assert [p.name for p in work_dir.iterdir()] == ["sanctions_tree.json"]

    # Also exercise cleanup path when failure happens before NamedTemporaryFile creates a file
    monkeypatch.setattr(builder.tempfile, "NamedTemporaryFile", lambda **_kw: (_ for _ in ()).throw(OSError("no fd")))
    with pytest.raises(OSError, match="no fd"):
        builder.atomic_write_json(str(target), {"preserved": False})


@pytest.mark.parametrize(
    "fetcher,body",
    [
        (builder.fetch_ofac_sdn_xml, b"<error>down</error>"),
        (builder.fetch_ofac_sdn_xml, b"<sdnList><sdnEntry/></sdnList>"),
        (
            builder.fetch_ofac_sdn_xml,
            b"<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType></sdnEntry><sdnEntry/></sdnList>",
        ),
        (builder.fetch_ofac_consolidated_xml, b"<error>down</error>"),
        (builder.fetch_ofac_consolidated_xml, b"<Sanctions><DistinctParty/></Sanctions>"),
        (
            builder.fetch_ofac_consolidated_xml,
            b"<Sanctions><DistinctParties><DistinctParty/></DistinctParties></Sanctions>",
        ),
        (builder.fetch_eu_sanctions_xml, b"<error>down</error>"),
        (builder.fetch_eu_sanctions_xml, b"<export><sanctionEntity/></export>"),
    ],
)
async def test_xml_schema_validation_rejects_malformed_or_stub_feeds(fetcher, body):
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=body))
    ) as client:
        addresses, meta = await fetcher(client)
    assert addresses == [] and meta["fetched"] is False and meta["error"]


@pytest.mark.parametrize(
    "status,body,media_type,reason",
    [
        (401, b"", "text/plain", "HTTP 401"),
        (403, b"", "text/plain", "HTTP 403"),
        (200, b"login", "text/html; charset=UTF-8", "HTML instead of XML"),
        (200, b"  <!DOCTYPE html><html>EU Login</html>", "text/plain", "HTML instead of XML"),
        (200, b"<export>", "application/xml", "Malformed EU sanctions XML"),
    ],
)
async def test_eu_access_failures_are_actionable_and_private(monkeypatch, capsys, status, body, media_type, reason):
    secret = "synthetic-crawler-identifier"
    url = f"{builder.EU_SANCTIONS_URL}?token={secret}"
    monkeypatch.setenv("EU_SANCTIONS_URL", url)

    def serve(request):
        assert str(request.url) == url
        return httpx.Response(status, content=body, headers={"Content-Type": media_type})

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        addresses, meta = await builder.fetch_eu_sanctions_xml(client)
    assert addresses == [] and meta["fetched"] is False
    assert reason in meta["error"] and meta["status_code"] == status
    log = capsys.readouterr().out
    assert reason in log
    assert secret not in log + json.dumps(meta)


@pytest.mark.parametrize("failure", [True, False])
async def test_eu_configured_url_is_request_only(monkeypatch, capsys, failure):
    url = "https://example.invalid/synthetic-private-path?token=synthetic-private-token"
    monkeypatch.setenv("EU_SANCTIONS_URL", url)

    def serve(request):
        assert str(request.url) == url
        if failure:
            raise httpx.ReadTimeout(f"timeout for {url}", request=request)
        return httpx.Response(200, text='<export><sanctionEntity logicalId="1"><nameAlias/></sanctionEntity></export>')

    async with httpx.AsyncClient(transport=httpx.MockTransport(serve)) as client:
        _, meta = await builder.fetch_eu_sanctions_xml(client)
    assert meta["fetched"] is not failure
    assert meta["error"] == ("ReadTimeout" if failure else None)
    assert "synthetic-private" not in capsys.readouterr().out + json.dumps(meta)
