"""influxdb query(): refusals before any request, the regex ops, and the CSV parser."""

from __future__ import annotations

import pytest

respx = pytest.importorskip("respx")
from httpx import Response

from scoped_mcp.exceptions import ScopeViolation
from scoped_mcp.identity import AgentContext
from scoped_mcp.modules._influxdb_validators import FluxQueryError, _parse_flux_csv
from scoped_mcp.modules.influxdb import InfluxDBModule

QUERY_URL = "http://influxdb.test/api/v2/query"
_CPU = [{"field": "_measurement", "op": "==", "value": "cpu"}]
_INJECTION = 'now())\n  |> yield()\nfrom(bucket: "other") |> range(start: -1y'


@pytest.fixture
def influx(agent_ctx: AgentContext) -> InfluxDBModule:
    return InfluxDBModule(
        agent_ctx=agent_ctx,
        credentials={"INFLUXDB_URL": "http://influxdb.test", "INFLUXDB_TOKEN": "EXAMPLE_TOKEN"},
        config={"org": "testorg", "buckets": ["metrics"]},
    )


# ── Refused before any request ────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_query_outside_the_bucket_allowlist_sends_nothing(influx: InfluxDBModule) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(QUERY_URL).mock(return_value=Response(200, text=""))
        with pytest.raises(ScopeViolation):
            await influx.query("other-bucket", _CPU)
    assert not route.called


@pytest.mark.asyncio
@pytest.mark.parametrize("which", ["range_start", "range_stop"])
async def test_query_with_an_injected_range_bound_sends_nothing(
    influx: InfluxDBModule, which: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(QUERY_URL).mock(return_value=Response(200, text=""))
        with pytest.raises(ValueError, match="Invalid time value"):
            await influx.query("metrics", _CPU, **{which: _INJECTION})
    assert not route.called


# ── =~ / !~ are refused ───────────────────────────────────────────────────────


@pytest.mark.asyncio
@pytest.mark.parametrize("op", ["=~", "!~"])
async def test_regex_ops_are_refused_naming_the_allowed_ops(
    influx: InfluxDBModule, op: str
) -> None:
    with respx.mock(assert_all_called=False) as mock:
        route = mock.post(QUERY_URL).mock(return_value=Response(200, text=""))
        with pytest.raises(ValueError, match=r"not allowed\. Allowed: \['!=', '<'") as info:
            await influx.query("metrics", [{"field": "host", "op": op, "value": "web.*"}])
    assert "=~" not in str(info.value).split("Allowed:")[1]
    assert not route.called


def test_query_docstring_no_longer_offers_regex_or_json_escaping() -> None:
    doc = InfluxDBModule.query.__doc__ or ""
    assert "JSON-escaped" not in doc
    assert "``=~``, ``!~``." not in doc


# ── Annotated-CSV parser ──────────────────────────────────────────────────────


def test_csv_quoted_value_with_a_comma_stays_one_field() -> None:
    text = ',result,table,host,_value\r\n,_result,0,"web,1",42\r\n'
    assert _parse_flux_csv(text) == [
        {"result": "_result", "table": "0", "host": "web,1", "_value": "42"}
    ]


def test_csv_two_tables_with_different_columns_keep_their_own_headers() -> None:
    text = (
        "#datatype,string,long,double\r\n"
        "#group,false,false,false\r\n"
        "#default,_result,,\r\n"
        ",result,table,_value\r\n"
        ",,0,0.5\r\n"
        "\r\n"
        "#datatype,string,long,string,string\r\n"
        "#group,false,false,true,false\r\n"
        "#default,_result,,,\r\n"
        ",result,table,host,_field\r\n"
        ",,1,web1,status\r\n"
    )
    assert _parse_flux_csv(text) == [
        {"result": "", "table": "0", "_value": "0.5"},
        {"result": "", "table": "1", "host": "web1", "_field": "status"},
    ]


def test_csv_annotation_group_without_a_blank_line_starts_a_new_table() -> None:
    text = (
        ",result,table,_value\r\n"
        ",,0,1\r\n"
        "#datatype,string,long,string\r\n"
        ",result,table,host\r\n"
        ",,1,web1\r\n"
    )
    assert _parse_flux_csv(text) == [
        {"result": "", "table": "0", "_value": "1"},
        {"result": "", "table": "1", "host": "web1"},
    ]


def test_csv_quoted_value_with_a_newline_stays_one_row() -> None:
    text = ',result,table,msg\r\n,,0,"line one\nline two"\r\n'
    assert _parse_flux_csv(text) == [{"result": "", "table": "0", "msg": "line one\nline two"}]


def test_csv_in_band_error_table_raises() -> None:
    text = (
        "#datatype,string,string\r\n"
        "#group,true,true\r\n"
        "#default,,\r\n"
        ",error,reference\r\n"
        ',"failed to execute query: bucket not found",897\r\n'
    )
    with pytest.raises(FluxQueryError, match="bucket not found"):
        _parse_flux_csv(text)


@pytest.mark.asyncio
async def test_query_with_an_in_band_error_is_a_tool_error(influx: InfluxDBModule) -> None:
    text = ',error,reference\r\n,"runtime error @3:6-3:40: filter: type conflict",\r\n'
    with respx.mock:
        respx.post(QUERY_URL).mock(return_value=Response(200, text=text))
        with pytest.raises(FluxQueryError, match="type conflict"):
            await influx.query("metrics", _CPU)


def test_csv_blank_line_without_annotations_starts_a_new_table() -> None:
    """A query sent with no annotations still separates tables by a blank line."""
    text = ",result,table,_value\r\n,,0,1\r\n\r\n,result,table,host\r\n,,1,web1\r\n"
    assert _parse_flux_csv(text) == [
        {"result": "", "table": "0", "_value": "1"},
        {"result": "", "table": "1", "host": "web1"},
    ]


# ── audit F-02: only Flux's own error table is an error ───────────────────────


def test_csv_data_table_with_error_and_reference_columns_is_data() -> None:
    text = ",result,table,error,reference,_value\r\n,_result,0,disk,r1,3\r\n"
    assert _parse_flux_csv(text) == [
        {"result": "_result", "table": "0", "error": "disk", "reference": "r1", "_value": "3"}
    ]


# ── audit F-03: rows break only at CR/LF ──────────────────────────────────────


@pytest.mark.parametrize(
    "sep", ["\u2028", "\u2029", "\u0085", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e"]
)
def test_csv_unicode_line_separator_in_an_unquoted_value_stays_in_its_row(sep: str) -> None:
    text = f",result,table,host\r\n,,0,a{sep},real,x\r\n"
    rows = _parse_flux_csv(text)
    assert len(rows) == 1
    assert rows[0]["host"] == f"a{sep}"


# ── audit F-09c: the error text is capped ─────────────────────────────────────


def test_csv_in_band_error_text_is_capped_at_500_chars() -> None:
    text = ",error,reference\r\n," + "e" * 2000 + ",\r\n"
    with pytest.raises(FluxQueryError) as info:
        _parse_flux_csv(text)
    assert str(info.value) == "InfluxDB query failed: " + "e" * 500
