import pytest
from conftest import Reply, listing

from servonaut_connector import ProviderError, Server, by_cursor, by_link, by_offset, by_page
from servonaut_connector._errors import SetupError

BASE = "https://api.acme.test/v1"
ALL = list(range(25))


def numbered(request, cap=10):
    size = min(int(request.query.get("per_page", cap)), cap)
    start = (int(request.query.get("page", 1)) - 1) * size
    return Reply(data={"data": {"servers": ALL[start:start + size]}})


def offset(request):
    start = int(request.query["offset"])
    return Reply(data={"data": {"servers": ALL[start:start + 7]}})


def cursor(request):
    pages = {None: (ALL[:10], "a"), "a": ([], "b"), "b": (ALL[10:], None)}
    found, following = pages[request.query.get("marker")]
    return Reply(data={"data": {"servers": found}, "next": following})


def link_field(request):
    start = int(request.query.get("start", 0))
    following = f"{BASE}/servers?start={start + 10}" if start < 20 else None
    return Reply(data={"data": {"servers": ALL[start:start + 10]}, "links": {"next": following}})


def link_header(request):
    start = int(request.query.get("start", 0))
    headers = {}
    if start < 20:
        headers["Link"] = f'<{BASE}/x>; rel="prev", <{BASE}/servers?start={start + 10}>; rel="next"'
    return Reply(data={"data": {"servers": ALL[start:start + 10]}}, headers=headers)


@pytest.mark.parametrize("paging, provider, requests", [
    (by_page(per_page=10), numbered, 4),
    (by_page(per_page=10, trust_short_pages=True), numbered, 3),
    (by_page(per_page=100), numbered, 4),  # the provider gives fewer than asked for
    # A size the provider caps: pages as long as the first one go on.
    (by_page(per_page=100, trust_short_pages=True), numbered, 3),
    (by_offset(per_page=10), offset, 5),
    (by_cursor("marker", "next"), cursor, 3),
    (by_link("links.next"), link_field, 3),
    (by_link(), link_header, 3),
])
def test_every_item_of_every_page(make_connector, server, paging, provider, requests):
    api = make_connector().api(BASE, paging=paging)
    server.handle = provider
    assert list(api.items("/servers", "data.servers")) == ALL
    assert len(server.seen) == requests


def test_without_paging_one_request(make_connector, server):
    api = make_connector().api(BASE)
    server.handle = lambda request: Reply(data=[1, 2])
    assert list(api.items("/servers")) == [1, 2] and len(server.seen) == 1


def test_the_size_is_asked_for_and_parameters_are_kept(make_connector, server):
    api = make_connector().api(BASE, paging=by_cursor("marker", "next", size_param="limit", per_page=10))
    server.handle = cursor
    list(api.items("/servers", "data.servers", params={"region": "a"}))
    assert [r.query for r in server.seen] == [
        {"region": "a", "limit": "10"}, {"region": "a", "limit": "10", "marker": "a"},
        {"region": "a", "limit": "10", "marker": "b"},
    ]


@pytest.mark.parametrize("paging, data", [
    (by_page(per_page=2), {"servers": [1, 2]}),
    (by_cursor(next_field="next"), {"servers": [1], "next": "same"}),
    (by_page(per_page=2), {"other": []}),
    (by_link("next"), {"servers": [1], "next": "https://other.acme.test/x"}),
    (by_link("next"), {"servers": [1], "next": {"href": "x"}}),
])
def test_a_provider_that_breaks_its_paging_is_a_failure(make_connector, server, paging, data):
    api = make_connector().api(BASE, paging=paging)
    server.handle = lambda request: Reply(data=data)
    with pytest.raises(ProviderError):
        list(api.items("/servers", "servers"))
    assert len(server.seen) < 4


def test_a_list_with_too_many_pages_is_a_failure(make_connector, server):
    api = make_connector().api(BASE, paging=by_page(per_page=1, max_pages=3))
    server.handle = lambda request: Reply(data=[request.query["page"]])
    with pytest.raises(ProviderError, match="did not end after 3 pages"):
        list(api.items("/servers"))


def second_page_fails(request):
    if request.query.get("page") == "2":
        return Reply(500)
    return numbered(request)


@pytest.mark.parametrize("how", ["scope", "plain", "swallowed"])
def test_a_missing_page_is_never_complete(make_connector, server, how):
    connector = make_connector()
    api = connector.api(BASE, paging=by_page(per_page=10))
    server.handle = second_page_fails

    def list_servers():
        def of_region():
            for item in api.items("/servers", "data.servers"):
                yield Server(id=str(item))

        if how == "scope":
            with connector.scope("a"):
                yield from of_region()
        elif how == "swallowed":
            try:
                yield from of_region()
            except ProviderError:
                pass
        else:
            yield from of_region()

    connector.list_servers(list_servers)
    result = listing(connector)
    if how == "plain":
        assert result["error"]["code"] == "provider_unavailable"
    else:
        assert len(result["servers"]) == 10 and result["complete"] is False
        assert result["problems"]


def last_page_again(request):
    number = min(int(request.query["page"]), 3)
    return Reply(data={"servers": ALL[(number - 1) * 10:number * 10]})


def past_the_end(status):
    def answer(request):
        found = ALL[(int(request.query["page"]) - 1) * 10:int(request.query["page"]) * 10]
        if not found:
            return Reply(status, {"error": "no such page"})
        return Reply(data={"servers": found, "meta": {"total": len(ALL)}})

    return answer


def paged_listing(make_connector, server, provider, paging):
    connector = make_connector()
    api = connector.api(BASE, paging=paging)
    server.handle = provider

    def list_servers():
        with connector.scope("a"):
            for item in api.items("/servers", "servers"):
                yield Server(id=str(item))

    connector.list_servers(list_servers)
    result = listing(connector)
    ids = [item["id"] for item in result["servers"]]
    assert len(ids) == len(set(ids)), "a server is listed twice"
    return result


def test_the_last_page_coming_again_ends_as_incomplete(make_connector, server):
    result = paged_listing(make_connector, server, last_page_again, by_page(per_page=10))
    assert result["complete"] is False and len(result["servers"]) == 25
    assert "trust_short_pages=True" in result["problems"][0]["message"]
    assert len(server.seen) == 4


def test_the_last_page_coming_again_with_short_pages_trusted(make_connector, server):
    paging = by_page(per_page=10, trust_short_pages=True)
    result = paged_listing(make_connector, server, last_page_again, paging)
    assert result["complete"] and len(result["servers"]) == 25


@pytest.mark.parametrize("status", [400, 404])
def test_an_error_past_the_end_is_never_complete(make_connector, server, status):
    result = paged_listing(make_connector, server, past_the_end(status), by_page(per_page=10))
    assert result["complete"] is False and len(result["servers"]) == 25
    message = result["problems"][0]["message"]
    assert str(status) in message and "trust_short_pages=True" in message


def test_an_error_on_the_first_page_keeps_its_own_words(make_connector, server):
    api = make_connector().api(BASE, paging=by_page())
    server.handle = lambda request: Reply(404)
    with pytest.raises(ProviderError) as caught:
        list(api.items("/servers"))
    assert (caught.value.code, caught.value.message) == ("not_found", "The API answered 404.")


@pytest.mark.parametrize("paging", [
    by_page(per_page=100, max_pages=5), by_offset(per_page=100, max_pages=5),
    by_cursor(next_field="next", max_pages=5), by_link("next", max_pages=5),
])
def test_a_provider_that_never_stops(make_connector, server, paging):
    api = make_connector().api(BASE, paging=paging)
    server.handle = lambda request: Reply(data={
        "servers": [len(server.seen)], "next": f"{BASE}/servers?at={len(server.seen)}",
    })
    with pytest.raises(ProviderError, match="did not end after 5 pages"):
        list(api.items("/servers", "servers"))
    assert len(server.seen) == 5


@pytest.mark.parametrize("provider", [past_the_end(404), last_page_again])
def test_a_named_total_ends_the_list_by_proof(make_connector, server, provider):
    def with_total(request):
        reply = provider(request)
        return Reply(reply.status, {**reply.data, "meta": {"total": "25"}}, reply.headers)

    paging = by_page(per_page=10, total="meta.total")
    result = paged_listing(make_connector, server, with_total, paging)
    assert result["complete"] and len(result["servers"]) == 25 and len(server.seen) == 3


def test_fewer_items_than_the_named_total_is_a_failure(make_connector, server):
    api = make_connector().api(BASE, paging=by_offset(per_page=10, total="total"))
    server.handle = lambda request: Reply(data={
        "servers": [] if request.query["offset"] != "0" else [1, 2], "total": 5,
    })
    with pytest.raises(ProviderError, match="names 5 items and its pages held 2"):
        list(api.items("/servers", "servers"))


def test_a_first_page_alone_never_proves_the_end(make_connector, server):
    api = make_connector().api(BASE, paging=by_page(per_page=100, trust_short_pages=True))
    server.handle = lambda request: numbered(request, cap=100)
    assert list(api.items("/servers", "data.servers")) == ALL and len(server.seen) == 2


@pytest.mark.parametrize("make", [
    lambda: by_page(size_param=50), lambda: by_page(page_param=None),
    lambda: by_page(per_page="100"), lambda: by_page(per_page=0),
    lambda: by_page(trust_short_pages="yes"), lambda: by_page(total=5),
    lambda: by_offset(offset_param=0), lambda: by_offset(limit_param=""),
    lambda: by_cursor(cursor_param=1), lambda: by_cursor(next_field=None),
    lambda: by_cursor(size_param=10), lambda: by_link(next_field=1),
    lambda: by_link(max_pages=0),
])
def test_a_wrong_paging_option_is_said_at_once(make):
    with pytest.raises(SetupError):
        make()


def relative(following):
    def answer(request):
        start = int(request.query.get("start", 0))
        link = following.format(start=start + 10) if start < 20 else None
        return Reply(data={"servers": ALL[start:start + 10], "next": link})

    return answer


@pytest.mark.parametrize("following", [
    "/v1/servers?start={start}", "servers?start={start}", "?start={start}",
])
def test_a_relative_next_address_is_read_from_its_page(make_connector, server, following):
    api = make_connector().api(BASE, paging=by_link("next"))
    server.handle = relative(following)
    assert list(api.items("/servers", "servers")) == ALL
    assert [request.path for request in server.seen] == ["/v1/servers"] * 3
