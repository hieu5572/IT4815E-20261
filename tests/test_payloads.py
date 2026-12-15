from wafkit import payloads


def test_counts():
    assert len(payloads.ATTACKS) == 12
    assert len(payloads.BENIGN_REQUESTS) == 6


def test_ids_unique():
    ids = [p.id for p in payloads.ALL]
    assert len(ids) == len(set(ids))
    assert payloads.BY_ID["sqli-01"].category == "sqli"


def test_categories():
    for category in payloads.CATEGORIES:
        assert payloads.attacks(category), category


def test_attacks_well_formed():
    for item in payloads.ATTACKS:
        assert item.method in ("GET", "POST")
        assert item.path.startswith("/")
        assert item.crs_rules, item.id
        if item.method == "GET":
            assert item.params, item.id
        else:
            assert item.data, item.id


def test_marker_only_on_exploitable_payloads():
    for item in payloads.BENIGN_REQUESTS:
        assert item.marker == "", item.id
    markers = [item for item in payloads.ATTACKS if item.marker]
    assert len(markers) >= 9
