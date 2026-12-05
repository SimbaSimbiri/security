from scripts.check_submission import check


def test_template_is_not_mistaken_for_finished_report():
    assert check('# Internet Privacy Lab — [NAME]\n', False)


def test_requires_dns_capture_even_when_headings_present():
    from scripts.check_submission import HEADINGS
    body = '\n'.join(HEADINGS)
    assert any('dns.pcap' in x for x in check(body, False))


def test_obvious_token_is_rejected():
    from scripts.check_submission import HEADINGS
    body = '\n'.join(HEADINGS) + '\nghp_' + 'A' * 36
    assert any('token' in x.lower() for x in check(body, True))
